// Real Chrome and a local public OAuth client. Synthetic credentials arrive via stdin only.
'use strict'
const { createHash, randomBytes, X509Certificate } = require('node:crypto')
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const http = require('node:http')
const https = require('node:https')

let stage = 'local configuration'
const random = () => randomBytes(32).toString('base64url')
const sha256 = (value) => createHash('sha256').update(value)
function check(ok, label) {
  stage = label
  if (!ok) throw new Error()
  console.log('PASS', label)
}

// The OAuth client has no browser cookies and trusts only this run's public CA.
function client(site, ca) {
  const { host, hostname, port } = new URL(site)
  const protocolVersion = '2025-11-25'
  let id = 0
  function post(path, body, bearer) {
    const form = body instanceof URLSearchParams
    const data = form ? body.toString() : JSON.stringify(body)
    const headers = {
      Host: host,
      Accept: 'application/json, text/event-stream',
      'Content-Type': form
        ? 'application/x-www-form-urlencoded'
        : 'application/json',
      'Content-Length': Buffer.byteLength(data),
    }
    if (bearer) {
      headers.Authorization = 'Bearer ' + bearer
      headers['MCP-Protocol-Version'] = protocolVersion
    }
    stage = path
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: '127.0.0.1',
          port,
          servername: hostname,
          ca,
          method: 'POST',
          path,
          headers,
          signal: AbortSignal.timeout(10000),
        },
        (res) => {
          let data = ''
          res
            .setEncoding('utf8')
            .on('data', (chunk) => {
              data += chunk
            })
            .on('error', reject)
          res.on('end', () => {
            try {
              resolve({
                status: res.statusCode,
                data: data ? JSON.parse(data) : null,
              })
            } catch {
              reject(new Error())
            }
          })
        },
      )
      req.on('error', reject).end(data)
    })
  }
  function rpc(bearer, method, params = {}) {
    const call = { jsonrpc: '2.0', method, params }
    if (!method.startsWith('notifications/')) call.id = ++id
    return post('/mcp', call, bearer)
  }
  return { post, protocolVersion, rpc }
}

async function login(page, cloud, account) {
  stage = 'cloud login'
  const [config] = await Promise.all([
    page.waitForResponse((r) => r.url() === cloud + '/api/v1/config/auth'),
    page.goto(cloud + '/login'),
  ])
  if ((await config.json()).ldap_enabled) {
    await page
      .getByRole('button', { name: /本地|Local/ })
      .first()
      .click()
  }
  await page.locator('[name=username]').fill(account.username)
  await page.locator('[name=password]').fill(account.password)
  await page.locator('button[type=submit]').click()
  await page.waitForURL(cloud + '/console**')
}

async function status(page) {
  return page.evaluate(
    async () => (await fetch('/api/me', { cache: 'no-store' })).status,
  )
}
async function member(page) {
  return page.evaluate(
    async () =>
      (await (await fetch('/api/auth/session', { cache: 'no-store' })).json())
        .user?.id,
  )
}
async function localLogout(page) {
  const statusCode = await page.evaluate(async () => {
    const { csrfToken } = await (await fetch('/api/auth/session')).json()
    return (
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken },
      })
    ).status
  })
  check(statusCode === 200 && (await status(page)) === 401, 'Yaji local logout')
}

async function run(browser, options) {
  const { cloud, site, issuer, second, certDir } = options
  const direct = options.mode === 'direct'
  const start =
    site +
    '/api/auth/oidc/start?return_to=%2F' +
    (direct ? '&provider=bingdi' : '')
  async function device() {
    const context = await browser.newContext({
      locale: 'zh-CN',
      serviceWorkers: 'block',
    })
    context.setDefaultTimeout(18000)
    const consolePage = await context.newPage()
    await login(consolePage, cloud, options)
    let page
    const seen = new Set()
    context.on('response', (r) => {
      const u = new URL(r.url())
      seen.add(u.origin + u.pathname + ' ' + r.status())
    })
    const silent = async () => {
      stage = 'Web SSO'
      seen.clear()
      if (!page) {
        stage = 'market homepage link'
        await consolePage.getByTestId('console-agent-capabilities-item').click()
        await consolePage.getByTestId('capabilities-tab-market').click()
        const link = consolePage.locator('a[href="' + site + '"]').first()
        const [tab] = await Promise.all([
          context.waitForEvent('page'),
          link.click(),
        ])
        page = tab
        await page.waitForURL(site + '/')
        check(
          seen.has(site + '/api/auth/oidc/start 302') &&
            (await link.getAttribute('href')) === site,
          'market homepage click opens OIDC, original link unchanged',
        )
        // Close the capabilities panel before testing the console logout action.
        await consolePage.keyboard.press('Escape')
      } else {
        await page.goto(start, { waitUntil: 'commit' })
        await page.waitForURL(site + '/')
      }
      const id = await member(page)
      check(
        id &&
          seen.has(issuer + (direct ? '/authorize 200' : '/authorize 302')) &&
          seen.has(
            cloud +
              (direct
                ? '/api/v1/auth/direct/confirm 200'
                : '/api/v1/auth/oiam/confirm 200'),
          ) &&
          seen.has(site + '/api/auth/oidc/callback 303') &&
          !seen.has(cloud + '/login 200') &&
          !seen.has(site + '/oauth/authorize 200'),
        direct
          ? 'Direct Web SSO without second login or consent'
          : 'M2 Web SSO without second login or consent',
      )
      return id
    }
    const id = await silent()
    return { consolePage, page, silent, seen, id }
  }
  const a = await device()
  await localLogout(a.page)
  check(
    (await a.silent()) === a.id,
    'Yaji logout retains cloud login and original member',
  )
  const b = await device()
  check(a.id === b.id, 'two devices, one Web member')
  async function cloudLogout() {
    stage = 'console logout'
    const [exit] = await Promise.all([
      a.consolePage.waitForResponse(
        (r) =>
          new URL(r.url()).pathname === '/api/v1/auth/logout' &&
          r.request().method() === 'POST',
      ),
      a.consolePage.locator('button:has(svg.lucide-log-out)').click(),
    ])
    check(
      exit.ok() &&
        (await status(a.page)) === 401 &&
        (await status(b.page)) === 200,
      'console logout invalidates device A only',
    )
  }
  if (options.mode === 'web' || direct) await cloudLogout()
  else
    await oauth(
      a,
      cloudLogout,
      client(site, readFileSync(join(certDir, 'public-ca.pem'))),
      options,
    )

  if (second) {
    await login(b.consolePage, cloud, second)
    for (const decision of ['取消', '切换账号']) {
      stage = 'switch ' + decision
      await b.page.goto(start, { waitUntil: 'commit' })
      const button = b.page.getByRole('button', { name: decision, exact: true })
      await button.waitFor()
      check(
        (await member(b.page)) === a.id,
        'original member retained pending decision',
      )
      await button.click()
      await b.page.waitForURL(site + '/')
      const id = await member(b.page)
      check(id && (id === a.id) === (decision === '取消'), 'switch ' + decision)
    }
  }
}

async function oauth(device, cloudLogout, api, { site, issuer }) {
  const { page, id, seen } = device
  const { post, rpc, protocolVersion } = api
  const resource = site + '/mcp'
  const scope = 'yaji:read'
  const name = 'M3 local OAuth'
  const hits = []
  const callback = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    if (url.pathname === '/done')
      return res
        .writeHead(200, { 'Content-Type': 'text/plain' })
        .end('Complete')
    if (url.pathname !== '/callback') return res.writeHead(404).end()
    hits.push(url.searchParams)
    res
      .writeHead(303, {
        Location: '/done',
        'Cache-Control': 'no-store',
        'Referrer-Policy': 'no-referrer',
      })
      .end()
  })
  await new Promise((resolve, reject) =>
    callback.once('error', reject).listen(0, '127.0.0.1', resolve),
  )
  const origin = 'http://127.0.0.1:' + callback.address().port
  const redirect_uri = origin + '/callback'
  let client_id, refresh
  const form = (path, values) =>
    post(path, new URLSearchParams({ client_id, ...values }))
  async function consent(approve) {
    // Force the outer authorization request to survive the complete OIDC round trip.
    await localLogout(page)
    const state = random(),
      verifier = random()
    const params = {
      response_type: 'code',
      client_id,
      redirect_uri,
      resource,
      scope,
      state,
      code_challenge_method: 'S256',
      code_challenge: sha256(verifier).digest('base64url'),
    }
    const count = hits.length
    seen.clear()
    stage = 'OAuth restore'
    await page.goto(site + '/oauth/authorize?' + new URLSearchParams(params), {
      waitUntil: 'commit',
    })
    await page
      .getByRole('heading', { name: '授权 ' + name, exact: true })
      .waitFor()
    const url = new URL(page.url())
    check(
      url.origin === site &&
        url.pathname === '/oauth/authorize' &&
        seen.has(issuer + '/authorize 302') &&
        seen.has(site + '/api/auth/oidc/callback 303') &&
        hits.length === count &&
        Object.entries(params).every(
          ([k, v]) => url.searchParams.get(k) === v,
        ) &&
        (await page.locator('.scopes code').textContent()) === scope &&
        (await member(page)) === id,
      'OAuth preserves client, state, PKCE, scope and resource through OIDC and waits for consent',
    )
    await page
      .getByRole('button', {
        name: approve ? '同意并授权' : '拒绝',
        exact: true,
      })
      .click()
    await page.waitForURL(origin + '/done')
    const result = hits.at(-1)
    check(
      hits.length === count + 1 && result.get('state') === state,
      'one callback with original state',
    )
    if (!approve) {
      check(
        result.get('error') === 'access_denied' && !result.has('code'),
        'no code on rejection',
      )
      return
    }
    check(
      result.getAll('code').length === 1 &&
        result.get('code') &&
        !result.has('error'),
      'one code on approval',
    )
    const token = await form('/oauth/token', {
      grant_type: 'authorization_code',
      redirect_uri,
      resource,
      code: result.get('code'),
      code_verifier: verifier,
    })
    refresh = token.data?.refresh_token
    check(
      token.status === 200 &&
        refresh &&
        token.data.token_type === 'Bearer' &&
        token.data.scope === scope &&
        token.data.access_token,
      'independent OAuth code exchange with read scope',
    )
    return token.data.access_token
  }
  async function who(access, label) {
    const reply = await rpc(access, 'tools/call', {
      name: 'yaji_whoami',
      arguments: {},
    })
    const obj = reply.data?.result?.structuredContent?.object
    check(
      reply.status === 200 &&
        !reply.data.result.isError &&
        obj?.user?.id === id &&
        obj.auth.resource === resource &&
        obj.auth.scopes.join(' ') === scope,
      label,
    )
  }
  try {
    const reg = await post('/oauth/register', {
      client_name: name,
      redirect_uris: [redirect_uri],
      scope,
      token_endpoint_auth_method: 'none',
    })
    client_id = reg.data?.client_id
    check(
      reg.status === 201 && client_id && client_id !== 'ai-cloud-yaji',
      'isolated third-party DCR',
    )
    await consent(false)
    await page.goto(site + '/')
    const access = await consent(true)
    const init = await rpc(access, 'initialize', {
      protocolVersion,
      capabilities: {},
      clientInfo: { name, version: '1' },
    })
    check(
      init.status === 200 &&
        init.data?.result?.serverInfo?.name === 'yaji' &&
        (await rpc(access, 'notifications/initialized')).status === 202,
      'MCP initialized',
    )
    const list = await rpc(access, 'tools/list')
    const names = list.data?.result?.tools?.map((t) => t.name) || []
    check(
      list.status === 200 &&
        names.includes('yaji_whoami') &&
        names.includes('yaji_list_my_works') &&
        !names.includes('yaji_publish_version'),
      'third-party read tools',
    )
    await who(
      access,
      'third-party MCP and Web agree on member, resource and scope',
    )
    await page.goto(site + '/')
    check(
      (await status(page)) === 200,
      'device A Web session valid before logout',
    )
    await cloudLogout()
    await who(access, 'independent OAuth remains active after device logout')
    const rotated = await form('/oauth/token', {
      grant_type: 'refresh_token',
      resource,
      refresh_token: refresh,
    })
    check(
      rotated.status === 200 &&
        rotated.data?.refresh_token &&
        rotated.data.refresh_token !== refresh &&
        rotated.data.access_token,
      'independent refresh rotates',
    )
    refresh = rotated.data.refresh_token
    await who(rotated.data.access_token, 'refreshed identity verified')
    const revoked = await form('/oauth/revoke', { token: refresh })
    check(
      revoked.status === 200 &&
        (await rpc(rotated.data.access_token, 'tools/list')).status === 401,
      'client revocation invalidates the access family',
    )
    refresh = null
  } finally {
    callback.close()
    if (refresh) await form('/oauth/revoke', { token: refresh }).catch(() => {})
  }
}

async function main() {
  const config = JSON.parse(readFileSync(0, 'utf8'))
  const sites = { cloud: 'ai-cloud-auth', issuer: 'oiam', site: 'yaji' }
  if (config.mode === 'direct') {
    if (config.issuer !== config.cloud + '/api/id') throw new Error()
    delete sites.issuer
  }
  const pins = Object.entries(sites).map(([field, host]) => {
    const origin = new URL(config[field])
    if (
      origin.origin !== config[field] ||
      origin.hostname !== host + '.localhost' ||
      origin.protocol !== 'https:' ||
      !origin.port
    )
      throw new Error()
    const pem = readFileSync(join(config.certDir, host + '-public.pem'))
    const key = new X509Certificate(pem).publicKey.export({
      type: 'spki',
      format: 'der',
    })
    return sha256(key).digest('base64')
  })
  const frontend =
    process.env.AI_CLOUD_FRONTEND ||
    join(__dirname, '../../../ai-cloud/frontend')
  const { chromium } = require(join(frontend, 'node_modules/playwright-core'))
  stage = 'launch temporary Chrome'
  const browser = await chromium.launch({
    ...(process.env.OIAM_TEST_CHROME
      ? { executablePath: process.env.OIAM_TEST_CHROME }
      : { channel: 'chrome' }),
    args: [
      '--no-proxy-server',
      '--ignore-certificate-errors-spki-list=' + pins.join(','),
    ],
  })
  try {
    await run(browser, config)
  } finally {
    await browser.close()
  }
}

// Avoid exception messages, stack traces and browser URLs, which may contain secrets.
main().catch(() => {
  console.error('FAIL', stage)
  process.exitCode = 1
})
