// A clean Chrome context visits two real login pages with the same OP cookie.
const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const crypto = require('node:crypto')
const { cloud, site, op, pins, playwright } = JSON.parse(
  readFileSync(0, 'utf8'),
)
const { chromium } = require(playwright)
let stage = 'launch'
async function run() {
  const browser = await chromium.launch({
    channel: 'chrome',
    args: [
      '--no-proxy-server',
      '--ignore-certificate-errors-spki-list=' + pins,
    ],
  })
  try {
    const ctx = await browser.newContext({ locale: 'zh-CN' })
    const page = await ctx.newPage()
    page.setDefaultTimeout(10000)
    const sites = new Set([cloud, site, op])
    const callback = 'http://127.0.0.1:58651/consent'
    await ctx.route('**/*', (route) => {
      const url = route.request().url()
      if (url.startsWith(callback + '?'))
        return route.fulfill({ body: 'consent complete' })
      if (sites.has(new URL(url).origin)) return route.continue()
      return route.abort()
    })
    stage = 'cloud-login'
    await page.goto(cloud + '/login')
    await page.getByTestId('enterprise-login-button').click()
    await page
      .getByRole('button', { name: 'Synthetic enterprise sign-in' })
      .click()
    await page.waitForURL(cloud + '/console**')
    stage = 'yaji-sso'
    await page.goto(
      site + '/api/auth/oidc/start?provider=company&return_to=%2F',
      { waitUntil: 'commit' },
    )
    await page.waitForURL(site + '/')
    const me = await page.evaluate(
      async () => (await (await fetch('/api/me')).json()).user?.id,
    )
    assert.ok(me)
    stage = 'oauth-register'
    const client = await page.evaluate(async (redirect) => {
      const r = await fetch('/oauth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_name: 'Synthetic Enterprise',
          redirect_uris: [redirect],
          scope: 'yaji:read',
        }),
      })
      return (await r.json()).client_id
    }, callback)
    assert.ok(client)
    for (const choice of ['deny', 'approve']) {
      const state = crypto.randomBytes(24).toString('base64url')
      const verifier = crypto.randomBytes(48).toString('base64url')
      const resource = site + '/mcp'
      const q = new URLSearchParams({
        client_id: client,
        redirect_uri: callback,
        resource,
        response_type: 'code',
        scope: 'yaji:read',
        state,
        code_challenge: crypto
          .createHash('sha256')
          .update(verifier)
          .digest('base64url'),
        code_challenge_method: 'S256',
      })
      stage = 'oauth-' + choice
      await page.goto(site + '/oauth/authorize?' + q)
      await page.locator('button[value=' + choice + ']').click()
      await page.waitForURL(callback + '**')
      const params = new URL(page.url()).searchParams
      assert.equal(params.get('state'), state)
      if (choice === 'deny') {
        assert.equal(params.get('error'), 'access_denied')
        assert(!params.has('code'))
        continue
      }
      stage = 'oauth-exchange'
      assert(params.has('code'))
      await page.goto(site + '/')
      assert(
        await page.evaluate(
          async ({ form, resource, me }) => {
            const token = await fetch('/oauth/token', {
              method: 'POST',
              credentials: 'omit',
              body: new URLSearchParams(form),
            })
            const data = await token.json()
            if (!token.ok || !data.access_token || !data.refresh_token)
              return false
            const response = await fetch(resource, {
              method: 'POST',
              credentials: 'omit',
              headers: {
                'Content-Type': 'application/json',
                'MCP-Protocol-Version': '2025-06-18',
                Authorization: 'Bearer ' + data.access_token,
              },
              body: JSON.stringify({
                id: 1,
                jsonrpc: '2.0',
                method: 'tools/call',
                params: { name: 'yaji_whoami', arguments: {} },
              }),
            })
            return (
              response.ok &&
              (await response.json()).result?.structuredContent?.object?.user
                ?.id === me
            )
          },
          {
            form: {
              grant_type: 'authorization_code',
              client_id: client,
              resource,
              redirect_uri: callback,
              code_verifier: verifier,
              code: params.get('code'),
            },
            resource,
            me,
          },
        ),
      )
    }
  } finally {
    await browser.close()
  }
}
run().catch(() => {
  console.error(stage)
  process.exitCode = 1
})
