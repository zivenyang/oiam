// Local three-service smoke test. Uses the actual market, two devices and the ai-cloud directory mocks.
import { createHash, X509Certificate } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'

const env = process.env
const cloud = 'https://ai-cloud-auth.localhost:' + (env.OIAM_M2_CLOUD_PORT || '18080')
const issuer = 'https://oiam.localhost:' + (env.OIAM_M2_PORT || '18090')
const yaji = 'https://yaji.localhost:' + (env.OIAM_M2_YAJI_PORT || '18081')
// yaji-seed --agent-acceptance codex
const target = '/works/wk_seedcodexweekly?version=ver_seedcodexweeklyv120'
const privateAPI = '/api/works/wk_seedcodexprivateweekly'
let stage = '检查本地配置、测试证书和 Playwright 依赖'

function assert(ok, label) {
  if (!ok) throw new Error(label)
  console.log('PASS', label)
}

function publicKeyPin(name) {
  const pem = readFileSync(join(env.OIAM_M2_CERT_DIR, name + '-public.pem'))
  const key = new X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(key).digest('base64')
}

async function signIn(page, method, credentials) {
  await page.waitForURL(url => url.origin === cloud && url.pathname === '/login')
  const uniGate = page.getByTestId('unigate-login-button')
  await uniGate.waitFor()
  if (method === 'unigate') {
    await uniGate.click()
    await page.waitForURL(url => url.hostname === '127.0.0.1' && url.pathname === '/connect/authorize')
    await page.locator('button[name=user][value=alice]').click()
    return
  }
  if (method === 'owner') await page.getByRole('button', { name: '本地' }).first().click()
  await page.locator('[name=username]').fill(credentials[method].username)
  await page.locator('[name=password]').fill(credentials[method].password)
  await page.locator('button[type=submit]').click()
}

async function status(page, path) {
  return page.evaluate(async api => (await fetch(api, { cache: 'no-store' })).status, path)
}

async function member(page) {
  await page.waitForURL(yaji + target)
  await page.getByRole('heading', { name: '周报速写', exact: true }).first().waitFor()
  const user = await page.evaluate(async () => (await (await fetch('/api/auth/session')).json()).user)
  assert(user?.id && user.role === 'member', '固定版本已打开，雅集当前用户为普通成员')
  return user.id
}

async function run(browser, credentials) {
  async function device() {
    const context = await browser.newContext({ locale: 'zh-CN', serviceWorkers: 'block' })
    context.setDefaultTimeout(30000)
    return context.newPage()
  }
  async function fromYaji(method) {
    const page = await device()
    await page.goto(yaji + '/api/auth/oidc/start?return_to=' + encodeURIComponent(target), { waitUntil: 'commit' })
    await signIn(page, method, credentials)
    return { page, id: await member(page) }
  }

  stage = '并蒂莲密码登录并打开能力市场中的周报速写'
  const consolePage = await device()
  await consolePage.goto(cloud + '/login')
  await signIn(consolePage, 'owner', credentials)
  await consolePage.getByTestId('console-agent-capabilities-item').click()
  await consolePage.getByTestId('capabilities-tab-market').click()
  await consolePage.locator('button').filter({ hasText: '周报速写' }).first().click()
  const link = consolePage.locator('a[href="' + yaji + target + '"]').first()
  await link.waitFor()
  const context = consolePage.context()
  const seen = new Set()
  const record = req => {
    const url = new URL(req.url())
    seen.add(url.origin + url.pathname)
    if (url.origin === yaji && url.pathname === '/api/auth/oidc/start' && url.searchParams.get('return_to') === target) {
      seen.add('target')
    }
  }
  context.on('request', record)
  stage = '从市场点击原链接，经 oiam 自动确认后检查版本和私有作品'
  const [tab] = await Promise.all([context.waitForEvent('page'), link.click()])
  const owner = await member(tab)
  context.off('request', record)
  assert(seen.has('target') && seen.has(issuer + '/authorize') && seen.has(cloud + '/api/v1/auth/oiam/confirm') &&
    !seen.has(cloud + '/login') && !seen.has(yaji + '/oauth/authorize'), '市场点击经 oiam 免登，无重复登录和外层授权')
  assert(await link.getAttribute('href') === yaji + target, '原始分享链接未改变')
  assert(await status(tab, privateAPI) === 200, '作者可以读取私有作品')

  stage = '验证第二台设备与目录账号的身份映射'
  const second = await fromYaji('owner')
  assert(second.id === owner, '两个设备对应同一成员')
  const ldap = await fromYaji('ldap')
  const uni = await fromYaji('unigate')
  assert(ldap.id === uni.id && ldap.id !== owner, '模拟 LDAP 和 UniGate 同人，独立于本地作者')
  assert(await status(uni.page, privateAPI) === 404, '目录用户不可见作者私稿')

  stage = '通过并蒂莲控制台退出并检查设备隔离'
  await consolePage.goto(cloud + '/console')
  const [logout] = await Promise.all([
    consolePage.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/auth/logout' && r.request().method() === 'POST'),
    consolePage.locator('button:has(svg.lucide-log-out)').click(),
  ])
  assert(logout.ok(), '并蒂莲已确认退出')
  assert(await status(tab, '/api/me') === 401, '当前设备的雅集会话失效')
  assert(await status(second.page, privateAPI) === 200, '另一设备仍可读取本人私稿')
}

async function main() {
  for (const site of [cloud, issuer, yaji]) {
    if (new URL(site).origin !== site) throw new Error('port')
  }
  const file = env.OIAM_M2_ACCOUNTS_FILE
  if (statSync(file).mode & 0o077) throw new Error('permissions')
  const credentials = JSON.parse(readFileSync(file, 'utf8'))
  const pins = ['ai-cloud-auth', 'oiam', 'yaji'].map(publicKeyPin).join(',')
  const require = createRequire(new URL('../../ai-cloud/frontend/package.json', import.meta.url))
  const { chromium } = require('playwright-core')
  stage = '启动临时 Chrome'
  const browser = await chromium.launch({
    ...(env.OIAM_TEST_CHROME ? { executablePath: env.OIAM_TEST_CHROME } : { channel: 'chrome' }),
    args: ['--no-proxy-server', '--ignore-certificate-errors-spki-list=' + pins],
  })
  try {
    await run(browser, credentials)
  } finally {
    await browser.close()
  }
}

main().catch(error => {
  // Errors from a browser may contain callback URLs or form input.
  console.error('FAIL', stage, error.name)
  process.exitCode = 1
})
