// Launched only by handoff.py, from the ai-cloud frontend checkout.
import assert from 'node:assert/strict'
import { createHash, X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const fromUI = createRequire(resolve('package.json'))
const { chromium } = fromUI('playwright-core')
const { build } = await import(pathToFileURL(fromUI.resolve('vite')))
const { origin, token, interaction, cert } = JSON.parse(readFileSync(0, 'utf8'))
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/)
const pin = createHash('sha256')
  .update(new X509Certificate(readFileSync(cert)).publicKey.export({ type: 'spki', format: 'der' }))
  .digest('base64')

const entry = resolve('handoff-entry.js')
const bundle = await build({
  configFile: false,
  envDir: false,
  logLevel: 'silent',
  plugins: [{
    name: 'handoff-entry',
    resolveId(id) {
      if (id === 'handoff-entry') return entry
    },
    load(id) {
      if (id === entry) return `
        import React from 'react'
        import { createRoot } from 'react-dom/client'
        import { OrganizationConnectors } from '@/components/agent-capabilities/OrganizationConnectors'
        createRoot(document.getElementById('app')).render(React.createElement(OrganizationConnectors))
      `
    },
  }],
  resolve: { alias: { '@': resolve('src') } },
  esbuild: { jsx: 'automatic' },
  build: { write: false, rollupOptions: { input: 'handoff-entry' } },
})
const js = bundle.output.find(x => x.isEntry).code
const browser = await chromium.launch({
  channel: 'chrome',
  headless: true,
  args: [`--ignore-certificate-errors-spki-list=${pin}`],
})
try {
  const page = await browser.newPage({ locale: 'zh-CN' })
  const api = origin + '/api/v1/connectors'
  const requests = []
  await page.route('**/*', route => {
    const req = route.request()
    if (req.url() === origin + '/') return route.fulfill({
      contentType: 'text/html',
      body: '<!doctype html><meta charset=utf-8><link rel=icon href="data:,"><div id=app></div><script type=module src="/ui.js"></script>',
    })
    if (req.url() === origin + '/ui.js') return route.fulfill({
      contentType: 'text/javascript',
      body: js,
    })
    if (req.url() === api || req.url() === api + '/handoff') {
      requests.push(req.method())
      return route.continue()
    }
    return route.abort()
  })
  await page.addInitScript(({ origin, token }) => {
    if (location.origin === origin) localStorage.setItem('token', token)
  }, { origin, token })
  page.setDefaultTimeout(9000)
  await page.goto(origin + '/')
  await page.locator('summary').click()
  const site = page.getByRole('article').filter({ hasText: '仅授权 example-assistant 本次读取 雅集（art）的本人作品。' })
  const button = site.getByRole('button', { name: '确认本次授权' })
  assert(await button.isDisabled())
  await site.getByLabel('互动号').fill(interaction)
  const reply = page.waitForResponse(res => res.url() === api + '/handoff')
  await button.click()
  assert.equal((await reply).status(), 200)
  const code = await site.locator('[role=status] code').textContent()
  await site.getByRole('button', { name: '隐藏' }).click()
  assert.equal(await site.locator('code').count(), 0)
  assert.deepEqual(requests, ['GET', 'POST'])
  process.stdout.write(code)
} finally {
  await browser.close()
}
