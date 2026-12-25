// Loopback-only public endpoints. No access logs or internal API proxy.
const fs = require('node:fs')
const http = require('node:http')
const https = require('node:https')
const path = require('node:path')
const [dir, dist, cloud, api, site, backend] = process.argv.slice(2)
for (const [name, origin, port] of [
  ['ai-cloud-auth', cloud, api],
  ['yaji', site, backend],
]) {
  const pem = (suffix) =>
    fs.readFileSync(path.join(dir, name + '-public' + suffix + '.pem'))
  const server = https.createServer(
    { cert: pem(''), key: pem('-key') },
    (req, res) => {
      const fail = (code) => {
        if (!res.headersSent) res.writeHead(code)
        res.end()
      }
      let url
      try {
        url = new URL(req.url, origin)
      } catch {
        return fail(400)
      }
      const p = url.pathname
      if (
        url.origin !== origin ||
        req.headers.host !== url.host ||
        p.startsWith('/internal') ||
        p.startsWith('/api/internal')
      )
        return fail(404)
      if (name === 'ai-cloud-auth' && !p.startsWith('/api/')) {
        let file = path.join(dist, p)
        if (!file.startsWith(dist + '/') || p === '/oiam.html') return fail(404)
        if (p === '/auth/oiam') {
          file = path.join(dist, 'oiam.html')
          res.setHeader('Referrer-Policy', 'no-referrer')
          res.setHeader(
            'Content-Security-Policy',
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
          )
        }
        if (!fs.statSync(file, { throwIfNoEntry: false })?.isFile())
          file = path.join(dist, 'index.html')
        const mime = {
          '.js': 'text/javascript',
          '.mjs': 'text/javascript',
          '.css': 'text/css',
          '.json': 'application/json',
          '.html': 'text/html; charset=utf-8',
          '.svg': 'image/svg+xml',
          '.woff2': 'font/woff2',
        }
        res.writeHead(200, {
          'Content-Type':
            mime[path.extname(file)] || 'application/octet-stream',
          'Cache-Control': 'no-store',
        })
        return fs
          .createReadStream(file)
          .on('error', () => res.destroy())
          .pipe(res)
      }
      const upstream = http.request(
        {
          host: '127.0.0.1',
          port,
          path: req.url,
          method: req.method,
          headers: {
            ...req.headers,
            'x-forwarded-proto': 'https',
            'x-forwarded-host': url.host,
          },
        },
        (r) => {
          res.writeHead(r.statusCode, r.headers)
          r.pipe(res)
        },
      )
      upstream.on('error', () => fail(502))
      res.on('close', () => upstream.destroy())
      req.pipe(upstream)
    },
  )
  server.listen(Number(new URL(origin).port), '127.0.0.1')
}
