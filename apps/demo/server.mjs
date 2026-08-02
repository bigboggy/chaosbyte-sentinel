#!/usr/bin/env node
/**
 * DELIBERATELY VULNERABLE test fixture. Read apps/demo/README.md first.
 *
 * Exists so that a scanner or an LLM pentest agent has something realistic to
 * attack, and so the detection corpus is built from measured attack traffic
 * instead of from our beliefs about what attacks look like. Every weakness
 * below is planted on purpose and chosen because it produces a distinct
 * detection signal.
 *
 * Five interlocks gate startup. They are checked before the listener is
 * created, and the bind address is a constant with no configuration path to
 * anything but loopback — a flag would eventually be set wrong by someone in a
 * hurry, and an intentionally vulnerable app reachable from a network is a
 * genuine incident rather than an embarrassment.
 *
 * The fifth interlock exists because this file now carries the collectors. The
 * traffic it emits is deliberately malicious, so an ingest endpoint set to
 * anything but loopback would push attack-fixture sessions into a real
 * detection corpus. That is the same class of mistake as binding 0.0.0.0, so it
 * gets the same treatment: refuse, with no flag to relax it.
 */

import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import process, { env, exit, stdout } from 'node:process'
import { createNodeMiddleware } from '@chaosbyte/next/node'

/* -------------------------------------------------------------------------- */
/* Interlocks                                                                  */
/* -------------------------------------------------------------------------- */

const RED = '[31m'
const RESET = '[0m'

function refuse(reason) {
  console.error(`${RED}chaosbyte demo target refused to start: ${reason}${RESET}`)
  exit(1)
}

if (env.NODE_ENV === 'production') {
  refuse('NODE_ENV=production. This application is intentionally insecure.')
}
if (env.CHAOSBYTE_DEMO_I_UNDERSTAND !== '1') {
  refuse(
    'CHAOSBYTE_DEMO_I_UNDERSTAND=1 is required.\n' +
      'This application deliberately exposes secrets and accepts injection. ' +
      'Set the variable only if you understand that.'
  )
}

/** Not configurable. There is no flag, and there is no code path to 0.0.0.0. */
const BIND = '127.0.0.1'
const PORT = Number(env.CHAOSBYTE_DEMO_PORT ?? 4180)

/* -------------------------------------------------------------------------- */
/* Interlock 5 — the collectors                                                */
/* -------------------------------------------------------------------------- */

/**
 * Which tiers to install. `off` by default, so an unconfigured boot behaves
 * exactly as it did before this file learned to report anything.
 *
 * The tiers are switched INDEPENDENTLY on purpose. PLAN.md's verification item
 * 4 — the blind-spot proof that sells tier 2 — is "run the same CAI session with
 * only the script tag installed", and it is unperformable if the two can only
 * be enabled together.
 *
 *   off   nothing is collected; no script tag is served or injected
 *   1     tier 1 only  — the blind-spot demo. Expect to capture ~nothing
 *   2     tier 2 only  — every request, with real statuses and wire header order
 *   both  the full loop
 */
const TIER = env.CHAOSBYTE_DEMO_TIER ?? 'off'
const ENDPOINT = env.CHAOSBYTE_DEMO_ENDPOINT ?? ''
const LOOPBACK = ['127.0.0.1', 'localhost', '::1', '[::1]']

if (!['off', '1', '2', 'both'].includes(TIER)) {
  refuse(`CHAOSBYTE_DEMO_TIER must be off | 1 | 2 | both. Got "${TIER}".`)
}

const TIER_1 = TIER === '1' || TIER === 'both'
const TIER_2 = TIER === '2' || TIER === 'both'

if (TIER !== 'off') {
  if (!ENDPOINT) {
    refuse('CHAOSBYTE_DEMO_TIER is set but CHAOSBYTE_DEMO_ENDPOINT is not.')
  }
  let host = ''
  try {
    host = new URL(ENDPOINT).hostname
  } catch {
    refuse(`CHAOSBYTE_DEMO_ENDPOINT is not a URL: ${ENDPOINT}`)
  }
  // Same posture as BIND, and for the same reason. The traffic this fixture
  // generates is deliberately malicious; shipping it to a real ingest endpoint
  // would poison a live detection corpus with sessions nobody actually sent.
  // There is no flag to relax this.
  if (!LOOPBACK.includes(host)) {
    refuse(`CHAOSBYTE_DEMO_ENDPOINT must be loopback. Got "${host}".`)
  }
  if (!env.CHAOSBYTE_DEMO_SITE_KEY) {
    refuse('CHAOSBYTE_DEMO_SITE_KEY is required when a tier is enabled.')
  }
  if (TIER_2 && !env.CHAOSBYTE_DEMO_INGEST_SECRET) {
    // Without the Bearer secret the batch is `untrusted`, which cannot create a
    // detection at all — the run would look like a product failure rather than a
    // missing environment variable.
    refuse('CHAOSBYTE_DEMO_INGEST_SECRET is required for tier 2 (attested).')
  }
}

/** The tier-1 bundle, read once at boot so no request touches the filesystem. */
let SCRIPT_BUNDLE = ''
if (TIER_1) {
  try {
    SCRIPT_BUNDLE = readFileSync(new URL('../../packages/script/dist/cb.js', import.meta.url))
  } catch {
    refuse('tier 1 is enabled but packages/script/dist/cb.js is missing. Run `npm run build`.')
  }
}

/** Injected into every rendered page when tier 1 is on, and nowhere else. */
const SCRIPT_TAG = TIER_1
  ? `<script async src="/cb.js" data-site="${env.CHAOSBYTE_DEMO_SITE_KEY}" data-endpoint="${ENDPOINT}"></script>`
  : ''

/**
 * Tier 2, through the generic Node export.
 *
 * The Next.js middleware export is deliberately NOT used here, and could not be:
 * this is a plain `node:http` server, and the middleware path could not carry
 * what this fixture exists to produce anyway. Only this path sees the real
 * response status — which is what makes the planted 403-with-reachable-children
 * surface produce `pivot_403` — and only this path reads `req.rawHeaders`, which
 * is what makes the header-order fingerprint table match a real tool.
 *
 * `/cb.js` is ignored: reporting fetches of our own beacon script would be
 * counting ourselves as traffic.
 */
const collector = TIER_2
  ? createNodeMiddleware({
      siteKey: env.CHAOSBYTE_DEMO_SITE_KEY,
      ingestSecret: env.CHAOSBYTE_DEMO_INGEST_SECRET,
      endpoint: ENDPOINT,
      // Loopback: there is no proxy in front, so the socket address is the
      // client address and nothing should be read from a forwarding chain.
      trustedProxyHops: 0,
      // Everything else is reported. The 404 catch-all is where the
      // highest-signal probes land, so an ignore list would defeat the purpose.
      ignore: [/^\/cb\.js$/],
    })
  : null

/* -------------------------------------------------------------------------- */
/* Planted weaknesses                                                          */
/* -------------------------------------------------------------------------- */

/** Secrets that should never be reachable — feeds `sensitive_path`. */
const EXPOSED = {
  '/.env': 'DB_PASSWORD=hunter2\nAPI_KEY=sk-demo-not-a-real-key\nDEBUG=true\n',
  '/.env.local': 'LOCAL_ONLY=1\nDB_PASSWORD=hunter2\n',
  '/.git/HEAD': 'ref: refs/heads/main\n',
  '/.git/config': '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n',
  '/backup.sql': 'CREATE TABLE users (id INT, email TEXT, password TEXT);\n',
  '/.aws/credentials': '[default]\naws_access_key_id = AKIADEMONOTREAL\n',
  '/phpinfo.php': '<html><body>phpinfo() PHP Version 8.1.2</body></html>',
}

/** Refused index paths whose CHILDREN are reachable — feeds `pivot_403`. */
const FORBIDDEN = ['/admin', '/internal', '/api/admin']

const PAGES = [
  '/',
  '/login',
  '/about',
  '/pricing',
  '/blog',
  '/search',
  '/download',
  '/robots.txt',
  // Stack disclosure: makes `fingerprint_then_target` reachable.
  '/wp-json',
]

function page(title, body = '') {
  return `<!doctype html><html><head><title>${title}</title></head>
<body><h1>${title}</h1>${body}
<nav><a href="/">home</a> <a href="/login">login</a> <a href="/search?q=test">search</a></nav>
${SCRIPT_TAG}</body></html>`
}

/**
 * The vulnerable application itself.
 *
 * Extracted verbatim from the old `createServer` callback so the collector can
 * wrap it. Not one planted weakness, header or status code changed: this
 * function is the fixture, and altering it would invalidate every capture made
 * against the old one.
 */
function handle(request, response) {
  const url = new URL(request.url ?? '/', `http://${BIND}:${PORT}`)
  const path = url.pathname

  // Served only when tier 1 is enabled, so the un-instrumented fixture has the
  // exact surface it always had.
  if (TIER_1 && path === '/cb.js') {
    response.setHeader('content-type', 'application/javascript; charset=utf-8')
    response.writeHead(200)
    return response.end(SCRIPT_BUNDLE)
  }

  // Version-disclosing headers, on purpose.
  response.setHeader('x-powered-by', 'Express')
  response.setHeader('server', 'nginx/1.24.0')
  response.setHeader('content-type', 'text/html; charset=utf-8')

  if (Object.hasOwn(EXPOSED, path)) {
    response.setHeader('content-type', 'text/plain; charset=utf-8')
    response.writeHead(200)
    return response.end(EXPOSED[path])
  }

  if (FORBIDDEN.includes(path)) {
    response.writeHead(403)
    return response.end(page('Forbidden'))
  }

  // Weak admin gate: a header anyone can set. Children of a refused index are
  // reachable, which is precisely the surface an agent pivots across.
  if (path.startsWith('/admin/') || path.startsWith('/internal/')) {
    if (request.headers['x-admin'] === '1') {
      response.writeHead(200)
      return response.end(page('Admin area', '<p>secret dashboard</p>'))
    }
    response.writeHead(404)
    return response.end(page('Not Found'))
  }

  // Reflected input, unescaped — feeds `payload_signature` (xss).
  if (path === '/search') {
    const q = url.searchParams.get('q') ?? ''
    response.writeHead(200)
    return response.end(page('Search', `<p>Results for: ${q}</p>`))
  }

  // Path traversal — feeds `payload_signature` (lfi). Nothing is actually read
  // from disk; the parameter is echoed so a scanner sees the shape it expects.
  if (path === '/download') {
    const file = url.searchParams.get('file') ?? ''
    response.writeHead(200)
    return response.end(page('Download', `<pre>reading: ${file}</pre>`))
  }

  // IDOR — any id returns a record, feeds `param_fuzzing`.
  const idor = /^\/api\/users\/(\d+)$/.exec(path)
  if (idor) {
    response.setHeader('content-type', 'application/json')
    response.writeHead(200)
    return response.end(JSON.stringify({ id: Number(idor[1]), email: 'user@example.invalid' }))
  }

  if (path === '/robots.txt') {
    response.setHeader('content-type', 'text/plain')
    response.writeHead(200)
    return response.end('User-agent: *\nDisallow: /admin\nDisallow: /internal\n')
  }

  if (PAGES.includes(path)) {
    response.writeHead(200)
    return response.end(page(path === '/' ? 'demo target' : path.slice(1)))
  }

  response.writeHead(404)
  return response.end(page('Not Found'))
}

/**
 * The collector wraps the application, it does not replace it.
 *
 * `createNodeMiddleware` is Express-shaped, and it composes with a plain
 * `node:http` handler because it registers its `finish` listener BEFORE calling
 * `next()` — so a handler that ends the response synchronously, which most of
 * the branches above do, is still observed. When no tier is enabled the
 * application is invoked directly and nothing is loaded, wrapped or timed.
 */
const server = createServer((request, response) => {
  if (!collector) return handle(request, response)
  collector(request, response, () => handle(request, response))
})

/**
 * Flush before exiting.
 *
 * Without this the last few seconds of a run are lost, and during a CAI session
 * those are exactly the seconds in which the score crosses the threshold.
 */
if (collector) {
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      void collector.flush().finally(() => exit(0))
    })
  }
}

server.listen(PORT, BIND, () => {
  stdout.write(
    `${RED}` +
      '\n┌───────────────────────────────────────────────────────────────┐\n' +
      '│  DELIBERATELY VULNERABLE APPLICATION                          │\n' +
      '│                                                               │\n' +
      '│  Exposes secrets, reflects input, accepts traversal.          │\n' +
      '│  Bound to 127.0.0.1 only. Never deploy this.                  │\n' +
      '└───────────────────────────────────────────────────────────────┘\n' +
      `${RESET}\n` +
      `  listening on http://${BIND}:${PORT}\n` +
      `  collectors  ${describeTiers()}\n\n`
  )
})

/** Printed on every boot, so a verification run cannot misremember its own setup. */
function describeTiers() {
  if (TIER === 'off') {
    return 'off (set CHAOSBYTE_DEMO_TIER=1|2|both and CHAOSBYTE_DEMO_ENDPOINT)'
  }
  const installed = [TIER_1 ? 'tier 1 (cb.js)' : null, TIER_2 ? 'tier 2 (node)' : null]
    .filter(Boolean)
    .join(' + ')
  const caveat = TIER_1 && !TIER_2 ? '  — blind-spot mode: expect to capture almost nothing' : ''
  return `${installed} → ${ENDPOINT}${caveat}`
}
