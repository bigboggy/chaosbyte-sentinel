import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { Window } from 'happy-dom'
import type { TrafficEvent } from '../packages/core/src/index.js'

/**
 * Tier 1, against the BUILT `cb.js`.
 *
 * The built artefact rather than the source, for the same reason
 * `hostile_globals.spec.ts` uses it: an IIFE that reads `document.currentScript`
 * and patches `history` is not the same program as its TypeScript, and the
 * bundle is what a customer's visitors run.
 *
 * Nothing here existed before. `grep -rn 'cb.js' tests/` returned nothing, which
 * is why the self-referential SPA referer, the pathname-only dedupe and the
 * missing client-id cookie all survived.
 */

const BUNDLE = readFileSync(new URL('../packages/script/dist/cb.js', import.meta.url), 'utf8')

interface Harness {
  window: Window
  /** Everything the collector has handed to the transport so far. */
  events: () => TrafficEvent[]
  /** Force the queue out through `pagehide`, then settle. */
  flush: () => Promise<TrafficEvent[]>
  navigate: (url: string) => void
  cookies: () => Record<string, string>
  /** Raw `document.cookie` assignments, so ATTRIBUTES can be asserted. */
  cookieWrites: () => string[]
  close: () => void
}

/** Boot cb.js in a fresh DOM with the transport stubbed and storage observable. */
function boot(
  options: {
    url?: string
    referrer?: string
    storage?: 'none' | 'local'
    consent?: 'auto' | 'manual'
    respectDnt?: boolean
    doNotTrack?: string | null
    breakLocalStorage?: boolean
    cookie?: string
  } = {}
): Harness {
  const window = new Window({ url: options.url ?? 'https://site.test/a' })
  const document = window.document
  const captured: TrafficEvent[] = []

  // Deterministic transport. `selectBrowserTransport(true)` prefers
  // fetch-keepalive, so this is the only door out.
  Object.defineProperty(window, 'fetch', {
    configurable: true,
    writable: true,
    value: async (_url: unknown, init: { body?: string }) => {
      try {
        captured.push(...(JSON.parse(String(init.body)) as { events: TrafficEvent[] }).events)
      } catch {
        // A body we cannot parse is a failure the assertions will surface.
      }
      return new window.Response('', { status: 202 })
    },
  })
  // Beacon must be absent, or the queue may pick it and we see nothing.
  Object.defineProperty(window.navigator, 'sendBeacon', { configurable: true, value: undefined })

  if (options.referrer !== undefined) {
    Object.defineProperty(document, 'referrer', {
      configurable: true,
      get: () => options.referrer,
    })
  }
  if (options.doNotTrack !== undefined) {
    Object.defineProperty(window.navigator, 'doNotTrack', {
      configurable: true,
      get: () => options.doNotTrack,
    })
  }
  if (options.breakLocalStorage) {
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      get() {
        throw new Error('localStorage disabled by the user')
      },
    })
  }
  if (options.cookie) document.cookie = options.cookie

  // Record the raw assignments. happy-dom exposes only surviving name=value
  // pairs, so `Max-Age`, `SameSite` and `Secure` — the three attributes the
  // consent argument turns on — are otherwise unobservable.
  const cookieWrites: string[] = []
  // `cookie` lives somewhere up the Document prototype chain, not necessarily on
  // the immediate prototype — walk until it is found rather than assuming.
  let owner: object | null = document as unknown as object
  let descriptor: PropertyDescriptor | undefined
  while (owner && !descriptor) {
    descriptor = Object.getOwnPropertyDescriptor(owner, 'cookie')
    if (!descriptor) owner = Object.getPrototypeOf(owner) as object | null
  }
  if (!descriptor?.get || !descriptor.set) {
    // Fail loudly. A recorder that silently records nothing would make every
    // cookie-attribute assertion below pass vacuously.
    throw new Error('script_spa harness: could not find the document.cookie accessor')
  }
  const read = descriptor.get
  const write = descriptor.set
  Object.defineProperty(document, 'cookie', {
    configurable: true,
    get: () => read.call(document) as string,
    set: (value: string) => {
      cookieWrites.push(String(value))
      write.call(document, value)
    },
  })

  document.head.innerHTML =
    `<script data-site="cbp_live_test"` +
    ` data-endpoint="https://ingest.test/api/v1/ingest"` +
    ` data-storage="${options.storage ?? 'none'}"` +
    (options.consent === 'manual' ? ' data-consent="manual"' : '') +
    (options.respectDnt ? ' data-respect-dnt="true"' : '') +
    `></script>`

  window.eval(BUNDLE)

  const settle = () => new Promise<void>((resolve) => setTimeout(resolve, 0))

  return {
    window,
    events: () => captured,
    flush: async () => {
      window.dispatchEvent(new window.Event('pagehide'))
      await settle()
      return captured
    },
    navigate: (url: string) => window.history.pushState({}, '', url),
    cookies: () =>
      Object.fromEntries(
        document.cookie
          .split(';')
          .map((part) => part.trim())
          .filter(Boolean)
          .map((part) => {
            const eq = part.indexOf('=')
            return [part.slice(0, eq), part.slice(eq + 1)]
          })
      ),
    cookieWrites: () => cookieWrites,
    close: () => void window.close(),
  }
}

describe('SPA navigation records the page it came FROM', () => {
  it('does not make every pageview its own referer', async () => {
    // The defect: patchHistory calls the original first, so `location.href` has
    // ALREADY moved to the destination by the time the callback runs. Measured
    // in happy-dom: inside the patched pushState, href already reads /b.
    const app = boot({ url: 'https://site.test/a', referrer: 'https://google.test/' })
    app.navigate('/b')
    app.navigate('/c')
    const events = await app.flush()
    app.close()

    expect(events.map((event) => event.path)).toEqual(['/a', '/b', '/c'])
    expect(events[0]!.referer).toBe('https://google.test/')
    expect(events[1]!.referer).toBe('https://site.test/a')
    expect(events[2]!.referer).toBe('https://site.test/b')

    for (const event of events) {
      expect(event.referer).not.toContain(event.path === '/a' ? 'never' : `site.test${event.path}`)
    }
  })

  it('gives popstate a real referer too', async () => {
    // popstate fires only AFTER the URL has changed and has no "from" to offer,
    // which is why the referer is tracked in module scope rather than passed
    // through the history patch.
    const app = boot({ url: 'https://site.test/a', referrer: '' })
    app.navigate('/b')
    app.window.history.back()
    await new Promise((resolve) => setTimeout(resolve, 0))
    const events = await app.flush()
    app.close()

    const last = events.at(-1)!
    expect(last.path).toBe('/a')
    expect(last.referer).toBe('https://site.test/b')
  })
})

describe('dedupe is pathname PLUS search', () => {
  it('captures a query-only navigation', async () => {
    // Deduping on pathname alone dropped `/search?q=a` → `/search?q=b`, which is
    // exactly the traffic param_fuzzing and payload_signature read. Tier 1 was
    // blind on the one surface it can see better than the server.
    const app = boot({ url: 'https://site.test/search?q=a' })
    app.navigate('/search?q=b')
    app.navigate('/search?q=c')
    const events = await app.flush()
    app.close()

    expect(events).toHaveLength(3)
    expect(events.map((event) => event.query?.q)).toEqual(['a', 'b', 'c'])
  })

  it('still drops a re-render of the identical URL', async () => {
    const app = boot({ url: 'https://site.test/x' })
    app.navigate('/x')
    app.navigate('/x')
    const events = await app.flush()
    app.close()
    expect(events).toHaveLength(1)
  })
})

describe('the cb_cid cookie — the tier-1 ↔ tier-2 join', () => {
  it('is written alongside cb_js, as a hex id tier 2 will accept', async () => {
    const app = boot()
    const cookies = app.cookies()
    app.close()

    expect(cookies.cb_js).toBe('1')
    expect(cookies.cb_cid).toMatch(/^[0-9a-f]{32}$/)
  })

  it('matches the clientId on the beacon, or the join is decorative', async () => {
    const app = boot()
    const events = await app.flush()
    const cookies = app.cookies()
    app.close()
    expect(events[0]!.clientId).toBe(cookies.cb_cid)
  })

  it('is a SESSION cookie by default and touches no persistent storage', async () => {
    // Default `data-storage="none"`. A session cookie is the same medium, scope
    // and lifetime as the cb_js marker this script already set unconditionally,
    // so it adds no consent event that was not already there. Persisting one
    // would, which is why the lifetime tracks the customer's declared posture.
    const app = boot({ storage: 'none' })
    const write = app.cookieWrites().find((line) => line.startsWith('cb_cid='))!

    expect(write).not.toContain('Max-Age')
    expect(write).not.toContain('Expires')
    expect(app.window.localStorage.getItem('cb_cid')).toBeNull()
    expect(app.window.localStorage.getItem('cb.cid')).toBeNull()
    app.close()
  })

  it('carries the attributes the consent argument depends on', async () => {
    const secure = boot({ url: 'https://site.test/a' })
    const write = secure.cookieWrites().find((line) => line.startsWith('cb_cid='))!
    secure.close()

    expect(write).toContain(';path=/')
    expect(write).toContain(';SameSite=Lax')
    expect(write).toContain(';Secure')
    // No Domain, ever: `Domain=.example.com` would broadcast the id to every
    // subdomain, including ones the customer does not control.
    expect(write).not.toContain('Domain')

    const insecure = boot({ url: 'http://site.test/a' })
    const plain = insecure.cookieWrites().find((line) => line.startsWith('cb_cid='))!
    insecure.close()
    expect(plain).not.toContain('Secure')
  })

  it('persists only when the customer has said so, and only for 180 days', async () => {
    const app = boot({ storage: 'local' })
    const stored = app.window.localStorage.getItem('cb_cid')
    const write = app.cookieWrites().find((line) => line.startsWith('cb_cid='))!
    const cookies = app.cookies()
    app.close()

    expect(stored).toMatch(/^[0-9a-f]{32}$/)
    expect(cookies.cb_cid).toBe(stored)
    // 180 days, not a year: clientId may only ever MERGE actor sessions, so
    // continuity past a session buys detection very little.
    expect(write).toContain(';Max-Age=15552000')
  })

  it('never merges the two cookies into one value', async () => {
    // cb_js is an observation the customer's server makes; cb_cid is a
    // visitor-supplied attribute the identity layer refuses to key on. Two
    // facts at two trust levels get two cookies.
    const app = boot()
    const writes = app.cookieWrites()
    app.close()
    expect(writes.filter((line) => line.startsWith('cb_js=1'))).toHaveLength(1)
    expect(writes.filter((line) => line.startsWith('cb_cid='))).toHaveLength(1)
    expect(writes.find((line) => line.startsWith('cb_js='))).not.toContain('cb_cid')
  })

  it('is stable across page loads in the default mode', async () => {
    // THE assertion that makes the whole field work. A memory-only id
    // regenerated per page load correlates nothing, so mirroring it into a
    // cookie would have been a cookie for nothing.
    const first = boot()
    const id = first.cookies().cb_cid
    first.close()

    const second = boot({ cookie: `cb_cid=${id}` })
    const events = await second.flush()
    second.close()

    expect(id).toMatch(/^[0-9a-f]{32}$/)
    expect(events[0]!.clientId).toBe(id)
  })

  it('ignores a hostile cookie value instead of echoing it into evidence', async () => {
    const app = boot({ cookie: 'cb_cid=<script>alert(1)</script>' })
    const events = await app.flush()
    app.close()
    expect(events[0]!.clientId).toMatch(/^[0-9a-f]{32}$/)
    expect(events[0]!.clientId).not.toContain('script')
  })

  it('survives localStorage being disabled', async () => {
    const app = boot({ storage: 'local', breakLocalStorage: true })
    const events = await app.flush()
    app.close()
    expect(events[0]!.clientId).toMatch(/^[0-9a-f]{32}$/)
  })
})

describe('consent gates', () => {
  it('manual mode stores nothing and sends nothing until start() is called', async () => {
    // The customer's consent manager gate. It had no coverage at all.
    const app = boot({ consent: 'manual' })
    expect(app.cookies().cb_js).toBeUndefined()
    expect(app.cookies().cb_cid).toBeUndefined()
    expect(await app.flush()).toHaveLength(0)

    ;(app.window as unknown as { chaosbyte: { start: () => void } }).chaosbyte.start()
    expect(app.cookies().cb_cid).toMatch(/^[0-9a-f]{32}$/)
    expect(await app.flush()).toHaveLength(1)
    app.close()
  })

  it('respects Do Not Track when asked to', async () => {
    const app = boot({ respectDnt: true, doNotTrack: '1' })
    expect(app.cookies().cb_cid).toBeUndefined()
    expect(await app.flush()).toHaveLength(0)
    app.close()
  })
})

describe('what tier 1 reports', () => {
  it('marks the pageview kind and never invents a status', async () => {
    const app = boot()
    const events = await app.flush()
    app.close()
    expect(events[0]!.kind).toBe('pageview')
    expect(events[0]!.status).toBeUndefined()
    // Tier 1 cannot see request headers at all, so it must claim no ordering.
    expect(events[0]!.headerNames).toBeUndefined()
    expect(events[0]!.headerOrder).toBeUndefined()
  })

  it('carries automation tells as query-shaped metadata, not as a verdict', async () => {
    const app = boot()
    Object.defineProperty(app.window.navigator, 'webdriver', {
      configurable: true,
      get: () => true,
    })
    app.navigate('/automated')
    const events = await app.flush()
    app.close()
    expect(events.at(-1)!.query?.wd).toBe('1')
  })

  it('redacts a secret-shaped query value before it is queued', async () => {
    const app = boot({ url: 'https://site.test/p?session_token=abc123&page=2' })
    const events = await app.flush()
    app.close()
    expect(events[0]!.query?.session_token).toBe('[redacted]')
    expect(events[0]!.query?.page).toBe('2')
  })
})
