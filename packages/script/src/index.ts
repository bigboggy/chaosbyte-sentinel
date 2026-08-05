import {
  EventQueue,
  attempt,
  clip,
  fitEvent,
  guard,
  now,
  randomId,
  redactPath,
  redactQuery,
  redactReferer,
  safeClientId,
  selectBrowserTransport,
  FIELD_CAPS,
  type TrafficEvent,
} from '@chaosbyte/core'

/**
 * Tier 1 — the browser collector (`cb.js`).
 *
 * Installed by copy-pasting one script tag. Thirty seconds of work, zero risk
 * to the host page, and it deliberately CANNOT see the attacks the product
 * exists to catch: CAI and friends drive curl, nuclei and ffuf, none of which
 * execute JavaScript. That blind spot is the point — the script proves the
 * product works on real traffic and then tells the customer, in their own
 * dashboard, exactly what it is unable to see.
 *
 * It also does one thing tier 2 cannot: it sets the marker cookie that makes
 * `no_js_execution` measurable. The script never *asserts* anything about that
 * cookie — the customer's own server observes it — which is what keeps the
 * signal unforgeable by anyone holding the public site key.
 */

interface ScriptConfig {
  siteKey: string
  endpoint: string
  /**
   * `none` (default) keeps the id in memory for the page load only.
   * `local` persists it, which is terminal-storage access under ePrivacy
   * Art. 5(3) and therefore the CUSTOMER's consent event, not ours.
   */
  storage: 'none' | 'local'
  /** Wait for `window.chaosbyte.start()` instead of starting on load. */
  manual: boolean
  respectDnt: boolean
}

/** Execution marker. Its entire content is "a browser ran this script". */
const JS_COOKIE = 'cb_js'

/**
 * Client-id cookie. ONE spelling, shared with both tier-2 collectors.
 *
 * The id used to live only in `localStorage`, which is never sent to a server,
 * while tier 2 read a cookie named `cb.cid` that nothing anywhere wrote. So
 * `event.clientId` on tier 2 was permanently undefined and the tier-1 ↔ tier-2
 * join the wire format is built around did not exist. Underscore rather than
 * dot because `cb_js` set the convention and the API-side comments already used
 * `cb_cid`; three spellings of one identifier was how it stayed invisible.
 */
const CID_COOKIE = 'cb_cid'
const CID_COOKIE_RE = /(?:^|;\s*)cb_cid=([^;]*)/

const CLIENT_ID_KEY = 'cb_cid'
/** Read for one release so ids persisted under the old key are not orphaned. */
const LEGACY_CLIENT_ID_KEY = 'cb.cid'

/**
 * Persistent-mode cookie lifetime.
 *
 * 180 days, not a year: `clientId` may only ever MERGE actor sessions and never
 * split them, so continuity beyond a browsing session buys detection very
 * little, and the shorter lifetime is the number that is easier to defend.
 */
const CID_MAX_AGE = 15_552_000

/* -------------------------------------------------------------------------- */
/* Configuration                                                               */
/* -------------------------------------------------------------------------- */

const readConfig = guard(
  'script.readConfig',
  (): ScriptConfig | null => {
    const script =
      document.currentScript ?? document.querySelector<HTMLScriptElement>('script[data-site]')
    if (!script) return null

    const siteKey = script.getAttribute('data-site')
    if (!siteKey) return null

    // The endpoint defaults to the origin the script itself was served from,
    // so a customer who proxies cb.js through their own domain — the real
    // answer to content blockers — gets first-party ingest for free.
    const src = script.getAttribute('src') ?? ''
    let endpoint = script.getAttribute('data-endpoint') ?? ''
    if (!endpoint && src) {
      try {
        endpoint = new URL('/api/v1/ingest', new URL(src, location.href)).toString()
      } catch {
        endpoint = ''
      }
    }
    if (!endpoint) return null

    return {
      siteKey,
      endpoint,
      storage: script.getAttribute('data-storage') === 'local' ? 'local' : 'none',
      manual: script.getAttribute('data-consent') === 'manual',
      respectDnt: script.getAttribute('data-respect-dnt') === 'true',
    }
  },
  null
)

/* -------------------------------------------------------------------------- */
/* Client id                                                                   */
/* -------------------------------------------------------------------------- */

let memoryClientId: string | null = null

/** Read one cookie without throwing on a host that has replaced `document`. */
function readClientIdCookie(): string | null {
  try {
    return CID_COOKIE_RE.exec(document.cookie)?.[1] ?? null
  } catch {
    return null
  }
}

/**
 * A pseudonymous per-visitor id.
 *
 * Defaults to NOT persisting. Writing to terminal equipment is a consent event
 * under ePrivacy Art. 5(3) that the CUSTOMER must have obtained — we cannot
 * obtain it on their behalf, and defaulting to persistence would be quietly
 * making that decision for them. The detection engine treats `clientId` as an
 * attribute rather than an identity key, so this costs session-merging
 * convenience and nothing security-relevant.
 *
 * In the default mode the id is now seeded from the SESSION cookie rather than
 * regenerated per page load. That change is what makes the field work at all:
 * a value that differs on every navigation correlates nothing, so mirroring the
 * old per-load memory id into a cookie would have been a cookie for nothing.
 * A session cookie is the same storage medium, scope and lifetime as the
 * `cb_js` marker this script already sets unconditionally, so it adds no
 * consent event that was not already there.
 */
const clientId = guard(
  'script.clientId',
  (config: ScriptConfig): string => {
    if (memoryClientId) return memoryClientId

    if (config.storage === 'local') {
      try {
        const stored =
          localStorage.getItem(CLIENT_ID_KEY) ?? localStorage.getItem(LEGACY_CLIENT_ID_KEY)
        const valid = safeClientId(stored)
        if (valid) {
          memoryClientId = valid
          return valid
        }
      } catch {
        // Storage disabled or full — fall through.
      }
    }

    memoryClientId = safeClientId(readClientIdCookie()) ?? randomId()

    if (config.storage === 'local') {
      try {
        localStorage.setItem(CLIENT_ID_KEY, memoryClientId)
      } catch {
        // Storage disabled or full — the cookie still carries it.
      }
    }

    return memoryClientId
  },
  ''
)

/**
 * Write both cookies tier 2 reads, from one place, at one moment.
 *
 * ONE write site on purpose: two cookies written from two functions is two
 * places to audit for a consent question that has exactly one answer. Both are
 * first-party, `SameSite=Lax`, `Secure` on https, and carry no `Domain` — a
 * `Domain=.example.com` would broadcast the id to every subdomain including
 * ones the customer does not control.
 *
 * They stay SEPARATE rather than being merged into one value. `cb_js` is an
 * observation the customer's own server makes about whether a browser ran this
 * script, and is the whole basis of `no_js_execution`; `cb_cid` is a
 * visitor-supplied attribute the identity layer explicitly refuses to key on.
 * Two facts at two trust levels get two cookies.
 *
 * Lifetime tracks `data-storage`, which is already the customer's declared
 * posture: session-scoped by default, persistent only where they have said
 * persistence is allowed.
 */
const markExecuted = guard(
  'script.markExecuted',
  (config: ScriptConfig): void => {
    const secure = location.protocol === 'https:' ? ';Secure' : ''
    document.cookie = `${JS_COOKIE}=1;path=/;SameSite=Lax${secure}`
    const age = config.storage === 'local' ? `;Max-Age=${CID_MAX_AGE}` : ''
    document.cookie = `${CID_COOKIE}=${clientId(config)};path=/;SameSite=Lax${secure}${age}`
  },
  undefined
)

/* -------------------------------------------------------------------------- */
/* Automation signals                                                          */
/* -------------------------------------------------------------------------- */

/**
 * Cheap headless / automation tells.
 *
 * Sent as query-shaped metadata on the pageview rather than as a verdict: the
 * server decides what they mean. Each one is individually defeatable — the
 * value is in the combination, and in the fact that a tool has to know to
 * defeat them at all.
 */
const automationSignals = guard(
  'script.automationSignals',
  (): Record<string, string> => {
    const signals: Record<string, string> = {}
    if (navigator.webdriver) signals.wd = '1'
    if (!('chrome' in window) && /Chrome\//.test(navigator.userAgent)) signals.nochrome = '1'
    if (navigator.plugins && navigator.plugins.length === 0) signals.noplugins = '1'
    if (navigator.languages && navigator.languages.length === 0) signals.nolang = '1'
    if (typeof navigator.hardwareConcurrency === 'number' && navigator.hardwareConcurrency === 0) {
      signals.nocpu = '1'
    }
    return signals
  },
  {}
)

/* -------------------------------------------------------------------------- */
/* Bootstrap                                                                   */
/* -------------------------------------------------------------------------- */

let queue: EventQueue | null = null
let started = false

/** Dedupe key of the last captured pageview: pathname + search, never just path. */
let lastUrl = ''

/**
 * Full href of the last CAPTURED page — i.e. the referer of the next one.
 *
 * Tracked in module scope rather than passed in from the history patch because
 * `popstate` fires only AFTER the URL has already changed and has no "from" to
 * offer. One variable covers pushState, replaceState and popstate uniformly,
 * and it gets the replaceState case right: a router rewriting a query parameter
 * has not navigated away from anything, so the previous page is still the
 * correct referer.
 */
let lastHref = ''

function buildPageview(config: ScriptConfig, referer: string): TrafficEvent | null {
  const url = new URL(location.href)
  const event: TrafficEvent = {
    ts: now(),
    seq: 0,
    kind: 'pageview',
    method: 'GET',
    path: redactPath(clip(url.pathname, FIELD_CAPS.path) ?? '/'),
    ua: clip(navigator.userAgent, FIELD_CAPS.ua),
    clientId: clientId(config),
  }

  const query = redactQuery(url.searchParams)
  const signals = automationSignals()
  const merged = { ...query, ...signals }
  if (Object.keys(merged).length > 0) event.query = merged

  const ref = clip(referer, FIELD_CAPS.referer)
  if (ref) event.referer = redactReferer(ref)

  return fitEvent(event)
}

const capture = guard(
  'script.capture',
  (config: ScriptConfig, referer: string): void => {
    if (!queue) return

    // A SPA can re-render without navigating, so a repeat of the same URL is not
    // a pageview. The key is pathname PLUS search: deduping on pathname alone
    // dropped every query-only navigation — `/search?q=a` → `/search?q=b` — which
    // is precisely the traffic `param_fuzzing` and `payload_signature` read, so
    // tier 1 was structurally blind on exactly the surface it can see best.
    const url = location.pathname + location.search
    if (url === lastUrl) return
    lastUrl = url

    const event = buildPageview(config, referer)
    if (event) queue.push(event)

    // Only after a captured pageview: a deduped call is not a navigation, so it
    // must not move the referer.
    lastHref = location.href
  },
  undefined
)

/**
 * Patch `history` so single-page navigations are observed.
 *
 * `popstate` alone misses `pushState`, which is how every SPA router
 * navigates. The original methods are called first and their return value
 * preserved, so a failure in our handler cannot break the host's routing.
 *
 * Calling the original FIRST is deliberate and stays. It does mean `location`
 * has already moved to the destination by the time the callback runs — measured:
 * with `location.href` at https://site.test/a, inside the patched callback it
 * already reads https://site.test/b. That is why the callback must not read
 * `location.href` as its referer, and why `lastHref` exists.
 */
const patchHistory = guard(
  'script.patchHistory',
  (onNavigate: () => void): void => {
    const wrap = (name: 'pushState' | 'replaceState') => {
      const original = history[name]
      if (typeof original !== 'function') return
      history[name] = function patched(this: History, ...args: Parameters<History['pushState']>) {
        const result = original.apply(this, args)
        attempt('script.historyPatch', onNavigate)
        return result
      }
    }
    wrap('pushState')
    wrap('replaceState')
    addEventListener('popstate', () => attempt('script.popstate', onNavigate))
  },
  undefined
)

const start = guard(
  'script.start',
  (): void => {
    if (started) return
    const config = readConfig()
    if (!config) return
    if (config.respectDnt && navigator.doNotTrack === '1') return

    started = true
    markExecuted(config)

    const transport = selectBrowserTransport(true)
    if (!transport) return

    queue = new EventQueue({
      endpoint: config.endpoint,
      siteKey: config.siteKey,
      tier: 'script',
      collector: '@chaosbyte/script@0.1.0',
      transport,
    })

    lastHref = document.referrer
    capture(config, document.referrer)
    // `lastHref` is read at CALL time, before `capture` overwrites it, so each
    // navigation records the page it came FROM. Passing `location.href` here —
    // which is what this line used to do — made every SPA pageview its own
    // referer, because `pushState` has already changed the URL by then.
    patchHistory(() => capture(config, lastHref))

    // `pagehide` rather than `unload`: `unload` is ignored on mobile Safari and
    // disqualifies the page from the back/forward cache everywhere else.
    addEventListener('pagehide', () => queue?.flushOnUnload())
    addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') queue?.flushOnUnload()
    })
  },
  undefined
)

/* -------------------------------------------------------------------------- */
/* Entry point                                                                 */
/* -------------------------------------------------------------------------- */

declare global {
  interface Window {
    chaosbyte?: { start: () => void }
  }
}

attempt('script.bootstrap', () => {
  window.chaosbyte = { start }
  const config = readConfig()
  // Manual mode collects nothing and stores nothing until the host calls
  // start(), so a customer can gate us behind their consent manager.
  if (config && !config.manual) start()
})
