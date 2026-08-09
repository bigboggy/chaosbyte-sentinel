import {
  WIRE_VERSION,
  attempt,
  clientIp,
  clip,
  fitEvent,
  guard,
  now,
  randomId,
  redactPath,
  redactQuery,
  redactReferer,
  safeClientId,
  safeHeaderNames,
  safeStringify,
  serverTransport,
  FIELD_CAPS,
  MAX_BATCH_EVENTS,
  // Imported rather than redeclared: the two collector shapes must not drift
  // apart on how much they are willing to hold.
  QUEUE_CAPACITY,
  type HeaderOrderSource,
  type IngestBatch,
  type TrafficEvent,
} from '@chaosbyte/core'

/**
 * Tier 2 — the server-side collector.
 *
 * This is the actual product. It sees every request the server sees, including
 * the ones no browser ever makes: `/.env`, `/.git/HEAD`, the 404 catch-all
 * where the highest-signal probes land. Tier 1 exists to sell this.
 *
 * THE EDGE CONSTRAINT, and why the queue is inverted here.
 *
 * Next.js middleware may run in an edge isolate: no `setTimeout` that outlives
 * the invocation, no guarantee the same isolate handles the next request, and
 * any promise not handed to `waitUntil` may be killed the moment the response
 * is returned. A conventional "buffer and flush on a timer" queue does not
 * merely perform badly there — it silently loses everything, because the
 * timer's isolate is gone before it fires.
 *
 * So the model is inverted. Each invocation builds its event, appends it to a
 * module-scope buffer, and then ALWAYS drains the entire buffer into one POST
 * handed to a scheduler. The buffer is never left with residue across
 * invocations; it exists only so that concurrent requests sharing one warm
 * isolate coalesce into a single request instead of N. Correctness does not
 * depend on the isolate surviving, only efficiency does.
 *
 * `createNodeMiddleware` (in `./node`) is the opposite environment — a
 * long-lived process — and uses the real timer-driven queue from core.
 *
 * TWO THINGS THIS TIER STRUCTURALLY CANNOT DO, stated here rather than left to
 * be discovered later:
 *
 *  1. It cannot see wire header order. In Next >= 15 the middleware parameter
 *     is a `NextRequest`, i.e. a Fetch `Request`, in BOTH the edge and the
 *     Node.js runtimes — and in Next 16, where the convention is renamed to
 *     `proxy.ts` and defaults to the Node runtime, the `runtime` option throws
 *     if you try to change it. The Fetch specification mandates sorted
 *     iteration of `Headers`, so `req.rawHeaders` is not reachable from here in
 *     any configuration. Events are stamped `headerOrder: 'sorted'` and the API
 *     declines to match them against its wire-order table. `headerOrderHeader`
 *     is the escape hatch.
 *  2. It cannot see the response status. See `createMiddleware`.
 */

/** Injected by `createMiddleware` when `correlate` is on. Read by `reportStatus`. */
export const RID_HEADER = 'x-cb-rid'
export const PATH_HEADER = 'x-cb-path'
export const METHOD_HEADER = 'x-cb-method'

/**
 * Default name of the header an upstream proxy uses to hand us the real wire
 * order. The `x-cb-` prefix is deliberate: the API's `normalizeHeaderNames`
 * drops every `x-cb-*` name before hashing, so the escape hatch cannot pollute
 * the fingerprint it exists to restore.
 */
export const DEFAULT_HEADER_ORDER_HEADER = 'x-cb-header-order'

export interface SentinelOptions {
  /** `cbp_live_…`. Public; travels in the body. */
  siteKey: string
  /** `cbs_live_…`. Server-side only. Its presence is what makes events attested. */
  ingestSecret?: string
  /** Absolute ingest URL. */
  endpoint: string
  /** Proxy hops that append to `x-forwarded-for`. One Caddy or one Vercel = 1. */
  trustedProxyHops?: number
  trustCloudflare?: boolean
  /** Paths never reported. Defaults cover Next.js internals and health checks. */
  ignore?: RegExp[]
  /**
   * Coalesce across a warm isolate before draining. Off by default: the
   * always-drain path is the one whose correctness does not depend on isolate
   * lifetime, and it is the safe thing to ship as a default.
   */
  batch?: { maxEvents: number }
  /**
   * Transport timeout. Delivery is scheduled off the response path, so this
   * bounds a background fetch rather than a customer's render — but a shorter
   * value still frees a serverless invocation sooner.
   */
  timeoutMs?: number
  /**
   * Header carrying an upstream-captured wire order, comma separated.
   *
   * The only way a hosted-Next customer gets `tool_fingerprint` at all, because
   * the runtime cannot produce wire order itself. One line in nginx/Caddy or a
   * CDN worker produces it; events then carry `headerOrder: 'proxy'`.
   *
   * OPT-IN, AND UNSET BY DEFAULT — deliberately, and this is a change. The
   * collectors used to fall back to `DEFAULT_HEADER_ORDER_HEADER` and read
   * `x-cb-header-order` off every inbound request whether or not the customer
   * had configured a proxy to write it. The name is published in this
   * package's README, nothing checked that the value came from a trusted
   * upstream, and the contents are pushed straight into `headerNames` and
   * stamped `headerOrder: 'proxy'`.
   *
   * So any visitor could send the header and choose their own fingerprint:
   * erase the real wire order that `tool_fingerprint` matches against, mint a
   * fresh identity per request, or wear another client's fingerprint. It also
   * put a VALUE from the request into `headerNames`, which the package
   * otherwise guarantees never happens.
   *
   * Setting this is now an explicit statement that a trusted upstream writes
   * the header and that untrusted requests cannot reach the app carrying it —
   * the same assumption `trustedProxyHops` already asks the customer to make
   * about `X-Forwarded-For`.
   */
  headerOrderHeader?: string
  /**
   * Scheduler for delivery, normally `after` from `next/server`.
   *
   * Passed in rather than imported so this package keeps its zero-dependency-
   * on-`next` property: a collector that imports the framework it instruments
   * cannot also be the Express collector, and pins a peer version for no gain.
   */
  /**
   * The callback may return a promise, and MUST be allowed to.
   *
   * This was typed `() => void`, which is the signature that made the delivery
   * bug invisible: handing back a promise looked like a type error, so the
   * implementation dropped it with `void run()` and Next awaited nothing. Next's
   * own `after` accepts `() => void | Promise<void>` and awaits what it gets.
   */
  after?: (fn: () => void | Promise<void>) => void
  /**
   * Propagate a correlation id to the render layer so a deferred 401/403/404
   * can be rejoined to the request that produced it. Requires `nextResponse`.
   *
   * OFF BY DEFAULT because it changes the middleware's return value from
   * `undefined` to a `NextResponse`. That is the documented, non-routing-
   * affecting use of `NextResponse.next({ request: { headers } })`, but it is
   * still the difference between "this collector cannot touch the request" and
   * "this collector adds three headers to it", and that is the customer's call.
   */
  correlate?: boolean
  /** `NextResponse` from `next/server`. Only read when `correlate` is on. */
  nextResponse?: NextResponseLike
}

const DEFAULT_IGNORE = [/^\/_next\//, /^\/__nextjs/, /^\/favicon\.ico$/, /^\/api\/health$/]

/**
 * Marker cookie set by the tier-1 script. Its presence is `jsExec`.
 *
 * Anchored rather than a substring test: `'xcb_js=1'.includes('cb_js=1')` is
 * true, so the old check read a marker cookie out of any cookie whose name
 * merely ended in `cb_js`. It fails in the suppressing direction — a false
 * `jsExec: true` switches `no_js_execution` OFF — but a signal that can be
 * turned off by an unrelated cookie name is not a signal.
 */
const JS_COOKIE = /(?:^|;\s*)cb_js=1(?:\s*;|\s*$)/

/** Client-id cookie set by the tier-1 script. One spelling across both tiers. */
const CID_COOKIE = /(?:^|;\s*)cb_cid=([^;]*)/

/**
 * Module-scope coalescing buffer.
 *
 * Read the file header before assuming this is a queue. It is drained in the
 * same invocation that appends to it, every time. `reportStatus` shares it, so
 * a 404 flood coalesces into batches instead of one POST per probe.
 */
let pending: TrafficEvent[] = []
let seq = 0

/** Minimal structural types, so this package does not depend on `next`. */
interface MinimalRequest {
  method: string
  url: string
  headers: { get(name: string): string | null }
}
interface FetchEventLike {
  waitUntil(promise: Promise<unknown>): void
}
interface NextResponseLike {
  next(init?: { request?: { headers: Headers } }): unknown
}

/**
 * Build the wire event for one request.
 *
 * Header NAMES are captured and values never are — the ordering is the tool
 * fingerprint, and it is the one signal that survives a spoofed User-Agent.
 * What can honestly be claimed about that ordering is recorded in `headerOrder`.
 */
const buildEvent = guard(
  'next.buildEvent',
  (request: MinimalRequest, options: SentinelOptions): TrafficEvent | null => {
    const url = new URL(request.url)
    if ((options.ignore ?? DEFAULT_IGNORE).some((pattern) => pattern.test(url.pathname))) {
      return null
    }

    const names: string[] = []
    let headerOrder: HeaderOrderSource = 'sorted'

    // OPT-IN ONLY. See `SentinelOptions.headerOrderHeader`.
    const upstream = options.headerOrderHeader
      ? request.headers.get(options.headerOrderHeader)
      : null
    if (upstream) {
      attempt('next.headerOrderHeader', () => {
        for (const name of upstream.split(',')) names.push(name)
      })
      headerOrder = 'proxy'
    } else {
      // MEASURED, and the comment that stood here was wrong for the life of the
      // package. It claimed "`Headers` is iterable in insertion order, which for
      // an incoming request is wire order". The Fetch specification sorts on
      // iteration: a `Headers` filled host,user-agent,accept and one filled
      // accept,host,user-agent both iterate as accept,host,user-agent.
      //
      // The cost is exact. On the API side sha256('host|user-agent|accept')
      // truncated to 12 hex is e1a527ca6dfd, which is curl's real entry in the
      // generated fingerprint table; the alphabetised form hashes to
      // 1a11e4949212, which matches nothing. And matching nothing is the good
      // case — a brute force over all 65 535 subsets of a 16-name vocabulary
      // found two alphabetised SETS that collide with real entries: {host} with
      // nuclei, and {connection, host, user-agent} with nikto, whose captured
      // wire order happens to already be alphabetical. A sorted list is
      // therefore not a weak signal but a wrong one, and it is the `headerOrder`
      // field rather than any cleverness here that stops the server acting on it.
      const iterable = request.headers as unknown as Iterable<[string, string]>
      attempt('next.headerNames', () => {
        for (const [name] of iterable) names.push(name)
      })
    }

    const cookie = request.headers.get('cookie') ?? ''

    const event: TrafficEvent = {
      ts: now(),
      seq: 0,
      kind: 'request',
      method: clip(request.method, FIELD_CAPS.method) ?? 'GET',
      path: redactPath(clip(url.pathname, FIELD_CAPS.path) ?? '/'),
      ua: clip(request.headers.get('user-agent'), FIELD_CAPS.ua),
      // Observed, never asserted by the browser: this is what makes
      // `no_js_execution` unforgeable by a holder of the public site key.
      jsExec: JS_COOKIE.test(cookie),
    }

    // Paired, always. `headerOrder` describes `headerNames` and is meaningless
    // without it, so neither is ever set alone.
    const headerNames = safeHeaderNames(names)
    if (headerNames.length > 0) {
      event.headerNames = headerNames
      event.headerOrder = headerOrder
    }

    const referer = clip(request.headers.get('referer'), FIELD_CAPS.referer)
    if (referer) event.referer = redactReferer(referer)
    const contentType = clip(request.headers.get('content-type'), FIELD_CAPS.contentType)
    if (contentType) event.contentType = contentType

    const query = redactQuery(url.searchParams)
    if (Object.keys(query).length > 0) event.query = query

    // Carried so the API can join a tier-1 beacon to this request; it is an
    // attribute, never an identity key. Validated rather than merely clipped:
    // the value comes from a cookie the VISITOR sent and is rendered into
    // detection evidence, so it must not be able to carry a message.
    const clientId = safeClientId(CID_COOKIE.exec(cookie)?.[1])
    if (clientId) event.clientId = clientId

    // Resolved here rather than server-side because only the customer's
    // deployment knows how many proxies sit in front of it — and because the
    // server CANNOT do it: the ingest POST originates from the customer's own
    // infrastructure, so the connection address the API sees is identical for
    // every visitor. Sending this is the difference between per-actor scoring
    // and one actor per deployment.
    //
    // There is no socket address at this layer, so a request arriving with no
    // forwarding chain yields nothing and the field is omitted. That is honest:
    // the API then falls back to the connection address, which for this tier is
    // wrong, but is no worse than not sending the field at all.
    const ip = clip(
      clientIp(request.headers, '', {
        trustedProxyHops: options.trustedProxyHops,
        trustCloudflare: options.trustCloudflare,
      }),
      FIELD_CAPS.ip
    )
    if (ip) event.ip = ip

    // Minted unconditionally, so a customer who later turns on `correlate` or
    // adds a route-handler wrapper does not also have to redeploy middleware.
    event.rid = randomId(8)

    return fitEvent(event)
  },
  null
)

/**
 * Suppression state for this isolate.
 *
 * `EventQueue` — which the Node collector uses — consumes every action in the
 * response→action table. This path did not: it awaited the send and threw the
 * `SendResult` away, so a 401 from a mistyped `CHAOSBYTE_INGEST_SECRET` bought
 * one failed outbound fetch per inbound request, forever, from inside the
 * customer's request path. The server says "stop" precisely so that stops.
 *
 * Per-isolate rather than global, exactly like `pending`: a cold start
 * re-attempts once, which is the honest cost of not being able to persist
 * anything across isolates.
 */
let stopped = false
let holdUntil = 0

/**
 * Outbound deliveries currently open from this isolate.
 *
 * The breaker above closes the common case — a total outage — but it arms only
 * after a send has FAILED, and a transport timeout is several seconds long. In
 * the window before the first failure resolves, a busy route with the default
 * coalescing threshold of one opens a socket per inbound request with nothing
 * counting them. This is the hard ceiling: past it a batch is dropped rather
 * than queued, because queueing is what turns a slow endpoint into the host
 * application's memory problem.
 */
let inFlight = 0

/** Sockets this collector may hold open at once. */
const MAX_IN_FLIGHT = 6

/**
 * (rid, status) pairs already reported by this isolate.
 *
 * The render layer is not a place where "runs once per request" holds. On
 * Next 15.5, `app/not-found.tsx` executes TWICE for a real 404 — and, if it
 * reads `headers()`, once more on every SUCCESSFUL page render, because reading
 * a dynamic API makes the whole not-found boundary dynamic and Next then
 * renders it as part of the page tree. The second of those is not something a
 * collector can detect and the README no longer recommends the recipe that
 * causes it; the first is, and this is it.
 *
 * A plain insertion-ordered Map with a hard cap. The window that matters is one
 * request, so anything older than a few hundred requests ago is dead weight.
 */
const reported = new Map<string, true>()
const MAX_REPORTED = 512

function alreadyReported(rid: string, status: number): boolean {
  const k = `${rid}:${status}`
  if (reported.has(k)) return true
  reported.set(k, true)
  if (reported.size > MAX_REPORTED) {
    // Oldest first — Map preserves insertion order.
    const oldest = reported.keys().next()
    if (!oldest.done) reported.delete(oldest.value)
  }
  return false
}

/** Serialise and POST one batch. Never throws; failures are simply lost. */
async function deliver(events: TrafficEvent[], options: SentinelOptions): Promise<void> {
  if (events.length === 0) return
  const batch: IngestBatch = {
    v: WIRE_VERSION,
    siteKey: options.siteKey,
    tier: 'sdk',
    collector: '@chaosbyte/next@0.1.0',
    events,
  }
  const body = safeStringify(batch)
  if (body === null) return

  const transport = serverTransport(options.ingestSecret ?? null, options.timeoutMs)

  let result
  try {
    inFlight++
    result = await transport.send(options.endpoint, body)
  } catch {
    /**
     * ARM THE BREAKER. This used to return without touching `holdUntil`, on
     * the reasoning that "a network failure is not evidence about the
     * credential". True, and beside the point: it is the strongest available
     * evidence that the NEXT attempt will fail too.
     *
     * Without it, and with the default coalescing threshold of one, an ingest
     * outage meant one outbound socket per inbound request for as long as the
     * outage lasted, each held open until the transport timeout. Driven inside
     * a `ulimit -n 1024` process that reached EMFILE, at which point the host
     * application's own database connections started failing — telemetry
     * taking down the customer's site, which is the one outcome this package
     * exists to make impossible.
     *
     * A flat minute, matching the `backoff` arm below and for the same reason:
     * there is no durable failure count across isolates to escalate.
     */
    holdUntil = now() + 60_000
    return
  } finally {
    inFlight--
  }

  const { action, retryAfterMs } = result.decision
  switch (action) {
    case 'stop':
    case 'stop_permanently':
      // Wrong credential, or this build is too old. More requests cannot help
      // and only add load to a service that has already refused.
      stopped = true
      pending = []
      return
    case 'hold':
    case 'hold_day':
      holdUntil = now() + retryAfterMs
      return
    case 'backoff':
      // 5xx with no Retry-After. A flat minute rather than the queue's
      // escalating ladder: there is no durable failure count across isolates
      // to escalate, and guessing longer would silence a site through a blip.
      holdUntil = now() + (retryAfterMs || 60_000)
      return
    default:
      return
  }
}

/**
 * Hand a delivery to whatever will outlive this invocation.
 *
 * Preference order, and the reason for it: `after` is the only mechanism
 * defined to run once the response is finished on every Next deployment target;
 * `waitUntil` extends the invocation but exists only where a `FetchEvent` was
 * handed to us; bare fire-and-forget works in a long-lived process and may be
 * killed early on a serverless one.
 *
 * Being killed early loses the batch. That is the correct failure for
 * at-most-once telemetry — the alternative, awaiting, adds our network latency
 * to a customer's response, which is the thing this package promises never to do.
 */
function schedule(
  run: () => Promise<void>,
  options: SentinelOptions,
  fetchEvent?: FetchEventLike
): void {
  if (typeof options.after === 'function') {
    // `run` is invoked at most once from here. If `after` itself throws we DROP
    // rather than fall through to a second path: at-most-once is a contract, and
    // a duplicated batch corrupts exactly the rate-shaped signals the product
    // depends on.
    attempt('next.schedule.after', () => {
      /**
       * RETURN the promise. `void run()` handed Next a callback that returns
       * `undefined`, and Next's AfterContext does `await callback()` — so it
       * awaited nothing, `onIdle()` resolved immediately, and the platform's
       * `waitUntil` settled before the ingest POST had left the machine. On a
       * long-lived server the request finished anyway and the bug was
       * invisible; on a serverless target the invocation is frozen or killed at
       * that point, so tier 2 — the actual product — delivered nothing at all
       * and reported no error. Measured against real Next 15: waitUntil
       * resolved at 10 ms with zero ingest hits; the POST only arrived at
       * 1511 ms, and only because the harness process happened to stay alive.
       */
      options.after?.(() => run())
    })
    return
  }

  // Created exactly once, before any handover can fail.
  const promise = run()
  if (fetchEvent && typeof fetchEvent.waitUntil === 'function') {
    attempt('next.schedule.waitUntil', () => fetchEvent.waitUntil(promise))
  }
  void promise
}

/** Take the buffer and ship it, once the coalescing threshold is reached. */
function drain(options: SentinelOptions, fetchEvent?: FetchEventLike): void {
  // Checked HERE rather than inside `deliver` so a suppressed collector does
  // not pay for a scheduler handover and a JSON serialisation per request.
  if (stopped) {
    pending = []
    return
  }
  /**
   * TRIM WHILE HELD, rather than returning and letting the buffer grow.
   *
   * This returned early and `recordRequest`/`reportStatus` kept pushing, so
   * `pending` had no cap of any kind — no event count, no byte budget, no age.
   * The core `EventQueue` has had a 500-event ring since the beginning; this
   * shape was written separately and never got one. The hold that exposes it is
   * not exotic either: the API's own daily-quota response asks for silence
   * until the next UTC day, so a customer who exhausts their quota at 01:00
   * buys 23 hours of unbounded accumulation inside their own web server.
   * Measured at ~395 B/event: 400k events, 151 MB of RSS, still climbing.
   *
   * Oldest-out, matching `EventQueue.push`, and for the same reason: a detector
   * needs the recent traffic, and dropping the newest goes blind exactly when
   * the site is busiest.
   */
  if (pending.length > QUEUE_CAPACITY) {
    pending = pending.slice(pending.length - QUEUE_CAPACITY)
  }
  if (now() < holdUntil) return

  // A slow endpoint must not become an unbounded socket count. Events stay
  // buffered (bounded above) and the next request drains them.
  if (inFlight >= MAX_IN_FLIGHT) return

  const threshold = options.batch?.maxEvents ?? 1
  if (pending.length < threshold) return

  // Take the whole buffer and reset it BEFORE anything can await, so a
  // concurrent invocation on the same isolate cannot send these twice.
  const batch = pending.splice(0, MAX_BATCH_EVENTS)
  pending = pending.slice(0)

  schedule(() => deliver(batch, options), options, fetchEvent)
}

/**
 * Record one request and hand the delivery off.
 *
 * Returns immediately with the correlation id, or null. The customer's response
 * is never delayed by us: the only thing that happens inline is building a small
 * object and appending it to an array.
 */
export const recordRequest = guard(
  'next.recordRequest',
  (
    request: MinimalRequest,
    event: FetchEventLike | undefined,
    options: SentinelOptions
  ): string | null => {
    const built = buildEvent(request, options)
    if (!built) return null

    built.seq = ++seq
    pending.push(built)
    drain(options, event)

    return built.rid ?? null
  },
  null
)

/**
 * Attach the correlation headers without changing routing.
 *
 * `NextResponse.next({ request: { headers } })` is the documented way to add
 * request headers from middleware; it continues the chain untouched. All three
 * names are `x-cb-*`, which the API drops before hashing header order, so adding
 * them cannot corrupt the fingerprint of the very request they describe.
 */
const correlated = guard(
  'next.correlate',
  (request: MinimalRequest, rid: string, options: SentinelOptions): unknown => {
    if (!options.nextResponse) return undefined
    const headers = new Headers(request.headers as unknown as HeadersInit)
    headers.set(RID_HEADER, rid)
    headers.set(PATH_HEADER, new URL(request.url).pathname)
    headers.set(METHOD_HEADER, request.method)
    return options.nextResponse.next({ request: { headers } })
  },
  undefined
)

/**
 * The exported middleware factory.
 *
 * ```ts
 * // middleware.ts (Next 15) — or proxy.ts, exporting `proxy`, in Next 16
 * export const middleware = createMiddleware({ siteKey: '…', endpoint: '…' })
 * export const config = { matcher: '/:path*' }
 * ```
 *
 * The matcher deliberately covers everything: the 404 catch-all is where the
 * highest-signal probes land, and a matcher that only covers real routes would
 * miss every one of them.
 *
 * WHAT THIS ALONE CANNOT GIVE YOU, said plainly, because the gap is not
 * recoverable and pretending otherwise wastes a customer's time.
 *
 * Middleware runs BEFORE the route resolves, so it never learns the status. 401
 * and 403 are invisible to it, and `pivot_403` — a refusal followed within
 * seconds by a sibling path, one of the three signals a per-request WAF
 * structurally cannot produce — CANNOT FIRE from the middleware on its own. No
 * option on this object changes that. It is a property of where Next runs this
 * code, not of how this code is written.
 *
 * To make it fire, the status has to come from a layer that knows it:
 *
 *   - a route handler          → `reportStatus(h, '', res.status, opts)`
 *   - `app/[...unmatched]/route.ts` for 404s. NOT `app/not-found.tsx`: reading
 *     `headers()` there makes the not-found boundary dynamic, and Next then
 *     renders it once for EVERY successful page and twice for a real 404. See
 *     the README section, and `alreadyReported` for the half of that a
 *     collector can actually defend against
 *   - `unauthorized()` / `forbidden()` and their file conventions, if the
 *     customer has `experimental.authInterrupts` on — still experimental
 *     upstream, so treat it as opportunistic rather than as the plan
 *   - or `createNodeMiddleware` from `./node` on a custom server, which sees
 *     the true status of every request and needs none of the above
 *
 * Turn on `correlate` so those deferred statuses can be rejoined to the request
 * that produced them; without it they arrive as unattached observations.
 */
export function createMiddleware(options: SentinelOptions) {
  return function middleware(request: MinimalRequest, event?: FetchEventLike): unknown {
    const rid = recordRequest(request, event, options)

    // Returning undefined lets Next.js continue the chain untouched. This
    // middleware never rewrites, redirects or blocks — a telemetry collector
    // that can change routing is a telemetry collector that can break a site.
    if (!options.correlate || !rid) return undefined
    return correlated(request, rid, options)
  }
}

/**
 * Report a status observed after the route resolved.
 *
 * SYNCHRONOUS AND VOID BY DESIGN. The previous shape of this entry point was an
 * unguarded `async function` that did `await deliver(...)` inline in the
 * customer's 404 render, against a transport with a five-second timeout — a
 * telemetry call that could add five seconds to somebody's page, and that threw
 * straight into their render if a host object misbehaved. Returning void removes
 * the foot-gun structurally rather than documenting it; the `guard` wrapper
 * removes the other half.
 *
 * ```ts
 * // app/admin/route.ts
 * import { headers } from 'next/headers'
 * import { after } from 'next/server'
 * import { reportStatus } from '@chaosbyte/next'
 *
 * export async function GET() {
 *   const h = await headers()
 *   after(() => reportStatus(h, '', 403, sentinel))
 *   return new Response('Forbidden', { status: 403 })
 * }
 * ```
 *
 * Pass `''` for `path` to take it from the `x-cb-path` header the middleware
 * injects, which is the only thing that knows the URL after a rewrite.
 *
 * Calling `headers()` opts the route into dynamic rendering. That is a real
 * cost and it is the customer's to accept, which is why this is a separate
 * opt-in export rather than something the middleware does on their behalf.
 *
 * IDEMPOTENT PER (rid, status). The render layer does not promise to run once;
 * see `alreadyReported`.
 */
export const reportStatus = guard(
  'next.reportStatus',
  (
    headers: { get(name: string): string | null },
    path: string,
    status: number,
    options: SentinelOptions
  ): void => {
    if (!Number.isInteger(status) || status < 100 || status > 599) return

    /**
     * NO `?? '/'` FALLBACK. Silence beats a fabricated path.
     *
     * The recipe passes an empty path and expects `x-cb-path`, which only
     * exists when the middleware ran on this request AND `correlate` is on. It
     * did not run on any path in `ignore` — `/favicon.ico` is in the default
     * list — so a customer with no favicon reported "GET / → 404" for every
     * visitor whose browser asked for one. Keyed, additionally, on the ingest
     * connection address, because a status with no rid has no identity of its
     * own: one phantom actor accumulating a 404 per visit, which is `/`'s own
     * `not_found_burst` waiting to fire. Observed on the live test target,
     * once, from exactly this path.
     *
     * The same fallback also fired for anyone who wired `reportStatus` up
     * without turning `correlate` on: EVERY status became a 404 on the home
     * page. Reporting nothing is the honest answer to "which URL was this?"
     * when nothing knows.
     */
    const resolved = clip(path, FIELD_CAPS.path) ?? clip(headers.get(PATH_HEADER), FIELD_CAPS.path)
    if (!resolved) return

    const event: TrafficEvent = {
      ts: now(),
      seq: ++seq,
      kind: 'status',
      method: clip(headers.get(METHOD_HEADER), FIELD_CAPS.method)?.toUpperCase() ?? 'GET',
      path: redactPath(resolved),
      status,
      ua: clip(headers.get('user-agent'), FIELD_CAPS.ua),
    }

    // The whole point of a status event. Without it the API sees an unattached
    // 403 and the pivot state machine has nothing to arm on.
    const rid = clip(headers.get(RID_HEADER), FIELD_CAPS.rid)
    if (rid) {
      // ONE REPORT PER (request, status), because the render layer does not
      // promise to run once. Measured on Next 15.5: a real 404 executes
      // `not-found.tsx` TWICE, so a customer following the old recipe
      // double-counted every enumeration probe — straight into
      // `not_found_burst`, which is a rate. See the README for why that recipe
      // is gone; this is the belt for anyone still wearing it.
      if (alreadyReported(rid, status)) return
      event.rid = rid
    }

    const fitted = fitEvent(event)
    if (!fitted) return

    // Shares the coalescing buffer with `recordRequest`, so a 404 flood becomes
    // batches rather than one POST per probe.
    pending.push(fitted)
    drain(options)
  },
  undefined
)

/**
 * Report a 404.
 *
 * @deprecated Use `reportStatus(headers, path, 404, options)`. Kept because the
 * old signature returned a promise and existing call sites may `await` it —
 * awaiting `undefined` is harmless, so this stays source-compatible.
 */
export const reportNotFound = guard(
  'next.reportNotFound',
  (headers: { get(name: string): string | null }, path: string, options: SentinelOptions): void => {
    reportStatus(headers, path, 404, options)
  },
  undefined
)

export type { MinimalRequest, FetchEventLike, NextResponseLike }
