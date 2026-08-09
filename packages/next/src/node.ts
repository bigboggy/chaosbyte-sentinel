import {
  EventQueue,
  attempt,
  clientIp,
  clip,
  fitEvent,
  guard,
  now,
  redactPath,
  redactQuery,
  redactReferer,
  safeClientId,
  safeHeaderNames,
  serverTransport,
  FIELD_CAPS,
  type HeaderOrderSource,
  type TrafficEvent,
} from '@chaosbyte/core'
import { type SentinelOptions } from './index.js'

/**
 * Generic Node / Express collector.
 *
 * The opposite environment to the edge middleware: a long-lived process where
 * timers survive, memory persists and a real batching queue is not only
 * possible but correct. Here the collector behaves the way the design intends
 * — buffer, coalesce, flush on twenty events or five seconds — and that is
 * exactly why the edge variant had to invert it rather than share this code.
 *
 * It is also the ONLY path that delivers what the product is sold on. Two
 * things are available here and nowhere else in the Next.js ecosystem:
 *
 *  - the true response status of every request, from the `finish` event, which
 *    is what makes `pivot_403` reachable at all;
 *  - byte-faithful wire header order, from `req.rawHeaders`, which is what
 *    makes the nine-tool fingerprint table usable.
 *
 * Also the drop-in for `chaosbyte-ui/server.js`, which is a hand-written
 * Express server, so ChaosByte can be customer zero for its own product.
 */

interface NodeRequestLike {
  method?: string
  url?: string
  headers: Record<string, string | string[] | undefined>
  /** `[name, value, name, value, …]` exactly as received. See `capture`. */
  rawHeaders?: string[]
  socket?: { remoteAddress?: string }
}

interface NodeResponseLike {
  statusCode: number
  on(event: 'finish' | 'close', listener: () => void): unknown
}

/** Adapt Node's plain header object to the `Headers`-ish shape core expects. */
function headerGetter(headers: NodeRequestLike['headers']) {
  return {
    get(name: string): string | null {
      const value = headers[name.toLowerCase()]
      if (value === undefined) return null
      return Array.isArray(value) ? (value[0] ?? null) : value
    },
  }
}

/**
 * Create an Express-compatible middleware.
 *
 * ```js
 * app.use(createNodeMiddleware({ siteKey, ingestSecret, endpoint }))
 * ```
 *
 * The event is emitted on response `finish`, not on request start, because the
 * status code is the whole point of running server-side: `403_pivot` and
 * `fingerprint_then_target` both read it, and at request time it does not
 * exist yet.
 */
export function createNodeMiddleware(options: SentinelOptions) {
  const queue = new EventQueue({
    endpoint: options.endpoint,
    siteKey: options.siteKey,
    tier: 'sdk',
    collector: '@chaosbyte/next@0.1.0/node',
    transport: serverTransport(options.ingestSecret ?? null, options.timeoutMs),
  })

  const ignore = options.ignore ?? [/^\/_next\//, /^\/favicon\.ico$/]

  const capture = guard(
    'node.capture',
    (request: NodeRequestLike, response: NodeResponseLike, startedAt: number): void => {
      const rawUrl = request.url ?? '/'
      // A relative URL needs a base to parse; the host is irrelevant, only the
      // path and query are captured.
      const url = new URL(rawUrl, 'http://internal.invalid')
      if (ignore.some((pattern) => pattern.test(url.pathname))) return

      const headers = headerGetter(request.headers)

      const names: string[] = []
      let headerOrder: HeaderOrderSource = 'wire'

      // OPT-IN ONLY. See `SentinelOptions.headerOrderHeader`.
      const upstream = options.headerOrderHeader ? headers.get(options.headerOrderHeader) : null
      if (upstream) {
        // An upstream that normalises headers has already destroyed the order
        // we would read below, so its own record of it is the better source.
        attempt('node.headerOrderHeader', () => {
          for (const name of upstream.split(',')) names.push(name)
        })
        headerOrder = 'proxy'
      } else {
        attempt('node.headerNames', () => {
          const raw = request.rawHeaders
          if (Array.isArray(raw)) {
            // `rawHeaders` rather than `Object.keys(req.headers)`, for three
            // measured reasons. Against a raw socket sending
            // Host, User-Agent, Accept, X-Dup, Cookie, X-Dup, Cookie, Connection:
            //
            //   Object.keys → ["host","user-agent","accept","x-dup","cookie","connection"]
            //   rawHeaders  → ["Host","User-Agent","Accept","X-Dup","Cookie","X-Dup","Cookie","Connection"]
            //
            // (1) Node MERGES duplicates into one key, and a varying header set
            //     is exactly how nuclei and nikto differ template to template —
            //     nuclei carries four distinct order hashes in the table for
            //     that reason. (2) Property order is not wire order for
            //     integer-like names: headers literally named `0` and `7` are
            //     hoisted to the front of Object.keys and stay in place in
            //     rawHeaders, so the old reading was reorderable by an attacker
            //     who adds two junk headers. (3) Original casing survives, which
            //     the API discards today but cannot recover later if we drop it
            //     here.
            for (let i = 0; i < raw.length; i += 2) {
              const name = raw[i]
              if (typeof name === 'string') names.push(name)
            }
          } else {
            // Not a real `IncomingMessage` (a framework shim, or a test double).
            // Insertion order is the best available and is right in the common
            // case; the `headerOrder` claim stays `wire` because it still is.
            for (const name of Object.keys(request.headers)) names.push(name)
          }
        })
      }

      const cookie = headers.get('cookie') ?? ''

      const event: TrafficEvent = {
        ts: startedAt,
        seq: 0,
        kind: 'request',
        method: clip(request.method, FIELD_CAPS.method) ?? 'GET',
        path: redactPath(clip(url.pathname, FIELD_CAPS.path) ?? '/'),
        // The reason this collector exists. `403_pivot` and
        // `fingerprint_then_target` both read it, and at request time — which is
        // all a Next.js middleware ever sees — it does not exist yet.
        status: response.statusCode,
        durationMs: Math.max(0, now() - startedAt),
        ua: clip(headers.get('user-agent'), FIELD_CAPS.ua),
        // Anchored, not a substring test: `'xcb_js=1'.includes('cb_js=1')` is
        // true, so the old check read the marker out of any cookie whose name
        // merely ended in `cb_js` and silently switched `no_js_execution` off.
        jsExec: /(?:^|;\s*)cb_js=1(?:\s*;|\s*$)/.test(cookie),
      }

      // Paired, always: `headerOrder` describes `headerNames` and is meaningless
      // without it, so neither is ever set alone.
      const headerNames = safeHeaderNames(names)
      if (headerNames.length > 0) {
        event.headerNames = headerNames
        event.headerOrder = headerOrder
      }

      const referer = clip(headers.get('referer'), FIELD_CAPS.referer)
      if (referer) event.referer = redactReferer(referer)

      const query = redactQuery(url.searchParams)
      if (Object.keys(query).length > 0) event.query = query

      // One spelling of the cookie across both tiers, and validated rather than
      // merely clipped — the value comes from the visitor and is rendered into
      // detection evidence.
      const clientId = safeClientId(/(?:^|;\s*)cb_cid=([^;]*)/.exec(cookie)?.[1])
      if (clientId) event.clientId = clientId

      // Sent, not discarded. The ingest POST leaves the customer's own server,
      // so the address the API sees on the connection is the same for every
      // visitor; without this field every tier-2 visitor collapses into a single
      // actor and every per-actor counter reads 1.
      const ip = clip(
        clientIp(headers, request.socket?.remoteAddress ?? '', {
          trustedProxyHops: options.trustedProxyHops,
          trustCloudflare: options.trustCloudflare,
        }),
        FIELD_CAPS.ip
      )
      if (ip) event.ip = ip

      // No `rid`. It is not an omission: `rid` exists to rejoin a request to a
      // status that arrived separately, and this collector emits both as one
      // event because it waited for `finish`. Minting one here would cost bytes
      // to correlate an event with itself.

      const fitted = fitEvent(event)
      if (fitted) queue.push(fitted)
    },
    undefined
  )

  function chaosbyteMiddleware(
    request: NodeRequestLike,
    response: NodeResponseLike,
    next: () => void
  ): void {
    const startedAt = now()
    // Registered before `next()` so a handler that ends the response
    // synchronously is still observed.
    attempt('node.middleware', () => {
      /**
       * BOTH events, de-duplicated.
       *
       * `finish` fires only when the response was handed to the OS in full.
       * When the client disconnects mid-response, or the socket resets, Node
       * emits `close` and never `finish` — so listening for `finish` alone made
       * every aborted request invisible. That is not a rare shape here: a probe
       * run with `curl --max-time 1`, ffuf or nuclei with a short read timeout,
       * or anything slow-loris shaped disconnects on purpose, and those are
       * precisely the requests worth seeing. `close` fires after `finish` on a
       * normal response, hence the latch.
       */
      let captured = false
      const emit = () => {
        if (captured) return
        captured = true
        capture(request, response, startedAt)
      }
      response.on('finish', emit)
      response.on('close', emit)
    })
    next()
  }

  /**
   * Send anything still buffered. Call from a shutdown hook:
   *
   * ```js
   * const collector = createNodeMiddleware({ … })
   * app.use(collector)
   * process.on('SIGTERM', () => collector.flush())
   * ```
   *
   * Without it the last few seconds before a deploy are lost — a small gap on a
   * quiet site, and exactly the wrong seconds during an incident.
   */
  chaosbyteMiddleware.flush = (): Promise<void> => queue.flush()

  return chaosbyteMiddleware
}

export type { NodeRequestLike, NodeResponseLike }
