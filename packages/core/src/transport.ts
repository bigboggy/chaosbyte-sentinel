import { MAX_BEACON_BYTES, decideFromResponse, type ResponseDecision } from './types.js'
import { byteLength } from './guard.js'

/**
 * Transports.
 *
 * Three implementations behind one interface, chosen by a runtime probe rather
 * than by a build flag — the same `@chaosbyte/core` bundle runs in a browser,
 * in a Node server and in an edge isolate, and only the runtime knows which.
 */

export interface SendResult {
  /** False when the payload was not handed off at all (e.g. beacon refused). */
  sent: boolean
  decision: ResponseDecision
}

export interface Transport {
  readonly name: string
  /** Largest payload this transport will accept. */
  readonly maxBytes: number
  send(url: string, body: string): Promise<SendResult>
}

const OK: ResponseDecision = { action: 'ok', retryAfterMs: 0 }

/**
 * `navigator.sendBeacon` — the browser default.
 *
 * Chosen because it is the only transport that survives page unload, which is
 * when the most interesting navigation of a session is reported.
 *
 * The payload is a `text/plain` Blob, deliberately. A JSON content type makes
 * the request non-simple, which triggers a CORS preflight, which sendBeacon
 * cannot perform — the beacon would be silently dropped. That constraint is
 * also why the site key travels in the BODY: any custom header would have the
 * same effect.
 *
 * It returns a boolean, never a status: the browser gives no way to observe
 * the response. `ok` here means "queued by the user agent", nothing more.
 */
export function beaconTransport(): Transport | null {
  if (typeof navigator === 'undefined' || typeof navigator.sendBeacon !== 'function') return null
  return {
    name: 'beacon',
    maxBytes: MAX_BEACON_BYTES,
    async send(url, body) {
      const blob = new Blob([body], { type: 'text/plain;charset=UTF-8' })
      const queued = navigator.sendBeacon(url, blob)
      // `false` means the user agent refused — almost always the size cap.
      // The caller splits and retries; that is not a network retry, nothing
      // left the machine.
      return { sent: queued, decision: queued ? OK : { action: 'split', retryAfterMs: 0 } }
    },
  }
}

/**
 * `fetch` with `keepalive` — browser fallback, and the only way to read a
 * status code in a browser.
 *
 * Used when `sendBeacon` is unavailable, and for the first flush of a session
 * so the collector can learn about a bad credential instead of discovering it
 * never.
 */
/**
 * Nothing here reads the ingest response, so DISCARD IT rather than leaving it
 * to arrive.
 *
 * `fetch` resolves as soon as the headers are in; the body then streams into
 * this process whether or not anybody wants it. Only `status` and `headers` are
 * ever used, so an endpoint — or a proxy in front of one — that answers 200 and
 * then writes gigabytes was pumping all of it through the CUSTOMER's process,
 * with no cap anywhere. Measured against a hostile local endpoint: 2 917
 * deliveries pulled in 23 796 MB.
 *
 * `cancel()` closes the stream at the first opportunity. It is guarded because
 * a body that is already errored or locked throws, and a telemetry library has
 * no business turning that into the host application's problem.
 */
function discardBody(response: Response): void {
  try {
    void response.body?.cancel().catch(() => {})
  } catch {
    // Already consumed, locked, or a runtime without a stream body.
  }
}

export function fetchKeepaliveTransport(timeoutMs = 10_000): Transport | null {
  if (typeof fetch !== 'function') return null
  return {
    name: 'fetch-keepalive',
    maxBytes: MAX_BEACON_BYTES,
    async send(url, body) {
      const response = await fetch(url, {
        method: 'POST',
        // text/plain keeps the request CORS-simple, exactly as with the beacon.
        headers: { 'content-type': 'text/plain;charset=UTF-8' },
        body,
        keepalive: true,
        credentials: 'omit',
        mode: 'cors',
        /**
         * A DEADLINE, like `serverTransport` has always had.
         *
         * Without one, an ingest endpoint that accepts the connection and never
         * answers leaves this promise pending forever. `EventQueue.flush` sets
         * `flushing = true` and clears it in a `finally` that is never reached,
         * so one hung request latched the queue shut for the whole page: every
         * later flush returned immediately, the ring filled and began evicting,
         * and the collector went silent with no error anywhere. A browser is
         * exactly where this happens — a captive portal or a filtering proxy
         * black-holes the request rather than refusing it.
         */
        signal: abortAfter(timeoutMs),
      })
      const decision = decideFromResponse(response.status, response.headers)
      discardBody(response)
      return { sent: true, decision }
    },
  }
}

/**
 * `AbortSignal.timeout` where it exists, a manual controller where it does not.
 *
 * Safari only shipped the static in 16.4, and this runs in whatever browser the
 * customer's visitor brought. Returning `undefined` on the old path would
 * silently restore the unbounded behaviour, so the fallback is real.
 */
function abortAfter(ms: number): AbortSignal | undefined {
  if (typeof AbortSignal === 'undefined') return undefined
  if (typeof AbortSignal.timeout === 'function') return AbortSignal.timeout(ms)
  if (typeof AbortController !== 'function') return undefined
  const controller = new AbortController()
  const handle: unknown = setTimeout(() => controller.abort(), ms)
  if (typeof handle === 'object' && handle && 'unref' in handle) {
    ;(handle as { unref(): void }).unref()
  }
  return controller.signal
}

/**
 * Plain `fetch` — servers and edge isolates.
 *
 * No `keepalive` (it is a browser affordance and caps at 64 KB), an explicit
 * timeout, and the Bearer credential in a header because there is no CORS to
 * stay simple for.
 */
export function serverTransport(secret: string | null, timeoutMs = 5_000): Transport {
  return {
    name: 'server-fetch',
    maxBytes: 200_000,
    async send(url, body) {
      const headers: Record<string, string> = { 'content-type': 'application/json' }
      if (secret) headers.authorization = `Bearer ${secret}`

      const signal =
        typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
          ? AbortSignal.timeout(timeoutMs)
          : undefined

      const response = await fetch(url, { method: 'POST', headers, body, signal })
      const decision = decideFromResponse(response.status, response.headers)
      discardBody(response)
      return { sent: true, decision }
    },
  }
}

/**
 * Pick the best available browser transport.
 *
 * `preferFetch` is used for the first flush: a beacon cannot report a 401, so
 * a misconfigured site key would otherwise fail silently forever.
 */
export function selectBrowserTransport(preferFetch: boolean): Transport | null {
  if (preferFetch) return fetchKeepaliveTransport() ?? beaconTransport()
  return beaconTransport() ?? fetchKeepaliveTransport()
}

/** Would this payload exceed the transport's limit? */
export function exceedsTransport(transport: Transport, body: string): boolean {
  return byteLength(body) > transport.maxBytes
}
