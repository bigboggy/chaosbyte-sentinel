import { beforeEach, describe, expect, it, vi } from 'vitest'
import { serverTransport } from '../packages/core/src/index.js'

/**
 * The edge collector's delivery layer must stay bounded and must actually
 * deliver.
 *
 * `next_suppression.spec.ts` covers the response→action table — what the
 * collector does when the server answers. This file covers the cases where the
 * server does NOT answer, or answers so slowly that the question becomes how
 * much of the customer's process we are willing to spend waiting. Each case
 * here shipped, and each was found by driving the built bundle rather than by
 * reading it.
 *
 * EACH TEST GETS A FRESH MODULE, for the same reason as the suppression suite:
 * `pending`, `holdUntil`, `stopped` and `inFlight` are module scope because an
 * edge isolate has nowhere else to put them.
 */

function request(path: string): Request {
  return new Request(`https://customer.example${path}`, {
    method: 'GET',
    headers: { 'user-agent': 'curl/8.4.0', 'x-forwarded-for': '203.0.113.9' },
  })
}

const OPTIONS = {
  siteKey: 'cbp_live_test',
  ingestSecret: 'cbs_live_test',
  endpoint: 'https://ingest.test/api/v1/ingest',
}

interface Harness {
  attempts: number
  inFlightPeak: number
  release(): void
}

/** Replace `fetch` with one that never settles until released. */
function hangingFetch(): Harness {
  const original = globalThis.fetch
  const resolvers: Array<() => void> = []
  const state = {
    attempts: 0,
    inFlightPeak: 0,
    release() {
      for (const resolve of resolvers) resolve()
      resolvers.length = 0
      globalThis.fetch = original
    },
  }
  let open = 0

  globalThis.fetch = (async () => {
    state.attempts++
    open++
    state.inFlightPeak = Math.max(state.inFlightPeak, open)
    await new Promise<void>((resolve) => resolvers.push(resolve))
    open--
    return new Response('{"data":{"accepted":1,"dropped":0}}', { status: 202 })
  }) as typeof globalThis.fetch

  return state
}

/** Replace `fetch` with one that always rejects, as a dead endpoint does. */
function refusingFetch(): { attempts: number; restore(): void } {
  const original = globalThis.fetch
  const state = {
    attempts: 0,
    restore() {
      globalThis.fetch = original
    },
  }
  globalThis.fetch = (async () => {
    state.attempts++
    throw new TypeError('fetch failed')
  }) as typeof globalThis.fetch
  return state
}

const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0))

beforeEach(() => {
  vi.resetModules()
})

describe('the `after` handover must be awaited', () => {
  /**
   * `options.after?.(() => { void run() })` handed Next a callback returning
   * `undefined`. Next's AfterContext does `await callback()`, so it awaited
   * nothing: `onIdle()` resolved immediately, the platform's `waitUntil`
   * settled, and on a serverless target the invocation was frozen or killed
   * before the ingest POST left the machine. Tier 2 — the actual product —
   * delivered nothing on Vercel and reported no error, because on a long-lived
   * server the request happened to finish anyway.
   *
   * This asserts the property Next relies on: what we hand `after` is thenable.
   */
  it('returns a promise to `after` rather than undefined', async () => {
    const { createMiddleware } = await import('../packages/next/src/index.js')
    const original = globalThis.fetch
    let arrived = false
    globalThis.fetch = (async () => {
      await new Promise((resolve) => setTimeout(resolve, 10))
      arrived = true
      return new Response('{"data":{"accepted":1,"dropped":0}}', { status: 202 })
    }) as typeof globalThis.fetch

    const handed: unknown[] = []
    const after = (callback: () => unknown) => {
      handed.push(callback())
    }

    try {
      createMiddleware({ ...OPTIONS, after })(request('/.env'))
      expect(handed).toHaveLength(1)
      expect(typeof (handed[0] as Promise<void>)?.then).toBe('function')

      // The platform awaits what it was handed. Doing the same must be enough
      // to guarantee the POST completed.
      await handed[0]
      expect(arrived).toBe(true)
    } finally {
      globalThis.fetch = original
    }
  })
})

describe('a network failure arms the breaker', () => {
  /**
   * `deliver`'s catch returned without touching `holdUntil`, on the reasoning
   * that a network failure says nothing about the credential. True, and beside
   * the point: it is the strongest available evidence that the next attempt
   * fails too. With the default coalescing threshold of one, an ingest outage
   * meant one outbound socket per inbound request for the length of the
   * outage — driven to EMFILE in a `ulimit -n 1024` process, at which point the
   * host application's own database connections began failing.
   */
  it('stops dialling after the first failure instead of once per request', async () => {
    const { createMiddleware } = await import('../packages/next/src/index.js')
    const fetchState = refusingFetch()
    try {
      const middleware = createMiddleware(OPTIONS)
      for (let i = 0; i < 200; i++) {
        middleware(request(`/probe-${i}`))
        // Let the rejection settle so the breaker is armed before the next one.
        if (i === 0) await tick()
      }
      await tick()
      expect(fetchState.attempts).toBeLessThanOrEqual(2)
    } finally {
      fetchState.restore()
    }
  })
})

describe('a slow endpoint cannot exhaust sockets or memory', () => {
  it('caps outbound requests in flight', async () => {
    const { createMiddleware } = await import('../packages/next/src/index.js')
    const harness = hangingFetch()
    try {
      const middleware = createMiddleware(OPTIONS)
      for (let i = 0; i < 300; i++) middleware(request(`/slow-${i}`))
      await tick()
      // The exact ceiling is an implementation choice; that there IS one is not.
      expect(harness.inFlightPeak).toBeLessThanOrEqual(8)
      expect(harness.inFlightPeak).toBeGreaterThan(0)
    } finally {
      harness.release()
    }
  })

  /**
   * `drain()` returned early while held and `recordRequest` kept pushing, so
   * `pending` had no cap of any kind — no count, no bytes, no age. The hold
   * that exposes it is ordinary: the API's own daily-quota response asks for
   * silence until the next UTC day. Measured at ~395 B/event, 400k events
   * reached 151 MB of RSS inside the customer's web server and kept climbing.
   */
  it('bounds the pending buffer while the breaker is held', async () => {
    const { createMiddleware } = await import('../packages/next/src/index.js')
    const { QUEUE_CAPACITY } = await import('../packages/core/src/index.js')

    const original = globalThis.fetch
    let phase: 'hold' | 'accept' = 'hold'
    const delivered: number[] = []

    globalThis.fetch = (async (_url: unknown, init: Record<string, unknown>) => {
      if (phase === 'hold') {
        return new Response('{}', { status: 429, headers: { 'retry-after': '3' } })
      }
      const body = JSON.parse(String(init.body)) as { events: unknown[] }
      delivered.push(body.events.length)
      return new Response('{"data":{"accepted":1,"dropped":0}}', { status: 202 })
    }) as typeof globalThis.fetch

    try {
      const middleware = createMiddleware(OPTIONS)
      // One request arms a three-second hold.
      middleware(request('/first'))
      await tick()

      // Flood while held. Before the fix nothing trimmed `pending`, so all
      // 20k accumulated inside the customer's process; the API's own
      // daily-quota response asks for silence for far longer than three
      // seconds, which is what made that unbounded in practice.
      for (let i = 0; i < 20_000; i++) middleware(request(`/flood-${i}`))
      await tick()

      // Nothing may have gone out while held.
      expect(delivered).toHaveLength(0)

      /**
       * Let the hold expire, then drain to EMPTY and count everything that
       * comes out.
       *
       * One drain is not a measurement: it splices at most MAX_BATCH_EVENTS,
       * so a single call delivers 50 whether the buffer holds 500 or 20,000.
       * Draining until it goes quiet is what distinguishes the two.
       */
      phase = 'accept'
      await new Promise((resolve) => setTimeout(resolve, 3100))

      for (let round = 0; round < 600; round++) {
        const before = delivered.length
        middleware(request(`/drain-${round}`))
        await tick()
        if (delivered.length === before) break
      }

      const total = delivered.reduce((sum, n) => sum + n, 0)
      expect(total).toBeGreaterThan(0)
      // The ring keeps at most QUEUE_CAPACITY, plus the requests that drove the
      // drain. Anything near 20k means the buffer was never bounded at all.
      expect(total).toBeLessThan(QUEUE_CAPACITY * 3)
    } finally {
      globalThis.fetch = original
    }
  }, 15_000)
})

/**
 * The ingest response is never read, so it must never be allowed to arrive.
 * Measured before this: an endpoint answering 200 and then streaming pulled
 * 23 796 MB through the customer's process across 2 917 deliveries, uncapped.
 */
describe('the ingest response body is discarded', () => {
  it('cancels the stream instead of draining it', async () => {
    let cancelled = false
    let pulled = 0
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1
        // Effectively endless: a real hostile endpoint just keeps writing.
        if (pulled > 10_000) return controller.close()
        controller.enqueue(new Uint8Array(64 * 1024))
      },
      cancel() {
        cancelled = true
      },
    })

    const original = globalThis.fetch
    globalThis.fetch = (async () =>
      new Response(body, { status: 202, headers: { 'content-type': 'application/json' } })) as never
    try {
      const transport = serverTransport(null, 1000)
      const result = await transport.send('https://ingest.test/api/v1/ingest', '{}')
      expect(result.sent).toBe(true)
      // Give the microtask that cancels a turn to run.
      await new Promise((r) => setTimeout(r, 10))
      expect(cancelled).toBe(true)
      expect(pulled).toBeLessThan(50)
    } finally {
      globalThis.fetch = original
    }
  })
})
