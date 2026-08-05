import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * The edge collector must obey the response→action table.
 *
 * `EventQueue`, which the Node collector uses, consumes every action the server
 * can return. This path did not: `deliver` awaited the send and threw the
 * `SendResult` away. Since the coalescing threshold defaults to 1, that meant a
 * mistyped `CHAOSBYTE_INGEST_SECRET` produced one failed outbound fetch per
 * inbound request, forever, from inside the customer's request path — against
 * an endpoint that had already said, permanently, no.
 *
 * EACH TEST GETS A FRESH MODULE. The suppression latch is module scope, like
 * `pending`, because an edge isolate has nowhere else to put it — so a test
 * that trips it would otherwise silence every test after it, which is exactly
 * how the first draft of this file passed test 1 and failed test 3. There is
 * deliberately no exported reset: `never_throw.spec.ts` rule 2 requires every
 * exported entry point of a tier package to be `guard()`-wrapped, and a
 * test-only escape hatch in the shipped surface is a worse trade than
 * `resetModules`.
 */

function request(path: string): Request {
  return new Request(`https://customer.example${path}`, {
    method: 'GET',
    headers: { 'user-agent': 'curl/8.4.0', 'x-forwarded-for': '203.0.113.9' },
  })
}

interface Harness {
  attempts: string[]
  send(path: string): Promise<void>
  restore(): void
}

/** A middleware on a fresh module instance, answering every POST with `status`. */
async function harness(status: number, headers: Record<string, string> = {}): Promise<Harness> {
  vi.resetModules()
  const { createMiddleware } = await import('../packages/next/src/index.js')

  const attempts: string[] = []
  const originalFetch = globalThis.fetch
  globalThis.fetch = (async (_url: unknown, init?: { body?: unknown }) => {
    attempts.push(String(init?.body ?? ''))
    return new Response('', { status, headers })
  }) as typeof fetch

  const scheduled: Array<() => void> = []
  const middleware = createMiddleware({
    siteKey: 'cbp_live_test',
    ingestSecret: 'cbs_live_wrong',
    endpoint: 'https://chaosbyte.io/api/v1/ingest',
    // Synchronous scheduler so a test can await the delivery it triggered.
    after: (fn) => scheduled.push(fn),
  })

  return {
    attempts,
    async send(path: string) {
      middleware(request(path))
      const queued = scheduled.splice(0)
      for (const fn of queued) fn()
      await new Promise((resolve) => setTimeout(resolve, 0))
    },
    restore() {
      globalThis.fetch = originalFetch
    },
  }
}

describe('edge collector suppression', () => {
  beforeEach(() => {
    vi.resetModules()
  })

  it('stops permanently after a 401 instead of retrying every request', async () => {
    const h = await harness(401)
    try {
      for (let i = 0; i < 5; i++) await h.send('/page-' + i)
      // One attempt total. Five without the fix — one per inbound request, and
      // it would never have ended.
      expect(h.attempts).toHaveLength(1)
    } finally {
      h.restore()
    }
  })

  it('holds, rather than stopping, on a 429 with Retry-After', async () => {
    const h = await harness(429, { 'retry-after': '60' })
    try {
      for (let i = 0; i < 4; i++) await h.send('/page-' + i)
      expect(h.attempts).toHaveLength(1)
    } finally {
      h.restore()
    }
  })

  it('keeps delivering while the server keeps accepting', async () => {
    const h = await harness(202)
    try {
      for (let i = 0; i < 4; i++) await h.send('/page-' + i)
      expect(h.attempts).toHaveLength(4)
    } finally {
      h.restore()
    }
  })
})
