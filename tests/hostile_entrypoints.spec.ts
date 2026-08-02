import { describe, expect, it, afterEach } from 'vitest'

/**
 * The never-throw proof, extended to the TIER bundles.
 *
 * `hostile_globals.spec.ts` imports only `packages/core/dist/index.js`. That was
 * the whole of the behavioural half of the never-throw guarantee, and it is why
 * `reportNotFound` shipped as an unguarded exported entry point: nothing loaded
 * the tier-2 bundle at all, and the static scan looked for the `throw` keyword,
 * which that function did not contain. It simply propagated a `TypeError` from a
 * builtin straight into the customer's 404 render.
 *
 * So these specs call every export of the BUILT tier-2 bundles with arguments a
 * hostile or merely broken host could hand them, and assert two things: nothing
 * escapes, and nothing blocks.
 */

const edge = await import('../packages/next/dist/index.js')
const node = await import('../packages/next/dist/node.js')

const OPTIONS = {
  siteKey: 'cbp_live_test',
  endpoint: 'http://127.0.0.1:1/ingest',
}

const restores: Array<() => void> = []

function poison(object: object, key: string, value: unknown): void {
  const descriptor = Object.getOwnPropertyDescriptor(object, key)
  Object.defineProperty(object, key, { value, configurable: true, writable: true })
  restores.push(() => {
    if (descriptor) Object.defineProperty(object, key, descriptor)
    else delete (object as Record<string, unknown>)[key]
  })
}

afterEach(() => {
  while (restores.length > 0) restores.pop()!()
})

const THROWS = () => {
  throw new Error('hostile host')
}

/** A headers-like object whose every method is a landmine. */
const hostileHeaders = { get: THROWS } as { get(name: string): string | null }

describe('the tier bundles export what they claim to', () => {
  it('exposes the entry points the docs tell customers to import', () => {
    for (const name of ['createMiddleware', 'recordRequest', 'reportStatus', 'reportNotFound']) {
      expect(typeof (edge as Record<string, unknown>)[name]).toBe('function')
    }
    expect(typeof (node as Record<string, unknown>).createNodeMiddleware).toBe('function')
  })
})

describe('reportStatus never throws into a render', () => {
  it('survives a headers object whose get() throws', () => {
    expect(() => edge.reportStatus(hostileHeaders, '/x', 404, OPTIONS)).not.toThrow()
  })

  it('survives get() returning something that is not a string', () => {
    const weird = { get: () => ({ toString: THROWS }) } as unknown as {
      get(name: string): string | null
    }
    expect(() => edge.reportStatus(weird, '/x', 404, OPTIONS)).not.toThrow()
  })

  it('survives a headers object that only explodes on a later read', () => {
    // Proves the guard wraps the whole body rather than a prefix of it: the
    // first two reads succeed, so any partial try/catch would let the third out.
    let reads = 0
    const delayed = {
      get(): string | null {
        reads += 1
        if (reads < 3) return 'ok'
        throw new Error('hostile on the third read')
      },
    }
    expect(() => edge.reportStatus(delayed, '/x', 404, OPTIONS)).not.toThrow()
    expect(reads).toBeGreaterThanOrEqual(3)
  })

  it('survives a null or malformed options object', () => {
    expect(() =>
      edge.reportStatus({ get: () => null }, '/x', 404, null as unknown as typeof OPTIONS)
    ).not.toThrow()
    expect(() =>
      edge.reportStatus({ get: () => null }, '/x', 404, {} as unknown as typeof OPTIONS)
    ).not.toThrow()
    expect(() =>
      edge.reportStatus({ get: () => null }, '/x', 404, {
        get endpoint(): string {
          throw new Error('hostile options')
        },
      } as unknown as typeof OPTIONS)
    ).not.toThrow()
  })

  it('survives a pathological path', () => {
    expect(() =>
      edge.reportStatus({ get: () => null }, 'x'.repeat(10_000_000), 404, OPTIONS)
    ).not.toThrow()
    expect(() =>
      edge.reportStatus({ get: () => null }, undefined as unknown as string, 404, OPTIONS)
    ).not.toThrow()
  })

  it('survives poisoned globals', () => {
    poison(JSON, 'stringify', THROWS)
    poison(Date, 'now', THROWS)
    poison(globalThis, 'fetch', THROWS)
    expect(() => edge.reportStatus({ get: () => null }, '/x', 404, OPTIONS)).not.toThrow()
  })

  it('survives Array.prototype.push being hostile', () => {
    // Restored immediately rather than in afterEach: leaving it poisoned across
    // an await boundary breaks the test runner itself.
    const original = Array.prototype.push
    Array.prototype.push = THROWS as never
    let threw = false
    try {
      edge.reportStatus({ get: () => null }, '/x', 404, OPTIONS)
    } catch {
      threw = true
    } finally {
      Array.prototype.push = original
    }
    expect(threw).toBe(false)
  })

  it('returns void, so it cannot be awaited into a render by mistake', () => {
    // The structural half of the fix. The old signature returned a promise, and
    // the documented call site awaited it.
    expect(edge.reportStatus({ get: () => null }, '/x', 404, OPTIONS)).toBeUndefined()
    expect(edge.reportNotFound({ get: () => null }, '/x', OPTIONS)).toBeUndefined()
  })

  it('returns promptly against a transport that never answers', async () => {
    let release = (): void => {}
    poison(
      globalThis,
      'fetch',
      () =>
        new Promise(() => {
          release = () => {}
        })
    )

    const started = performance.now()
    edge.reportStatus({ get: () => null }, '/slow', 404, OPTIONS)
    const elapsed = performance.now() - started
    release()

    // The old implementation awaited `deliver` inline against a five-second
    // transport timeout. Anything above single-digit milliseconds here means the
    // collector is back on the customer's critical path.
    expect(elapsed).toBeLessThan(20)
  })
})

describe('the middleware never throws into the request path', () => {
  it('survives a request whose url is not parseable', () => {
    const middleware = edge.createMiddleware(OPTIONS)
    expect(() =>
      middleware({ method: 'GET', url: 'not a url', headers: new Headers() })
    ).not.toThrow()
  })

  it('survives headers that are not iterable', () => {
    // The `for (const [name] of iterable)` in buildEvent.
    const middleware = edge.createMiddleware(OPTIONS)
    expect(() =>
      middleware({ method: 'GET', url: 'https://s.test/', headers: { get: () => null } })
    ).not.toThrow()
  })

  it('survives a headers object whose get() throws', () => {
    const middleware = edge.createMiddleware(OPTIONS)
    expect(() =>
      middleware({ method: 'GET', url: 'https://s.test/', headers: hostileHeaders })
    ).not.toThrow()
  })

  it('survives a hostile waitUntil', () => {
    const middleware = edge.createMiddleware(OPTIONS)
    expect(() =>
      middleware({ method: 'GET', url: 'https://s.test/', headers: new Headers() }, {
        waitUntil: THROWS,
      } as never)
    ).not.toThrow()
  })

  it('survives a hostile `after` scheduler', () => {
    const middleware = edge.createMiddleware({ ...OPTIONS, after: THROWS })
    expect(() =>
      middleware({ method: 'GET', url: 'https://s.test/', headers: new Headers() })
    ).not.toThrow()
  })

  it('survives a hostile nextResponse under correlate', () => {
    const middleware = edge.createMiddleware({
      ...OPTIONS,
      correlate: true,
      nextResponse: { next: THROWS },
    })
    expect(() =>
      middleware({ method: 'GET', url: 'https://s.test/', headers: new Headers() })
    ).not.toThrow()
  })

  it('survives poisoned globals mid-request', () => {
    const middleware = edge.createMiddleware(OPTIONS)
    poison(JSON, 'stringify', THROWS)
    poison(globalThis, 'fetch', THROWS)
    expect(() =>
      middleware({ method: 'GET', url: 'https://s.test/', headers: new Headers() })
    ).not.toThrow()
  })
})

describe('the node middleware never throws into the request path', () => {
  const response = () => ({ statusCode: 200, on: () => undefined })

  it('survives a request with no url, method or socket', () => {
    const collector = node.createNodeMiddleware(OPTIONS)
    let called = false
    expect(() =>
      collector({ headers: {} } as never, response() as never, () => {
        called = true
      })
    ).not.toThrow()
    // …and still calls next(), because a collector that swallows the host's
    // routing has broken the site it was installed to protect.
    expect(called).toBe(true)
  })

  it('survives a response whose on() throws, and still calls next()', () => {
    const collector = node.createNodeMiddleware(OPTIONS)
    let called = false
    expect(() =>
      collector(
        { headers: {}, url: '/', method: 'GET' } as never,
        { statusCode: 200, on: THROWS } as never,
        () => {
          called = true
        }
      )
    ).not.toThrow()
    expect(called).toBe(true)
  })

  it('survives rawHeaders being garbage', () => {
    const collector = node.createNodeMiddleware(OPTIONS)
    for (const rawHeaders of [null, 'nope', [1, 2, 3], [{ toString: THROWS }]]) {
      let capture: (() => void) | null = null
      collector(
        { headers: { host: 'x' }, url: '/p', method: 'GET', rawHeaders } as never,
        {
          statusCode: 404,
          on: (_event: string, listener: () => void) => {
            capture = listener
          },
        } as never,
        () => undefined
      )
      expect(() => capture?.()).not.toThrow()
    }
  })

  it('flush() resolves rather than rejecting when the transport is hostile', async () => {
    poison(globalThis, 'fetch', THROWS)
    const collector = node.createNodeMiddleware(OPTIONS)
    await expect(collector.flush()).resolves.toBeUndefined()
  })
})
