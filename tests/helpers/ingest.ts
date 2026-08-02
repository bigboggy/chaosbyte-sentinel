import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { connect } from 'node:net'
import type { TrafficEvent } from '../../packages/core/src/index.js'

/**
 * Shared harness for the tier-2 specs.
 *
 * Both collectors deliver through the global `fetch`, so the honest way to test
 * them is to look at the bytes they would have put on the wire rather than to
 * reach inside for a buffer. Everything here observes the collector from the
 * outside: what the ingest endpoint receives, and what a real socket produced.
 */

export interface Captured {
  url: string
  authorization: string | null
  events: TrafficEvent[]
}

let originalFetch: typeof globalThis.fetch | undefined
let hangingResolvers: Array<() => void> = []

/**
 * Replace `fetch` with a recorder. Returns the array it writes into.
 *
 * `hang: true` never answers, which is how the "must not block the response"
 * assertions are written: the collector has to return before the transport
 * does, or it is on the customer's critical path.
 */
export function captureIngest(options: { hang?: boolean } = {}): Captured[] {
  const captured: Captured[] = []
  originalFetch ??= globalThis.fetch

  globalThis.fetch = (async (input: unknown, init: Record<string, unknown> = {}) => {
    const headers = (init.headers ?? {}) as Record<string, string>
    let events: TrafficEvent[] = []
    try {
      events = (JSON.parse(String(init.body)) as { events: TrafficEvent[] }).events
    } catch {
      // A body we cannot parse is still worth recording as an attempt.
    }
    captured.push({
      url: String(input),
      authorization: headers.authorization ?? null,
      events,
    })

    if (options.hang) {
      await new Promise<void>((resolve) => hangingResolvers.push(resolve))
    }
    return new Response('{"data":{"accepted":1,"dropped":0}}', { status: 202 })
  }) as typeof globalThis.fetch

  return captured
}

export function restoreFetch(): void {
  for (const resolve of hangingResolvers) resolve()
  hangingResolvers = []
  if (originalFetch) globalThis.fetch = originalFetch
  originalFetch = undefined
}

type Middleware = (request: IncomingMessage, response: ServerResponse, next: () => void) => void

/**
 * Send one byte-exact HTTP request to a throwaway `node:http` server.
 *
 * A raw socket rather than `fetch`, because the whole point of the Node path is
 * that it sees the bytes: `fetch` would impose its own header order and its own
 * deduplication, which is precisely what these tests are trying to observe.
 */
export function rawRequest(
  raw: string,
  middleware: Middleware,
  handler: (request: IncomingMessage, response: ServerResponse) => void = (_, response) => {
    response.writeHead(200)
    response.end('ok')
  }
): Promise<void> {
  return new Promise((resolve, reject) => {
    const server = createServer((request, response) => {
      middleware(request, response, () => handler(request, response))
    })

    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      const port = typeof address === 'object' && address ? address.port : 0
      const socket = connect(port, '127.0.0.1', () => socket.write(raw))

      // Resolve on the first response bytes rather than on socket close: a
      // request without `Connection: close` is keep-alive and the socket never
      // closes on its own, and forcing `Connection: close` into every fixture
      // would change the very header list these tests measure.
      socket.once('data', () => {
        socket.destroy()
        setTimeout(() => {
          // The collector emits on the response `finish` event, which has
          // already fired by the time the client has bytes.
          server.close()
          resolve()
        }, 0)
      })
      socket.on('error', (error) => {
        server.close()
        reject(error)
      })
    })
  })
}
