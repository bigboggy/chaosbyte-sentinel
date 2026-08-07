# @chaosbyte/next

Tier 2 of [ChaosByte Sentinel](https://chaosbyte.io) — the server-side traffic
collector. It sees every request your server sees, including the ones no
browser ever makes: `/.env`, `/.git/HEAD`, and the 404 catch-all where the
highest-signal probes land.

It captures, batches and ships. It does not score, does not block, and does not
sit in your response path. All detection happens server-side at ChaosByte, so
rules improve without you upgrading this package.

## Install

The package is not on the public npm registry. Install it from the immutable,
content-addressed URL shown on your dashboard's **Sentinel setup** panel:

```bash
npm install https://chaosbyte.io/api/v1/c/<version>/next.tgz
```

`<version>` is the tarball's content hash, and it is in the URL on purpose.
`npm` records the URL you installed from in your lockfile together with an
integrity hash of what it received, so a URL whose contents can change would
break `npm ci` for everyone the next time we shipped a build. A
content-addressed URL never changes, and an out-of-date one is visible at a
glance in your `package.json`.

`https://chaosbyte.io/api/v1/c/next.tgz` (no version) redirects to the current
build. Use it to check what is current — do not put it in a lockfile.

Requires Node >= 20. `next` is an optional peer dependency: this package never
imports it, so the Node export below works with no Next.js installed.

## Next.js

Create `middleware.ts` (or `proxy.ts` on Next 16) at the root of your app:

```ts
import { after } from 'next/server'
import { createMiddleware } from '@chaosbyte/next'

export const middleware = createMiddleware({
  siteKey: 'cbp_live_…', // public — from your dashboard
  ingestSecret: process.env.CHAOSBYTE_INGEST_SECRET,
  endpoint: 'https://chaosbyte.io/api/v1/ingest',
  after,
})

export const config = { matcher: '/:path*' }
```

Set `CHAOSBYTE_INGEST_SECRET` in your server environment. Without it, events
arrive authenticated by the public site key alone and are recorded as
**untrusted** — they appear in your traffic feed but cannot raise a detection.

Pass `after` on any serverless host, Vercel included. Delivery is scheduled off
the response path, and without a scheduler the platform is free to freeze the
invocation the moment the response is returned — dropping batches
non-deterministically, worst on low-traffic sites where every request is a cold
start. On a long-lived server it changes nothing, so it is safe to pass always.

The `matcher` matters. `/:path*` is what makes the 404 catch-all visible, and
that is where enumeration lands. A narrower matcher silently removes the most
valuable traffic you have.

### Two things this runtime cannot do

Both are properties of Next.js, not of this package.

**Response status.** Middleware runs before the route resolves, so it cannot
know what status was returned. Without a status the `403_pivot` signal —
refusal, then immediately a sibling path — can never fire. Wire it back with
`reportStatus`, and turn on `correlate` so the two halves can be rejoined:

```ts
// middleware.ts
import { NextResponse } from 'next/server'

export const OPTIONS = {
  siteKey: 'cbp_live_…',
  ingestSecret: process.env.CHAOSBYTE_INGEST_SECRET,
  endpoint: 'https://chaosbyte.io/api/v1/ingest',
  correlate: true,
  nextResponse: NextResponse,
}

export const middleware = createMiddleware(OPTIONS)
export const config = { matcher: '/:path*' }
```

Then call `reportStatus` from **route handlers**, which run once, know their own
status, and can read the correlation header the middleware injected:

```ts
// app/admin/route.ts
import { headers } from 'next/headers'
import { after } from 'next/server'
import { reportStatus } from '@chaosbyte/next'
import { OPTIONS } from '../../middleware'

export async function GET() {
  const h = await headers()
  after(() => reportStatus(h, '', 403, OPTIONS))
  return new Response('Forbidden', { status: 403 })
}
```

`reportStatus(headers, path, status, options)` takes the path **empty** on
purpose: an empty path is what makes the call fall back to the `x-cb-path`
header `correlate` injected. Pass any non-empty string and that string is used
verbatim. Calling `headers()` opts the route into dynamic rendering — a real
cost, which is why this is opt-in rather than something the middleware does on
your behalf.

If neither is available — you passed `''` and `correlate` is off, or the path
is one the middleware `ignore`s — the call reports **nothing**. It will not
invent a path, because the only one it could invent is `/`, and a stream of
fabricated home-page 404s is worse than a missing event.

**Wire header order.** In Next >= 15 the middleware parameter is a Fetch
`Request` in both the edge and Node runtimes, and the Fetch specification
mandates _sorted_ iteration of `Headers`. Real wire order is unreachable from
there, so events are stamped `headerOrder: 'sorted'` and the API declines to
match them against its wire-order fingerprint table — rather than matching an
alphabetised list against it and reporting a tool that was never there.

The escape hatch is an upstream header, by default `x-cb-header-order`, whose
value is the request's header names in wire order, comma separated. Be aware
that most proxies cannot produce this out of the box: nginx and Caddy expose
header _values_ by name, not the ordered list of names, so this generally needs
a custom module or an edge worker. If you cannot produce it, use the Node export
below, which reads wire order directly and needs no help.

The `x-cb-` prefix is deliberate — the API strips every `x-cb-*` name before
hashing, so the escape hatch cannot pollute the fingerprint it exists to
restore.

### 404s: use a catch-all route, NOT `app/not-found.tsx`

This is the recipe this README used to give, and it was wrong. Do not do it:

```tsx
// app/not-found.tsx — DOES NOT WORK. Reports a 404 on every page view.
export default async function NotFound() {
  reportStatus(await headers(), '', 404, OPTIONS)
  …
}
```

Reading `headers()` makes the not-found boundary dynamic, and Next then renders
it as part of the tree for **every page**, not only for a 404. Measured on
Next 15.5.23 by instrumenting the component: fourteen requests across a real
app produced one not-found render per successful page — `/`, `/about`,
`/pricing`, `/login`, every one of them — and **two** renders for each
genuine 404. Following the old recipe therefore reported a 404 for every ordinary page
view and double-counted the real ones, which is precisely the input
`not_found_burst` and `path_entropy` are computed from. Nothing in the render
distinguishes the two cases: the headers are byte-identical.

Use a root catch-all route handler instead. Static segments win over a
catch-all, so it only ever sees paths that match nothing:

```ts
// app/[...unmatched]/route.ts
import { headers } from 'next/headers'
import { after } from 'next/server'
import { reportStatus } from '@chaosbyte/next'
import { OPTIONS } from '../../middleware'

async function handle() {
  const h = await headers()
  after(() => reportStatus(h, '', 404, OPTIONS))
  return new Response('Not found', {
    status: 404,
    headers: { 'content-type': 'text/html; charset=utf-8' },
  })
}

export { handle as GET, handle as POST, handle as PUT, handle as DELETE, handle as PATCH }
```

Exactly one report per unmatched path, none for a page that resolved. Leave
`app/not-found.tsx` as an ordinary static component — with no dynamic API in it
Next serves it prerendered and never executes it at request time.

What this does not cover: a 404 raised by `notFound()` from **inside** a route
that did match, such as `/blog/[slug]` for a slug you do not have. Those never
reach the catch-all. They are also the low-signal case — enumeration lands on
paths that match nothing — so the trade is a good one, but it is a gap and not
an oversight.

If any of this is unwelcome, the Node export below has none of it: it observes
the real response status for every request with no per-route wiring at all.

## Express, Fastify, or any Node server

`createNodeMiddleware` is the better collector wherever you can use it. A
long-lived Node process sees the real response status and `req.rawHeaders`, so
neither limitation above applies:

```js
import express from 'express'
import { createNodeMiddleware } from '@chaosbyte/next/node'

const app = express()

app.use(
  createNodeMiddleware({
    siteKey: 'cbp_live_…',
    ingestSecret: process.env.CHAOSBYTE_INGEST_SECRET,
    endpoint: 'https://chaosbyte.io/api/v1/ingest',
  })
)
```

Mount it **first**, before your routes, so 404s and error paths are included.

## Options

| Option              | Default                | Meaning                                                              |
| ------------------- | ---------------------- | -------------------------------------------------------------------- |
| `siteKey`           | required               | `cbp_live_…`. Public; ships in the body.                             |
| `ingestSecret`      | —                      | `cbs_live_…`. Server-side only. Its presence is what attests.        |
| `endpoint`          | required               | Absolute ingest URL.                                                 |
| `trustedProxyHops`  | `1`                    | Hops that append to `x-forwarded-for`.                               |
| `trustCloudflare`   | `false`                | Trust `cf-connecting-ip`.                                            |
| `ignore`            | Next internals, health | Paths never reported.                                                |
| `batch`             | off                    | Coalesce across a warm isolate before draining.                      |
| `timeoutMs`         | —                      | Bounds the background delivery fetch.                                |
| `headerOrderHeader` | `x-cb-header-order`    | Header carrying upstream-captured wire order.                        |
| `after`             | —                      | Scheduler, normally `after` from `next/server`.                      |
| `correlate`         | `false`                | Propagate a correlation id so `reportStatus` can rejoin a request.   |
| `nextResponse`      | —                      | `NextResponse` from `next/server`. Only read when `correlate` is on. |

`trustedProxyHops` is the one to get right. It decides which entry of
`x-forwarded-for` is treated as the client, and every per-actor signal is keyed
on that address. It defaults to `1`, which is correct behind exactly one proxy
you control — one Caddy, one nginx, or Vercel. Set it to the number of proxies
**you** control in front of the app, and to `0` if the app is directly exposed.
Too high and you trust an address the client supplied; too low and every
attacker shares your load balancer's IP.

## What is captured, and what is not

Captured: method, path, query parameter names and truncated values, status
where available, duration, User-Agent, referer, **header names in order**,
content type, body size, and a client id.

Never captured: request or response bodies, cookie values, `Authorization`,
`Cookie` or `Set-Cookie` in any form, and any query parameter whose name
contains `pass`, `token`, `secret`, `key`, `auth`, `session`, `card` or `ssn`.
The match is a deliberately broad substring test — `csrf_token`, `access_token`
and `tokenId` all match — and redaction happens before an event is queued, not
at the API.

Header _names_ are kept, and their order is the whole point: `curl`,
`python-requests` and Chrome emit distinct orderings regardless of what
User-Agent they claim.

## Operational guarantees

- **It never throws into your application.** Every entry point is wrapped; a
  failure is dropped silently. Enforced by lint rules and by a test suite that
  re-runs the built bundles with `JSON.stringify`, `fetch`, `Date.now`, `URL`
  and `Array.prototype.push` replaced by throwing stubs, asserting every export
  still returns normally and promptly.
- **It never blocks your response.** Delivery is scheduled off the response
  path.
- **Delivery is at-most-once.** A failed flush arms a circuit breaker and drops
  the payload. Retries would turn an outage into a stampede, and duplicated
  events corrupt exactly the rate-shaped signals detection depends on.
- **Bounded memory.** The queue holds 500 events and drops the oldest when
  full — recent traffic is what a detector needs.

## Rotating the ingest secret

Rotate from the dashboard. The outgoing secret keeps working for a **24-hour
grace window**, so you can roll the new value through your deployment without
dropping events: rotate, deploy the new value, confirm traffic is still arriving
on the Sentinel setup panel. The old secret expires on its own. To revoke
immediately with no window, disable the site instead.

## Source

<https://github.com/bigboggy/chaosbyte-sentinel>
