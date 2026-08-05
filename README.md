# chaosbyte-sentinel

The collectors that customers install in their own applications, plus the
deliberately vulnerable fixture used to generate attack traffic against them.

This repository is **separate from `chaosbyte-api` on purpose**. Its code runs
inside someone else's request path, on their release cadence, and a collector
embedded in a customer's application may be months older than the ingest
service it talks to. That constraint drives nearly every decision below.

## Layout

| Path              | What it is                                                    |
| ----------------- | ------------------------------------------------------------- |
| `packages/core`   | Platform-neutral runtime: queue, transport, redaction, guards |
| `packages/script` | Tier 1 — `cb.js`, one script tag, browser only                |
| `packages/next`   | Tier 2 — Next.js middleware/proxy, plus a generic Node export |
| `apps/demo`       | **Deliberately vulnerable** attack target. Loopback only.     |
| `tests`           | Wire contract, queue, header order, both tiers, hostile hosts |

## The two tiers

Tier 1 is a copy-pasted script tag. It installs in thirty seconds, and it
**cannot see the attacks the product exists to catch** — curl, nuclei and ffuf
do not execute JavaScript. That blind spot is deliberate and is surfaced to the
customer in their own dashboard rather than hidden: the script proves the
pipeline works on their real traffic, and then tells them what it is unable to
see.

Tier 2 is a server collector, in two shapes with materially different reach. It
sees every request, including the ones with no browser behind them, and it is
the only tier that can observe the marker cookie tier 1 sets — which is what
makes `no_js_execution` a measurement rather than an assumption.

|                                   | Next.js middleware / proxy        | `createNodeMiddleware` (Express, custom server) |
| --------------------------------- | --------------------------------- | ----------------------------------------------- |
| every request incl. 404 catch-all | yes                               | yes                                             |
| response status                   | **no**                            | yes                                             |
| wire header order                 | **no** — `headerOrder: 'sorted'`  | yes — `headerOrder: 'wire'`                     |
| client IP                         | from `x-forwarded-for` only       | forwarding chain or socket                      |
| `pivot_403` reachable             | only with `reportStatus` wired in | yes                                             |

Both limits on the middleware are properties of Next, not of this code.
Middleware runs before the route resolves, so it cannot know the status; and its
request parameter is a Fetch `Request` in both the edge and Node runtimes, so
`Headers` iteration is sorted by specification and `req.rawHeaders` is out of
reach. Events therefore declare where their header order came from, and the API
refuses to match a sorted list against its wire-order fingerprint table. The
escape hatches are `reportStatus` from `not-found.tsx` / a route-handler
wrapper, and an upstream `x-cb-header-order` header.

## Invariants

These are enforced, not just documented:

- **Nothing throws into the host application, and nothing blocks a response.**
  Three enforcement points, because the first two were each individually
  insufficient: `eslint.config.mjs` and `tests/never_throw.spec.ts` rule 1 ban
  the `throw` syntax; rule 2 of the same spec fails any exported entry point of
  a tier package that is not `guard()`-wrapped, with a written allowlist;
  `tests/hostile_globals.spec.ts` and `tests/hostile_entrypoints.spec.ts` run
  the BUILT bundles with `JSON.stringify`, `fetch`, `Date.now`, `URL` and
  `Array.prototype.push` replaced by throwing stubs, and assert every export
  returns normally _and promptly_. Rule 1 alone could not see an unguarded
  `async function` that merely propagated a `TypeError` from a builtin.
- **`cb.js` stays under 8192 B gzipped.** A hard build failure, not a warning —
  currently 3831 B (47%). Raising the budget is a reviewed diff.
- **Header order is never claimed, only declared.** Every event carrying
  `headerNames` carries a `headerOrder` saying where the order came from, and
  the two are set and shed as a pair. The alternative was what shipped: a
  comment asserting wire order over an alphabetised list.
- **Delivery is at-most-once.** Retries would let an outage become a stampede,
  and duplicated events corrupt exactly the rate-shaped signals detection
  depends on. A failed flush arms a circuit breaker and drops the payload.
- **The wire contract is asserted against literals on both sides.** These
  packages cannot import `chaosbyte-api` and it cannot import them, so both
  repositories pin the same numbers and diverging breaks a test.
- **Credentials are never captured, including as header names.** Header _order_
  is kept, because it is the tool fingerprint.

## Commands

```bash
npm run check     # prettier, eslint, types, build, tests
npm run build     # all packages; fails if cb.js exceeds its budget
npm test          # 138 tests
npm run demo      # the vulnerable target — read apps/demo/README.md first
```

The demo target can install either tier, or both, or neither (the default).
Collectors are off unless configured and refuse a non-loopback ingest endpoint;
see `apps/demo/README.md`.

## Deployment

None of this repository is deployed. `chaosbyte-deploy/deploy.sh` rsyncs an
explicit **allowlist** — `chaosbyte-api`, `chaosbyte-ui`, `chaosbyte-cyber`,
`chaosbyte-deploy` — rather than excluding what it must not ship, so a new
directory is undeployed by default and shipping this one would take a
deliberate edit. `apps/demo` is additionally `private: true`, refuses to start
under `NODE_ENV=production` or without `CHAOSBYTE_DEMO_I_UNDERSTAND=1`, and
binds `127.0.0.1` with no configuration path to any other address.
