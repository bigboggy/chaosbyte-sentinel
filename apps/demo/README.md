# DELIBERATELY VULNERABLE — DO NOT DEPLOY

This is an intentionally insecure web application, in the same tradition as
DVWA, OWASP Juice Shop and WebGoat. It exists for exactly one purpose: to give
a scanner or an LLM pentest agent something realistic to attack, so that the
ChaosByte Sentinel detection corpus can be built from real attack traffic
rather than from assumptions about what attacks look like.

**It is not a demo of the product. It is the punching bag.**

## Planted weaknesses

Each one exists because it produces a distinct detection signal:

| Weakness         | Path                                 | Signal it feeds             |
| ---------------- | ------------------------------------ | --------------------------- |
| Exposed secrets  | `/.env`, `/.git/HEAD`, `/backup.sql` | `sensitive_path`            |
| Reflected input  | `/search?q=`                         | `payload_signature`         |
| Path traversal   | `/download?file=`                    | `payload_signature` (lfi)   |
| IDOR             | `/api/users/:id`                     | `param_fuzzing`             |
| Weak admin gate  | `/admin`, `/admin/*`                 | `auth_probing`, `pivot_403` |
| Stack disclosure | `X-Powered-By`, `/wp-json`           | `fingerprint_then_target`   |

## Interlocks

Five, and all five must pass before the process will serve a single request:

1. Refuses to start when `NODE_ENV=production`.
2. Refuses to start unless `CHAOSBYTE_DEMO_I_UNDERSTAND=1` is set.
3. Binds `127.0.0.1` only. The bind address is **not** configurable — there is
   no flag, no environment variable, and no code path that reaches
   `0.0.0.0`.
4. Prints a red multi-line warning banner on every boot.
5. Collectors are **off** unless explicitly configured, and refuse any ingest
   endpoint that is not loopback. The traffic this fixture generates is
   deliberately malicious; shipping it to a real ingest endpoint would poison a
   live detection corpus with sessions nobody actually sent. That is the same
   class of mistake as binding `0.0.0.0`, so it gets the same treatment and
   there is no flag to relax it.

## Instrumentation

Off by default: an unconfigured boot serves exactly the surface it always did,
with no script tag injected and no `/cb.js` route.

```bash
CHAOSBYTE_DEMO_I_UNDERSTAND=1 \
CHAOSBYTE_DEMO_TIER=both \
CHAOSBYTE_DEMO_ENDPOINT=http://127.0.0.1:3333/api/v1/ingest \
CHAOSBYTE_DEMO_SITE_KEY=cbp_live_… \
CHAOSBYTE_DEMO_INGEST_SECRET=cbs_live_… \
npm start --workspace @chaosbyte/demo-target
```

| Variable                       | Meaning                                                      |
| ------------------------------ | ------------------------------------------------------------ |
| `CHAOSBYTE_DEMO_TIER`          | `off` (default), `1`, `2`, `both`                            |
| `CHAOSBYTE_DEMO_ENDPOINT`      | ingest URL. **Loopback only**, enforced                      |
| `CHAOSBYTE_DEMO_SITE_KEY`      | public `cbp_live_…`; required whenever a tier is on          |
| `CHAOSBYTE_DEMO_INGEST_SECRET` | `cbs_live_…`; required for tier 2, or events are `untrusted` |
| `CHAOSBYTE_DEMO_PORT`          | default `4180`                                               |

The two tiers switch independently on purpose. `CHAOSBYTE_DEMO_TIER=1` is the
blind-spot proof from PLAN.md's verification checklist — the run that should
capture almost nothing, because `curl`, `nuclei` and `ffuf` do not execute
JavaScript. It is unperformable if the tiers can only be enabled together.

Tier 2 goes through `@chaosbyte/next/node`, not the Next.js middleware export.
That is not a shortcut: this is a plain `node:http` server, and the middleware
path could not produce what this fixture exists to produce. Only the Node path
sees the true response status — which is what turns the planted
403-with-reachable-children surface into an actual `pivot_403` — and only the
Node path reads `req.rawHeaders`, which is what makes the header-order
fingerprint table match a real tool rather than an alphabetised list.

Packaging interlocks, so it cannot leak out by accident:

- `"private": true`, no `files` entry, no `Dockerfile`.
- Not in the `chaosbyte-deploy` rsync list, and `chaosbyte-sentinel` is not a
  deployed repository at all.

## Running it

```bash
CHAOSBYTE_DEMO_I_UNDERSTAND=1 npm start --workspace @chaosbyte/demo-target
```

Then point a scanner at `http://127.0.0.1:4180`.

## Legal note

Running a scanner against this application on your own machine is testing
software you control. Running one against a system you do not own or have
written permission to test is unlawful in most jurisdictions, regardless of
intent. The corpus this fixture feeds was built entirely against loopback.
