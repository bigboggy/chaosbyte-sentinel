#!/usr/bin/env node
/**
 * Copy the two shipped artifacts into `chaosbyte-api`, which serves them.
 *
 * WHY THIS SCRIPT EXISTS. Both artifacts are built here and served from there,
 * and the copy was a manual step documented in a test failure message
 * ("rebuild chaosbyte-sentinel and copy dist/cb.js across"). A manual step
 * between two repositories is a stale artifact waiting to happen: the API keeps
 * serving old JavaScript to every customer and nothing says so until somebody
 * runs the drift test with both repos checked out.
 *
 *   packages/script/dist/cb.js  ->  chaosbyte-api/resources/collector/cb.js
 *   @chaosbyte/next (npm pack)  ->  chaosbyte-api/resources/collector/next.tgz
 *
 * Both are content-addressed by the API at read time, so there is no version
 * to bump here and no release step — the bytes ARE the version.
 *
 *   node tools/vendor.mjs           copy, report what changed
 *   node tools/vendor.mjs --check   exit 1 if a copy is stale. For CI.
 *
 * `npm pack` is deterministic (it normalises mtimes), so an unchanged source
 * tree produces a byte-identical tarball and this is safe to re-run.
 */

import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const API = join(ROOT, '..', 'chaosbyte-api')
const DEST = join(API, 'resources', 'collector')

const CHECK = process.argv.includes('--check')

const short = (buffer) => createHash('sha256').update(buffer).digest('hex').slice(0, 12)

if (!existsSync(API)) {
  /**
   * CI checks out one repository. `CB_VENDOR_OPTIONAL=1` says so explicitly,
   * rather than having the script guess from the absence of a directory — the
   * same distinction the drift spec in chaosbyte-api draws. On a workstation,
   * a missing sibling is a real problem and still fails.
   */
  if (process.env.CB_VENDOR_OPTIONAL === '1') {
    console.log(`  · ${API} not checked out — vendor step skipped (CB_VENDOR_OPTIONAL=1)`)
    process.exit(0)
  }
  console.error(`✗ ${API} is not checked out — nothing to vendor into.`)
  console.error('  Set CB_VENDOR_OPTIONAL=1 to skip (CI checks out one repo).')
  process.exit(1)
}

/** Build the tarball into a scratch directory; never leave one in the tree. */
function packSdk() {
  const scratch = mkdtempSync(join(tmpdir(), 'cb-vendor-'))
  try {
    execFileSync('npm', ['pack', '--silent', '--pack-destination', scratch], {
      cwd: join(ROOT, 'packages', 'next'),
      stdio: ['ignore', 'ignore', 'inherit'],
    })
    const version = JSON.parse(
      readFileSync(join(ROOT, 'packages', 'next', 'package.json'), 'utf8')
    ).version
    return readFileSync(join(scratch, `chaosbyte-next-${version}.tgz`))
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

const script = readFileSync(join(ROOT, 'packages', 'script', 'dist', 'cb.js'))
const sdk = packSdk()

mkdirSync(DEST, { recursive: true })

let stale = 0
for (const [name, bytes] of [
  ['cb.js', script],
  ['next.tgz', sdk],
]) {
  const target = join(DEST, name)
  const current = existsSync(target) ? readFileSync(target) : null
  const changed = current === null || !current.equals(bytes)

  if (!changed) {
    console.log(`  = ${name.padEnd(9)} ${short(bytes)}  (${bytes.length} B)`)
    continue
  }

  stale++
  if (CHECK) {
    console.error(
      `  ✗ ${name.padEnd(9)} STALE — vendored ${current ? short(current) : 'absent'}, built ${short(bytes)}`
    )
    continue
  }

  writeFileSync(target, bytes)
  console.log(
    `  → ${name.padEnd(9)} ${current ? short(current) : 'absent'} → ${short(bytes)}  (${bytes.length} B)`
  )
}

if (CHECK && stale > 0) {
  console.error(`\n✗ ${stale} artifact(s) stale. Run: npm run vendor`)
  process.exit(1)
}

console.log(CHECK ? '\n✓ vendored artifacts are current' : `\n✓ vendored into ${DEST}`)
