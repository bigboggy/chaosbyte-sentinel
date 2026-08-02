#!/usr/bin/env node
/**
 * Builds `cb.js` — the tier-1 browser collector.
 *
 * A hand-written esbuild script rather than tsup, because this artefact has
 * three requirements tsup cannot express together: an IIFE with no module
 * wrapper, a HARD size budget that fails the build, and an integrity manifest
 * for the served file.
 *
 * The size gate is a build failure, not a warning. This file is loaded by every
 * page view on every customer site; letting it grow quietly is how a
 * "lightweight" script becomes 40 KB over a year of small additions. If a
 * change needs more room, the budget is raised deliberately, in a diff someone
 * reviews.
 */

import { build } from 'esbuild'
import { gzipSync, brotliCompressSync } from 'node:zlib'
import { createHash } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { exit } from 'node:process'

/** Hard ceiling on the gzipped bundle. */
const GZIP_BUDGET = 8192

mkdirSync('dist', { recursive: true })

const result = await build({
  entryPoints: ['src/index.ts'],
  bundle: true,
  format: 'iife',
  // Deliberately conservative: this runs on whatever the customer's visitors
  // use, and a syntax error on an older engine is a broken page, not a missing
  // metric.
  target: 'es2018',
  minify: true,
  legalComments: 'none',
  write: false,
  outfile: 'dist/cb.js',
})

const output = result.outputFiles[0]
if (!output) {
  console.error('build: esbuild produced no output')
  exit(1)
}

const source = Buffer.from(output.contents)
const gzip = gzipSync(source, { level: 9 })
const brotli = brotliCompressSync(source)
const sha384 = createHash('sha384').update(source).digest('base64')

writeFileSync('dist/cb.js', source)
writeFileSync(
  'dist/cb.js.manifest.json',
  `${JSON.stringify(
    {
      bytes: source.length,
      gzip: gzip.length,
      brotli: brotli.length,
      // Subresource-integrity value for the script tag. Only meaningful on the
      // versioned, immutable URL — an SRI hash on a mutable path breaks the
      // page the moment the file is updated.
      integrity: `sha384-${sha384}`,
    },
    null,
    2
  )}\n`
)

const pct = Math.round((gzip.length / GZIP_BUDGET) * 100)
console.log(`cb.js  raw ${source.length} B  gzip ${gzip.length} B  brotli ${brotli.length} B`)
console.log(`       budget ${GZIP_BUDGET} B gzipped — using ${pct}%`)

if (gzip.length > GZIP_BUDGET) {
  console.error(
    `\nbuild FAILED: ${gzip.length} B gzipped exceeds the ${GZIP_BUDGET} B budget by ${
      gzip.length - GZIP_BUDGET
    } B.\n` + 'Either remove weight, or raise GZIP_BUDGET in build.mjs as a reviewed decision.'
  )
  exit(1)
}
