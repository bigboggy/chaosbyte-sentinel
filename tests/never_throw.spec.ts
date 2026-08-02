import { describe, expect, it } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript'

/**
 * Structural enforcement of the never-throw guarantee.
 *
 * `hostile_globals.spec.ts` and `hostile_entrypoints.spec.ts` prove the
 * collectors survive a hostile runtime; this proves the property is
 * *structural* rather than a happy accident of the inputs those tests happen to
 * use. A collector runs inside someone else's request path: an uncaught throw
 * there is not a lost metric, it is their page returning 500 because of our
 * telemetry. No amount of behavioural testing can cover every input, so the code
 * must not contain the construct at all.
 *
 * These are the rules `guard.ts` refers to as enforcement points 1 and 2. They
 * use the TypeScript AST rather than a grep — `// never throw` in a comment and
 * `'throw'` in a string are both perfectly legal, and a regex that flags them
 * trains people to ignore the check.
 *
 * `eslint.config.mjs` now carries rule 1 as well. The duplication is deliberate:
 * a lint rule only protects a tree somebody remembers to lint, and rule 2 below
 * cannot be expressed as an ESLint rule at all.
 *
 * Scope is the package `src` directories only. Build scripts, tests and the demo
 * target run in our own processes, where throwing is the correct way to fail.
 */

const PACKAGES_DIR = new URL('../packages', import.meta.url).pathname

/**
 * Packages whose exports are called by the HOST application.
 *
 * `packages/core` is exempt from rule 2: its exports are called by our own two
 * collectors, never directly by a customer, and `hostile_globals.spec.ts`
 * already covers them behaviourally. Requiring `guard()` on every core helper
 * would wrap `clip` and `byteLength` for no gain and turn the rule into noise.
 */
const HOST_FACING = ['next', 'script']

/**
 * Exported bindings in a host-facing package that are NOT `guard()`-wrapped,
 * with the reason each one is safe. An entry here is a written argument, not a
 * silencer — and the suite fails if one goes stale.
 */
const ALLOWED_UNGUARDED = new Map<string, string>([
  [
    'next/src/index.ts:createMiddleware',
    'Factory. Its body is one call to the guarded `recordRequest`, one call to the guarded `correlated`, and `return undefined`; there is no other reachable throw site in the closure it returns.',
  ],
  [
    'next/src/node.ts:createNodeMiddleware',
    'Factory. `capture` is guarded and the `response.on` registration is wrapped in `attempt()`. `next()` is deliberately OUTSIDE any guard: swallowing the host router would be a worse failure than propagating its own error.',
  ],
  ['next/src/index.ts:RID_HEADER', 'String constant. No runtime behaviour to guard.'],
  ['next/src/index.ts:PATH_HEADER', 'String constant. No runtime behaviour to guard.'],
  ['next/src/index.ts:METHOD_HEADER', 'String constant. No runtime behaviour to guard.'],
  [
    'next/src/index.ts:DEFAULT_HEADER_ORDER_HEADER',
    'String constant. No runtime behaviour to guard.',
  ],
])

function sourceFiles(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    if (statSync(full).isDirectory()) {
      if (entry === 'node_modules' || entry === 'dist') continue
      out.push(...sourceFiles(full))
    } else if (entry.endsWith('.ts')) {
      out.push(full)
    }
  }
  return out
}

function parse(file: string): ts.SourceFile {
  return ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.ES2020, true)
}

function relative(file: string): string {
  return file.slice(PACKAGES_DIR.length + 1)
}

interface Offence {
  file: string
  line: number
  text: string
}

function findThrows(file: string): Offence[] {
  const source = parse(file)
  const offences: Offence[] = []

  const walk = (node: ts.Node): void => {
    if (ts.isThrowStatement(node)) {
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source))
      offences.push({
        file: relative(file),
        line: line + 1,
        text: node.getText(source).split('\n')[0]!.trim(),
      })
    }
    ts.forEachChild(node, walk)
  }
  walk(source)
  return offences
}

function isExported(node: ts.Node): boolean {
  const modifiers = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return (modifiers ?? []).some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)
}

/** `guard('ctx', fn, fallback)` / `guardAsync(...)`, and nothing else. */
function isGuardCall(node: ts.Expression | undefined): boolean {
  if (!node || !ts.isCallExpression(node)) return false
  const callee = node.expression
  return ts.isIdentifier(callee) && (callee.text === 'guard' || callee.text === 'guardAsync')
}

interface Entry {
  key: string
  file: string
  line: number
  name: string
  guarded: boolean
}

/**
 * Every exported VALUE binding in one file.
 *
 * Types and interfaces are skipped: they do not exist at runtime and cannot
 * throw.
 */
function exportedValues(file: string): Entry[] {
  const source = parse(file)
  const entries: Entry[] = []

  const lineOf = (node: ts.Node): number =>
    source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1

  const push = (name: string, node: ts.Node, guarded: boolean): void => {
    entries.push({
      key: `${relative(file)}:${name}`,
      file: relative(file),
      line: lineOf(node),
      name,
      guarded,
    })
  }

  for (const statement of source.statements) {
    if (!isExported(statement)) continue

    if (ts.isFunctionDeclaration(statement) && statement.name) {
      // A bare `export function` is never guarded, by construction. This is the
      // exact shape `reportNotFound` had.
      push(statement.name.text, statement, false)
    } else if (ts.isClassDeclaration(statement) && statement.name) {
      push(statement.name.text, statement, false)
    } else if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name)) continue
        push(declaration.name.text, declaration, isGuardCall(declaration.initializer))
      }
    }
  }

  return entries
}

describe('never-throw invariant', () => {
  const files = sourceFiles(PACKAGES_DIR)
  const hostFacing = files.filter((file) =>
    HOST_FACING.some((pkg) => relative(file).startsWith(`${pkg}/src/`))
  )

  it('finds the collector sources at all', () => {
    // Without this, a rename that empties the glob turns the checks below into
    // tests that pass by examining nothing.
    expect(files.length).toBeGreaterThanOrEqual(9)
    expect(hostFacing.length).toBeGreaterThanOrEqual(3)
  })

  it('rule 1 — contains no throw statement anywhere in a package src', () => {
    const offences = files.flatMap(findThrows)

    // Printed rather than counted, so a failure names the line to fix instead
    // of reporting that some number is no longer zero.
    const report = offences.map((o) => `  ${o.file}:${o.line}  ${o.text}`).join('\n')
    expect(report, `throw statements found in collector code:\n${report}`).toBe('')
  })

  it('rule 2 — every exported entry point of a tier package is guarded', () => {
    // The rule rule 1 could not express. `reportNotFound` was an exported
    // `async function` containing no `throw`: it called `headers.get()` and
    // `redactPath()` outside any try/catch, so a hostile host object rejected
    // straight into the customer's 404 render. A static scan for the `throw`
    // keyword cannot see that, and never could.
    const offences = hostFacing
      .flatMap(exportedValues)
      .filter((entry) => !entry.guarded && !ALLOWED_UNGUARDED.has(entry.key))

    const report = offences.map((o) => `  ${o.file}:${o.line}  ${o.name}`).join('\n')
    expect(
      report,
      'unguarded exported entry points found. Wrap them in guard()/guardAsync(), ' +
        'or add the key to ALLOWED_UNGUARDED in this file with a written reason:\n' +
        report
    ).toBe('')
  })

  it('the unguarded allowlist has no stale entries', () => {
    // An allowlist that outlives the thing it excused is a silent hole: the next
    // export to take that name inherits the exemption.
    const live = new Set(hostFacing.flatMap(exportedValues).map((entry) => entry.key))
    const stale = [...ALLOWED_UNGUARDED.keys()].filter((key) => !live.has(key))
    expect(
      stale,
      `ALLOWED_UNGUARDED names exports that no longer exist: ${stale.join(', ')}`
    ).toEqual([])
  })

  it('every allowlist entry carries a reason', () => {
    const empty = [...ALLOWED_UNGUARDED.entries()]
      .filter(([, reason]) => reason.trim().length < 20)
      .map(([key]) => key)
    expect(empty, `allowlist entries with no real justification: ${empty.join(', ')}`).toEqual([])
  })
})
