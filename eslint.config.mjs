import js from '@eslint/js'
import globals from 'globals'
import tseslint from 'typescript-eslint'

/**
 * Enforcement point 1 of the never-throw guarantee.
 *
 * `packages/core/src/guard.ts` has cited "the ESLint config forbids the syntax
 * outright" since it was written, and until now no ESLint config existed —
 * `find . -name '.eslintrc*' -o -name 'eslint.config*'` returned nothing and the
 * root `lint` script was `prettier --check .` alone. A comment that asserts an
 * invariant nobody enforces is worse than no comment: the next reader relies on
 * it. This file is that comment becoming true.
 *
 * There is no built-in `no-throw` rule. The rule that expresses "no throw in
 * src" is `no-restricted-syntax` with the `ThrowStatement` selector, which
 * matches the AST node rather than the word — so `// never throw` in a comment
 * and the string `'throw'` are both left alone. `tests/never_throw.spec.ts`
 * carries the same check as a repo-local test, deliberately: a lint rule only
 * protects a tree somebody remembers to lint, and that test also carries rule 2
 * (unguarded exported entry points), which ESLint cannot express.
 */
export default tseslint.config(
  {
    ignores: ['**/dist/**', '**/node_modules/**'],
  },

  js.configs.recommended,
  ...tseslint.configs.recommended,

  {
    // Collector code. This runs inside somebody else's request path.
    files: ['packages/*/src/**/*.ts'],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      'no-restricted-syntax': [
        'error',
        {
          selector: 'ThrowStatement',
          message:
            'packages/*/src must never throw into the host application. Return a fallback and wrap the entry point in guard()/guardAsync() — see packages/core/src/guard.ts.',
        },
      ],
      // The `reportNotFound` defect class: a promise nobody awaited or voided,
      // which escapes a try/catch and can terminate a customer's Node process.
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': 'error',
    },
  },

  {
    // Our own processes. Throwing is the correct way to fail here, and the demo
    // target's startup interlocks depend on being able to refuse outright.
    files: [
      'tests/**/*.ts',
      'apps/**/*.mjs',
      'packages/*/*.mjs',
      'tools/**/*.mjs',
      '*.mjs',
      '*.ts',
    ],
    languageOptions: { globals: globals.node },
    rules: { 'no-restricted-syntax': 'off' },
  }
)
