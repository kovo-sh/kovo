/**
 * Test-impact purity honours the standard bundler annotation `/* @__PURE__ *\/` (or `#__PURE__`) instead of a library
 * wordlist: an annotated top-level call is effect-free (its callee and arguments still evaluate), so a schema module
 * behind a barrel no longer taints every barrel consumer. Fail-closed counterparts: an unannotated call still taints,
 * and a change that alters the closure's package-load sequence still observes evaluation.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { declarationOnly } from '../scripts/lib/test-impact-module-purity.mts'
import { impact, makeFixture, T, write } from './helpers/test-impact-fixture.ts'

const pure = (text: string): boolean =>
  declarationOnly(
    ts.createSourceFile('m.ts', text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS),
  )

describe('declarationOnly: @__PURE__ annotation', () => {
  test('an annotated call (and the member chain it leads) is pure; an unannotated one is not', () => {
    const imp = "import { z } from 'pkg'\n"
    assert.equal(pure(`${imp}export const s = /* @__PURE__ */ z.string().trim().min(1)\n`), true)
    assert.equal(pure(`${imp}export const s = /*#__PURE__*/ z.object({ a: 1 })\n`), true)
    assert.equal(pure(`${imp}export const s =\n  /* @__PURE__ */\n  z.uuid()\n`), true)
    assert.equal(pure(`${imp}export const s = /* @__PURE__ */ new Thing()\n`), true)
    assert.equal(pure(`${imp}export const s = z.string().trim()\n`), false)
  })

  test('arguments still evaluate: an unannotated nested call or an assignment taints', () => {
    const imp = "import { z, effect } from 'pkg'\nlet n = 0\n"
    assert.equal(
      pure(`${imp}export const s = /* @__PURE__ */ z.object({ a: z.string() })\n`),
      false,
    )
    assert.equal(
      pure(`${imp}export const s = /* @__PURE__ */ z.object({ a: /* @__PURE__ */ z.string() })\n`),
      true,
    )
    assert.equal(pure(`${imp}export const s = /* @__PURE__ */ z.union([effect()])\n`), false)
    assert.equal(pure(`${imp}export const s = /* @__PURE__ */ z.literal(n++)\n`), false)
    // A callback argument is a stored function, not run at evaluation.
    assert.equal(
      pure(`${imp}export const s = /* @__PURE__ */ z.string().transform(v => effect(v))\n`),
      true,
    )
  })

  test('only the exact block-comment annotation counts', () => {
    const imp = "import { z } from 'pkg'\n"
    assert.equal(pure(`${imp}export const s = // @__PURE__\n  z.uuid()\n`), false)
    assert.equal(pure(`${imp}export const s = /* @__PURE__ maybe */ z.uuid()\n`), false)
    assert.equal(pure(`${imp}export const s = /* __PURE__ */ z.uuid()\n`), false)
    // An annotation on an argument never covers the outer call.
    assert.equal(pure(`${imp}export const s = z.union([/* @__PURE__ */ z.uuid()])\n`), false)
  })

  test('an annotated top-level expression statement is still an effect site', () => {
    assert.equal(pure("import { z } from 'pkg'\n/* @__PURE__ */ z.uuid()\n"), false)
  })
})

describe('barrel selection: an annotated schema module does not taint the barrel', () => {
  const ANNOTATED =
    "import { z } from 'pkg'\nexport const rule = /* @__PURE__ */ z.string().min(1)\n"
  const PLAIN = "import { z } from 'pkg'\nexport const rule = z.string().min(1)\n"

  const fixture = (t: { after: (fn: () => void) => void }, rules: string): string => {
    const root = makeFixture(t)
    write(root, 'src/schemas/rules.ts', rules)
    write(root, 'src/schemas/plain.ts', 'export const plain = 1\n')
    write(root, 'src/schemas/index.ts', "export * from './rules.ts'\nexport * from './plain.ts'\n")
    write(
      root,
      'tests/rule-user.test.ts',
      T("import { rule } from '../src/schemas/index.ts'\nvoid rule"),
    )
    write(
      root,
      'tests/plain-user.test.ts',
      T("import { plain } from '../src/schemas/index.ts'\nvoid plain"),
    )
    const git = (...args: string[]): void => {
      execFileSync('git', ['-C', root, ...args], { stdio: 'ignore' })
    }
    git('init', '-q')
    git('add', '-A')
    git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'fixture')
    return root
  }
  const selected = (root: string): ReadonlySet<string> => {
    const r = impact(root, ['src/schemas/rules.ts'], {
      env: {},
      changeBase: { kind: 'git', ref: 'HEAD' },
    })
    assert.equal(r.mode, 'scoped', r.reason)
    return new Set(r.selectedTests)
  }

  test('annotated: a schema edit selects its consumer, not the barrel neighbour', t => {
    const root = fixture(t, ANNOTATED)
    write(root, 'src/schemas/rules.ts', ANNOTATED.replace('min(1)', 'min(2)'))
    const s = selected(root)
    assert.ok(s.has('tests/rule-user.test.ts'))
    assert.ok(!s.has('tests/plain-user.test.ts'))
  })

  test('unannotated: the schema module taints every barrel consumer (fail closed)', t => {
    const root = fixture(t, PLAIN)
    write(root, 'src/schemas/rules.ts', PLAIN.replace('min(1)', 'min(2)'))
    const s = selected(root)
    assert.ok(s.has('tests/rule-user.test.ts'))
    assert.ok(s.has('tests/plain-user.test.ts'))
  })

  test('annotated, but the change loads another package: evaluation observes (fail closed)', t => {
    const root = fixture(t, ANNOTATED)
    write(root, 'src/schemas/rules.ts', `import 'polyfill-pkg'\n${ANNOTATED}`)
    const s = selected(root)
    assert.ok(s.has('tests/rule-user.test.ts'))
    assert.ok(s.has('tests/plain-user.test.ts'))
  })
})
