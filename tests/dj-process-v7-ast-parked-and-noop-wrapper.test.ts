/**
 * DJ-PROCESS-V7 stream 2: the sign-off digest's `parkedTests` flags only real AST nodes (`x.todo(..)` / `x.skip(..)`
 * calls and `{ todo|skip: <not false> }` call options), never strings, templates or comments; and the
 * `dead-witness-fields` invariant's HOLLOW_BRANCH_WRAPPER class flags a `*Witness*` / `*Custody*` / `*Manifest*`
 * function whose every branch returns the same non-literal expression, and nothing else.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { type ChangedFile, signoffAuditDigest } from '../scripts/lib/signoff-audit-digest.mts'
import {
  createRepoContext,
  runInvariants,
  type FixtureFiles,
} from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/dead-witness-fields.mts'

// ── AST parkedTestsIn ────────────────────────────────────────────────────────────────────────────────────────────

const parkedOf = (text: string, path = 'tests/app-a.test.ts') => {
  const files: ChangedFile[] = [{ path, status: 'changed', lines: text.split('\n').length }]
  return signoffAuditDigest({
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    files,
    texts: new Map([[path, text]]),
    ossScan: { kind: 'pass' },
  }).parkedTests.map(t => `${t.line} ${t.match}`)
}

test('parked: real todo/skip calls and options are flagged with line and marker', () => {
  const text = [
    `import { describe, it, test } from 'node:test'`,
    `test.todo('app-a later')`,
    `it.skip('app-b', () => {})`,
    `describe.skip('app-c', () => test('x', { todo: true }, () => {}))`,
    `test('app-d', { skip: 'flaky' }, () => {})`,
    `const skip = !process.env.APP_E`,
    `test('app-e', { skip }, () => {})`,
    `test('app-f', { 'todo': 'x' }, () => {})`,
  ].join('\n')
  assert.deepEqual(parkedOf(text), [
    '2 .todo(',
    '3 .skip(',
    '4 .skip(',
    '4 { todo:',
    '5 { skip:',
    '7 { skip:',
    '8 { todo:',
  ])
})

test('parked: string literals, template literals and comments never count', () => {
  const text = [
    `import { test } from 'node:test'`,
    `// test.todo('commented out') and { skip: true }`,
    `/* describe.skip('block comment') */`,
    `const fixture = "test('x', { todo: 'awaiting fix' }, () => {})\\ndescribe.skip('y')"`,
    'const tpl = `it.skip(${fixture}) { skip: 1 }`',
    `test('app-a', () => assert.ok(fixture.includes('.todo(')))`,
  ].join('\n')
  assert.deepEqual(parkedOf(text), [])
})

test('parked: literal-false options and objects never reaching a call are not parked', () => {
  const text = [
    `import { test } from 'node:test'`,
    `test('app-a', { skip: false, todo: false }, () => {})`,
    `const cfg = { skip: true }`,
    `export default cfg`,
  ].join('\n')
  assert.deepEqual(parkedOf(text), [])
})

test('parked: options bound to a variable, wrapped in as const/satisfies, spread or branched are flagged', () => {
  const text = [
    `import { test, type TestOptions } from 'node:test'`,
    `const opts = { skip: true }`,
    `test('app-a', opts, () => {})`,
    `test('app-b', opts, () => {})`,
    `test('app-c', { todo: 'x' } as const, () => {})`,
    `test('app-d', ({ skip: 1 }) satisfies TestOptions, () => {})`,
    `const base = { todo: true } as const`,
    `test('app-e', { ...base, only: false }, () => {})`,
    `test('app-f', process.env.CI ? { skip: 'ci' } : {}, () => {})`,
    `const loop = loop`,
    `test('app-g', loop, () => {})`,
  ].join('\n')
  assert.deepEqual(parkedOf(text), [
    '2 { skip:',
    '5 { todo:',
    '6 { skip:',
    '7 { todo:',
    '9 { skip:',
  ])
})

test('parked: a file without any prefilter substring is never parsed and reports nothing', () => {
  assert.deepEqual(parkedOf(`import { test } from 'node:test'\ntest('app-a', () => {})\n`), [])
})

// ── HOLLOW_BRANCH_WRAPPER ────────────────────────────────────────────────────────────────────────────────────────

const scratch = mkdtempSync(join(tmpdir(), 'kovo-hollow-branch-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
let n = 0
function violationsOf(files: FixtureFiles): readonly string[] {
  const root = join(scratch, `t${(n += 1)}`)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return runInvariants([invariant], createRepoContext(root)).rules[0]!.violations
}
const hollow = (v: readonly string[]) => v.filter(m => m.startsWith('HOLLOW_BRANCH_WRAPPER:'))

test('hollow: if/else, if-return tail, else-if chain and switch with identical returns fire', () => {
  const v = violationsOf({
    'src/server/verify/app-a-manifest.ts': [
      'export function seedManifestOf(live: boolean, m: { id: string }) {',
      '  if (live) {',
      '    return build(m.id) // live',
      '  } else {',
      '    return build( m.id )',
      '  }',
      '}',
      'export const grantWitnessOf = (k: string, x: object) => {',
      '  if (k === "a") return wrap(x)',
      '  return wrap(x)',
      '}',
      'export function readCustody(k: number, x: object) {',
      '  if (k === 1) return x',
      '  else if (k === 2) return x',
      '  else return x',
      '}',
      'export function kindManifest(k: string, x: object) {',
      '  switch (k) {',
      '    case "a":',
      '      return { x }',
      '    case "b": {',
      '      return { x }',
      '    }',
      '    default:',
      '      return { x }',
      '  }',
      '}',
      'declare function build(s: string): string',
      'declare function wrap(x: object): object',
    ].join('\n'),
  })
  const h = hollow(v)
  for (const fn of ['seedManifestOf', 'grantWitnessOf', 'readCustody', 'kindManifest'])
    assert.equal(h.filter(m => m.includes(`${fn}()`)).length, 1, h.join('\n'))
  assert.equal(h.length, 4, h.join('\n'))
})

test('hollow: distinct, literal, effectful, unexported, unnamed and default-less branches never fire', () => {
  const v = violationsOf({
    'src/server/verify/app-b-manifest.ts': [
      'export function seedManifestOf(live: boolean, a: string, b: string) {',
      '  if (live) return a',
      '  return b',
      '}',
      'export function liveWitness(k: string) {',
      '  if (k) return null',
      '  return null',
      '}',
      'export function flagCustody(k: string) {',
      '  if (k) {',
      '    return undefined',
      '  } else {',
      '    return undefined',
      '  }',
      '}',
      'export function countManifest(k: string, x: { n: number }) {',
      '  if (k) {',
      '    x.n += 1',
      '    return x',
      '  }',
      '  return x',
      '}',
      'function innerWitness(k: string, x: object) {',
      '  if (k) return x',
      '  return x',
      '}',
      'export function plainHelper(k: string, x: object) {',
      '  if (k) return innerWitness(k, x)',
      '  return innerWitness(k, x)',
      '}',
      'export function kindManifest(k: string, x: object) {',
      '  switch (k) {',
      '    case "a":',
      '      return x',
      '    case "b":',
      '      return x',
      '  }',
      '  throw new Error(k)',
      '}',
      'export function fallManifest(k: string, x: object) {',
      '  switch (k) {',
      '    case "a":',
      '    case "b":',
      '      return x',
      '    default:',
      '      return x',
      '  }',
      '}',
    ].join('\n'),
    'src/server/verify/app-b-manifest.test.ts':
      'export function testManifest(k: string, x: object) {\n  if (k) return x\n  return x\n}\n',
  })
  assert.deepEqual(hollow(v), [])
})
