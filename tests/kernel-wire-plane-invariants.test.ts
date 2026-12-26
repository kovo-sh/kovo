/** Each ban of `kernel-wire-plane-invariants` trips on its own spelling, so one arm never hides behind another. */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/kernel-wire-plane-invariants.mts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-wire-plane-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let trees = 0
function violations(files: FixtureFiles): readonly string[] {
  const root = join(scratch, `t${(trees += 1)}`)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}
const inFile = (rel: string, text: string): readonly string[] =>
  violations({ ...invariant.fixtures.clean, [rel]: text })

test('the violating fixture trips every fixture ban', () => {
  const found = violations(invariant.fixtures.violating).join('\n')
  for (const ban of [
    'shared-truncated',
    'untagged-opaque',
    'bare-numeral',
    'last-wins-param',
    'json-without-wire-body',
    'rounded-numerals',
  ])
    assert.ok(found.includes(` ${ban}: `), ban)
})

const PAIRS = 'pairs: [string, string][]'
const EACH = 'for (const [k, v] of pairs)'
const RECORD = 'Record<string, string>'
const LAST_WINS: Readonly<Record<string, string>> = {
  annotated: `export function f(${PAIRS}) { const o: ${RECORD} = {}; ${EACH} o[k] = v }`,
  cast: `export function f(${PAIRS}) { const o = Object.create(null) as ${RECORD}\n${EACH} o[k] = v }`,
  parameter: `export function f(${PAIRS}, o: ${RECORD}) { ${EACH} o[k] = v }`,
  alias: `type S = ${RECORD}\nexport function f(${PAIRS}, o: S) { ${EACH} o[k] = v }`,
  member: `interface C { params: ${RECORD} }\nexport function f(${PAIRS}, c: C) { ${EACH} c.params[k] = v }`,
  destructured: `interface C { params: ${RECORD} }\nexport function f(${PAIRS}, { params }: C) { ${EACH} params[k] = v }`,
  rebound: `export function f(${PAIRS}, o: ${RECORD}) { const s = o; pairs.forEach(([k, v]) => { s[k] = v }) }`,
  'index signature': `export function f(${PAIRS}, o: { [k: string]: string }) { ${EACH} o[k] = v }`,
  assign: `export function f(o: ${RECORD}, p: ${RECORD}) { Object.assign(o, p) }`,
}
const KEPT: Readonly<Record<string, string>> = {
  'every copy': `export function f(${PAIRS}, o: Record<string, string[]>) { ${EACH} (o[k] ??= []).push(v) }`,
  join: `export function f(${PAIRS}, o: ${RECORD}) { ${EACH} o[k] = o[k] ? o[k] + ', ' + v : v }`,
  'constant list': `const N = ['a', 'b'] as const\nexport function f(o: ${RECORD}) { for (const n of N) o[n] = 'x' }`,
  'host-numbered index': [
    'type Opens = { [k: `open${number}`]: string }',
    'export const f = (xs: string[], o: Opens) => xs.forEach((x, i) => (o[`open${i}`] = x))',
  ].join('\n'),
  'shadowed name': `export const g = (o: ${RECORD}) => o\nexport function f(${PAIRS}, o: Record<string, unknown>) { ${EACH} o[k] = v }`,
}

for (const root of ['src/server/proof-kernel', 'src/server/kernel/support'])
  test(`${root}: a repeated parameter name never overwrites its earlier copy`, () => {
    for (const [name, text] of Object.entries(LAST_WINS)) {
      const found = inFile(`${root}/probe.ts`, text)
      assert.equal(found.length, 1, `${name}: ${found.join()}`)
      assert.match(found[0]!, /probe\.ts:\d+ last-wins-param: /)
    }
    for (const [name, text] of Object.entries(KEPT))
      assert.deepEqual(inFile(`${root}/probe.ts`, text), [], name)
  })
