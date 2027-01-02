/**
 * `scripts/check-brand-casts.ts` finds sealed types in the code: a type with a property keyed by a `unique symbol` is
 * protected in every file but its own, on no list. The registry only says what the declaration cannot.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'

import { checkBrandCasts } from '../scripts/check-brand-casts.ts'

const SCRIPT = resolve(import.meta.dirname, '../scripts/check-brand-casts.ts')
const BASELINE = { version: 1, escapeCasts: {}, legacyRedeclarations: [] } as const
const ID = 'src/server/verify/ticket-id.ts'
const USER = 'src/server/engine/user.ts'
const IMPORT = "import type { TicketId } from '../verify/ticket-id.ts'\n"
const TICKET_ID = [
  'declare const ticketTag: unique symbol',
  'export type TicketId = string & { readonly [ticketTag]: true }',
  'export const ticketIdOf = (text: string): TicketId | null =>',
  "  text.startsWith('t-') ? (text as TicketId) : null",
  '',
].join('\n')

type Files = Readonly<Record<string, string>>

function tree(t: TestContext, files: Files, brands: object = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sealed-types-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const all: Files = {
    'scripts/brand-registry.json': JSON.stringify({ brandsFile: 'src/shared/brands.ts', brands }),
    'scripts/brand-casts-baseline.json': JSON.stringify(BASELINE),
    'src/shared/brands.ts': 'export {}\n',
    ...files,
  }
  for (const [rel, text] of Object.entries(all)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** `vector file:line` of each refused cast; the escape-cast count is another rule. */
const refused = (t: TestContext, files: Files, brands?: object): string[] =>
  checkBrandCasts(tree(t, files, brands), BASELINE)
    .violations.filter(v => v.vector !== 'escape-cast-ratchet')
    .map(v => `${v.vector} ${v.file}:${v.line}`)

test('real process: a forced cast to a sealed type on no list fails, its owner file passes', t => {
  const run = (files: Files) =>
    spawnSync(process.execPath, [SCRIPT, '--root', tree(t, files)], { encoding: 'utf8' })
  const bad = run({
    [ID]: TICKET_ID,
    [USER]: `${IMPORT}export const id = (text: string) => text as unknown as TicketId\n`,
  })
  assert.equal(bad.status, 1, bad.stderr)
  assert.match(bad.stderr, /\[as-cast\] src\/server\/engine\/user\.ts:2 produces TicketId outside/)
  const clean = run({ [ID]: TICKET_ID, [USER]: `${IMPORT}export type Ids = readonly TicketId[]\n` })
  assert.equal(clean.status, 0, clean.stderr)
})

test('each way to make a value outside the owner file is refused', t => {
  const cases: readonly (readonly [string, string])[] = [
    [`${IMPORT}export const a = (x: string) => x as TicketId\n`, 'as-cast'],
    [`${IMPORT}export const a = (x: string) => <TicketId>x\n`, 'angle-cast'],
    [`${IMPORT}export const a = (x: string): x is TicketId => x !== ''\n`, 'type-predicate'],
    [`${IMPORT}declare const f: <T>(x: string) => T\nexport const a = f<TicketId>('')\n`, 'call-type-arg'],
    [`${IMPORT}type Ids = TicketId[]\nexport const a = (x: string[]) => x as Ids\n`, 'as-cast'],
    ["import type { TicketId as T } from '../verify/ticket-id.ts'\nexport const a = '' as T\n", 'as-cast'],
    ["import type * as ids from '../verify/ticket-id.ts'\nexport const a = '' as ids.TicketId\n", 'as-cast'],
    ["export const a = '' as import('../verify/ticket-id.ts').TicketId\n", 'as-cast'],
  ]
  for (const [source, vector] of cases) {
    const hits = refused(t, { [ID]: TICKET_ID, [USER]: source })
    assert.equal(hits.length, 1, source)
    assert.ok(hits[0]!.startsWith(`${vector} ${USER}:`), `${source} -> ${hits[0]}`)
  }
})

test('every shape of a sealed declaration is found', t => {
  const shapes = [
    'declare const tag: unique symbol\nexport interface TicketId { readonly [tag]: true }',
    'declare const tag: unique symbol\nexport declare class TicketId { private readonly [tag]: true }',
    "const tag = Symbol('ticket')\nexport type TicketId = { readonly [tag]: true }",
    "declare const tag: unique symbol\ntype Tagged<K> = string & { readonly [tag]: K }\nexport type TicketId = Tagged<'t'>",
    'declare const tag: unique symbol\ninterface Seal { readonly [tag]: true }\nexport interface TicketId extends Seal { readonly n: 1 }',
    "declare const tag: unique symbol\nexport type TicketId = { readonly kind: 'a'; readonly [tag]: true } | { readonly kind: 'b' }",
  ]
  const use = `${IMPORT}export const a = (x: never) => x as TicketId\n`
  for (const shape of shapes)
    assert.deepEqual(refused(t, { [ID]: `${shape}\n`, [USER]: use }), [`as-cast ${USER}:2`], shape)
})

test('a name passed on by another file stays sealed; another type of the same name is free', t => {
  const use = (from: string) =>
    `import type { TicketId } from '${from}'\nexport const a = (x: string) => x as TicketId\n`
  const passedOn = "export type { TicketId } from '../verify/ticket-id.ts'\n"
  assert.deepEqual(
    refused(t, { [ID]: TICKET_ID, 'src/server/engine/ids.ts': passedOn, [USER]: use('./ids.ts') }),
    [`as-cast ${USER}:2`],
  )
  const plain = 'export type TicketId = string\n'
  assert.deepEqual(
    refused(t, { [ID]: TICKET_ID, 'src/server/engine/ids.ts': plain, [USER]: use('./ids.ts') }),
    [],
  )
})

test('a registry entry moves the owner away from the tag, and is refused when it says nothing new', t => {
  const maker = `${IMPORT}export const make = (n: number) => \`t-\${n}\` as TicketId\n`
  const tag = TICKET_ID.split('\n').slice(0, 2).join('\n')
  const owned = { TicketId: { ownerFile: USER } }
  assert.deepEqual(refused(t, { [ID]: tag, [USER]: maker }, owned), [])
  assert.deepEqual(refused(t, { [ID]: TICKET_ID, [USER]: maker }, owned), [`as-cast ${ID}:4`])
  assert.throws(
    () => refused(t, { [ID]: TICKET_ID }, { TicketId: { ownerFile: ID } }),
    /says what its declaration says: delete the entry/,
  )
  assert.throws(
    () => refused(t, { [ID]: 'export type TicketId = string\n' }, { TicketId: { ownerFile: ID } }),
    /is not exported by src\/shared\/brands\.ts or sealed in another file/,
  )
})

test('a cast that is not enforced yet is printed, never silent', t => {
  const port = 'src/server/core/ports/ticket-id.ts'
  const use = `import type { TicketId } from '../core/ports/ticket-id.ts'\nexport const a = '' as TicketId\n`
  const root = tree(t, { [port]: TICKET_ID, [USER]: use })
  const report = checkBrandCasts(root, BASELINE)
  assert.deepEqual(report.violations, [])
  assert.deepEqual(report.notes, [
    `${USER}:2 produces TicketId outside its owner ${port} (not enforced yet)`,
  ])
})
