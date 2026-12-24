/**
 * Rules 13-15 dataflow half (`scripts/lib/lossless-binding-identity-dataflow.ts`, QA lossy-identity-keys third cycle
 * `c60-99b838a66c` / `c60-5c7226d52f` / `systemic-504f2badc2`): planted negative controls for the four shapes the
 * call-shape rules let through, each failing the firewall fail-closed, and each migrated twin passing:
 *   1. a decoded JSON double stringified into an equality without the wire numerals (`decoded-json-identity`);
 *   2. `String(n)` handed to a callback a caller binds to `ids.add` (`parsed-number-identity` through one hop);
 *   3. `${k}=${v}` over pairs decoded into a local array by a `forEachKv`-style callback (`unencoded-query-rejoin`);
 *   4. a body-field `asJson(b.body)` quantity operand without `repeatsJsonKey` / the sealed reading (`unguarded-json-quantity`).
 * The four real kernel sites migrated in the same change scan clean, and the real script process fails each planted
 * shape outside its ratchet.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { scanLossyIdentityKeys } from '../scripts/lib/lossless-binding-identity-keys.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = 'src/server/kernel/support/planted-dataflow.ts'
const parse = (rel: string, text: string): ts.SourceFile =>
  ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
const hits = (rel: string, text: string): string[] =>
  scanLossyIdentityKeys(rel, parse(rel, text)).map(h => `${h.line}:${h.rule}`)

const DECODED_JSON = [
  'export function coLocates(text: string, key: string): boolean {',
  '  const wire = parseWireJsonText(text)',
  "  if (wire.kind !== 'unique') return false",
  '  return Object.values(wire.value as object).some(v => String(v) === key)',
  '}',
]
const DECODED_JSON_TWIN = [
  'export function coLocates(text: string, key: string): boolean {',
  '  const wire = parseWireJsonText(text)',
  "  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return false",
  '  return Object.values(wire.value as object).some(v => String(v) === key)',
  '}',
]
const CALLBACK_NUMBER = [
  'function eachLeaf(root: unknown, visit: (leaf: string) => void): void {',
  "  if (typeof root === 'number') visit(String(root))",
  '}',
  'export function issued(root: unknown, ids: Set<string>): void {',
  '  eachLeaf(root, leaf => ids.add(leaf))',
  '}',
]
const CALLBACK_DISPLAY = [
  'function eachLeaf(root: unknown, visit: (leaf: string) => void): void {',
  "  if (typeof root === 'number') visit(String(root))",
  '}',
  'export function show(root: unknown, lines: string[]): void {',
  '  eachLeaf(root, leaf => console.log(leaf))',
  '}',
]
const QUERY_REJOIN = [
  'function forEachKv(raw: string, fn: (k: string, v: string) => void): void {',
  "  for (const part of raw.split('&')) fn(part.split('=')[0] ?? '', part.split('=')[1] ?? '')",
  '}',
  'export function canonicalQuery(query: string): string {',
  '  const pairs: Array<[string, string]> = []',
  '  forEachKv(query, (rk, rv) => {',
  '    pairs.push([decodeURIComponent(rk), decodeURIComponent(rv)])',
  '  })',
  '  return pairs.map(([k, v]) => `${k}=${v}`).join("&")',
  '}',
]
const QUERY_REJOIN_TWIN = QUERY_REJOIN.map(l =>
  l.includes('`${k}=${v}`')
    ? '  return pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&")'
    : l,
)
const QUANTITY = [
  'export function delta(b: { json?: unknown; body?: string }, f: { json?: unknown; body?: string }): number {',
  '  const before = readNumber(asJson(b.body))',
  '  const after = readNumber(asJson(f.body))',
  '  return after - before',
  '}',
]
/** The sealed three-state reading (`readBodyJson`: `unread` on a repeated key) is the migrated twin. */
const QUANTITY_TWIN = [
  'export function delta(b: { json?: unknown; body?: string }, f: { json?: unknown; body?: string }): number {',
  '  const [rb, rf] = [readBodyJson(b), readBodyJson(f)]',
  "  if (rb.kind !== 'parsed' || rf.kind !== 'parsed') return Number.NaN",
  '  const before = readNumber(rb.value)',
  '  const after = readNumber(rf.value)',
  '  return after - before',
  '}',
]
/** A repeated-key gate keeps an `asJson` body read a guarded twin too. */
const QUANTITY_GUARDED_TWIN = [
  'export function delta(b: { json?: unknown; body?: string }, f: { json?: unknown; body?: string }): number {',
  '  if (repeatsJsonKey(b.body) || repeatsJsonKey(f.body)) return Number.NaN',
  '  const before = readNumber(asJson(b.body))',
  '  const after = readNumber(asJson(f.body))',
  '  return after - before',
  '}',
]
const PLANTED = [...DECODED_JSON, ...CALLBACK_NUMBER, ...QUERY_REJOIN, ...QUANTITY].join('\n')
const MIGRATED = [
  ...DECODED_JSON_TWIN,
  ...CALLBACK_DISPLAY,
  ...QUERY_REJOIN_TWIN,
  ...QUANTITY_TWIN,
].join('\n')

describe('rules 13-15 dataflow: planted lossy shapes', () => {
  it('a decoded JSON double stringified into an equality without exact numerals', () => {
    assert.deepEqual(hits(KERNEL_FILE, DECODED_JSON.join('\n')), ['4:decoded-json-identity'])
    assert.deepEqual(hits(KERNEL_FILE, DECODED_JSON_TWIN.join('\n')), [])
  })

  it('String(number) handed to a callback a caller binds to an identity set', () => {
    assert.deepEqual(hits(KERNEL_FILE, CALLBACK_NUMBER.join('\n')), ['2:parsed-number-identity'])
    assert.deepEqual(hits(KERNEL_FILE, CALLBACK_DISPLAY.join('\n')), [])
  })

  it('${k}=${v} over decoded pairs carried in a local array', () => {
    assert.deepEqual(hits(KERNEL_FILE, QUERY_REJOIN.join('\n')), ['9:unencoded-query-rejoin'])
    assert.deepEqual(hits(KERNEL_FILE, QUERY_REJOIN_TWIN.join('\n')), [])
  })

  it('a body-field asJson quantity operand without repeatsJsonKey or the sealed reading', () => {
    assert.deepEqual(hits(KERNEL_FILE, QUANTITY.join('\n')), ['4:unguarded-json-quantity'])
    assert.deepEqual(hits(KERNEL_FILE, QUANTITY_TWIN.join('\n')), [])
    assert.deepEqual(hits(KERNEL_FILE, QUANTITY_GUARDED_TWIN.join('\n')), [])
    // A non-body `asJson` operand (a parsed value, not a body re-parse) is out of the rule.
    assert.deepEqual(hits(KERNEL_FILE, QUANTITY.join('\n').replaceAll('.body)', '.json)')), [])
  })

  it('a re-encoding canonicalizer is no raw decoder, and files outside the trees stay out of scope', () => {
    const canon = [
      'function canon(raw: string): { encoded: string } {',
      '  return { encoded: encodeURIComponent(decodeURIComponent(raw)) }',
      '}',
      'export const join = (k: string, v: string): string => `${canon(k).encoded}=${canon(v).encoded}`',
    ].join('\n')
    assert.deepEqual(hits(KERNEL_FILE, canon), [])
    assert.deepEqual(hits('src/server/engine/planted.ts', PLANTED), [])
  })

  it('the four migrated real kernel sites scan clean', () => {
    for (const rel of [
      'src/server/kernel/causal/adapters/grant-window-hops.ts',
      'src/server/kernel/support/object-binding-audience.ts',
      'src/server/kernel/invariants/credential-provenance.ts',
      'src/server/kernel/oracles/family-3.ts',
    ])
      assert.deepEqual(hits(rel, readFileSync(join(REPO_ROOT, rel), 'utf8')), [], rel)
  })
})

describe('rules 13-15 dataflow: real script process', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const fixture = (src: string): string => {
    const root = mkdtempSync(join(tmpdir(), 'llb-identity-dataflow-'))
    roots.push(root)
    mkdirSync(join(root, dirname(KERNEL_FILE)), { recursive: true })
    mkdirSync(join(root, 'scripts'), { recursive: true })
    writeFileSync(join(root, KERNEL_FILE), `${src}\n`)
    writeFileSync(
      join(root, 'scripts/kernel-manifest.json'),
      JSON.stringify({ version: 1, files: [KERNEL_FILE] }),
    )
    writeFileSync(
      join(root, 'scripts/lossless-binding-pending.json'),
      JSON.stringify({ version: 1, description: 'fixture', pending: {} }),
    )
    return root
  }
  const run = (root: string) =>
    spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-lossless-binding-firewall.ts'), '--root', root],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 },
    )

  it('fails every planted shape outside the ratchet (fail closed)', () => {
    const r = run(fixture(PLANTED))
    assert.equal(r.status, 1, r.stderr)
    assert.ok(
      r.stderr.includes(`${KERNEL_FILE}: 4 lossy identity key(s) in a file outside the ratchet`),
      r.stderr,
    )
    for (const rule of [
      '4:decoded-json-identity',
      '7:parsed-number-identity',
      '20:unencoded-query-rejoin',
      '25:unguarded-json-quantity',
    ])
      assert.ok(r.stderr.includes(rule), `${rule}\n${r.stderr}`)
  })

  it('passes the migrated twins', () => {
    const r = run(fixture(MIGRATED))
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
  })
})
