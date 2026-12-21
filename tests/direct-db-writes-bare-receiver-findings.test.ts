/**
 * P1 candidate 18: the zero-tolerance findings-write gate in `scripts/check-direct-db-writes.ts` identifies Drizzle
 * writes by the TYPE of the called method (declared by `drizzle-orm`), never the receiver's spelling: bare `db` /
 * `tx` receivers and aliased table imports are caught, Map/local `delete` calls are not, and an untyped (`any`)
 * receiver fails closed as a write.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { scanDirectDbWrites } from '../scripts/check-direct-db-writes.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'

const EMPTY = Object.freeze({})
const SCRIPT = fileURLToPath(new URL('../scripts/check-direct-db-writes.ts', import.meta.url))

/** Minimal stand-in for the `drizzle-orm` package: write methods declared by the package, tables typed by name. */
const DRIZZLE_STUB: Record<string, string> = {
  'node_modules/drizzle-orm/package.json': JSON.stringify({ name: 'drizzle-orm', version: '0.0.0', types: 'index.d.ts' }),
  'node_modules/drizzle-orm/index.d.ts': [
    'export declare class Table<N extends string = string> { readonly _: { readonly name: N } }',
    'export declare function sqliteTable<N extends string>(name: N): Table<N>',
    'export declare class BaseSQLiteDatabase {',
    '  insert(table: Table): { values(v: object): void }',
    '  update(table: Table): { set(v: object): void }',
    '  delete(table: Table): { run(): void }',
    '  transaction<T>(fn: (tx: SQLiteTransaction) => T): T',
    '}',
    'export declare class SQLiteTransaction extends BaseSQLiteDatabase {}',
    '',
  ].join('\n'),
  'src/server/storage/schema.ts':
    "import { sqliteTable } from 'drizzle-orm'\nexport const findings = sqliteTable('findings')\nexport const runs = sqliteTable('runs')\n",
}

function writeTree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-direct-db-bare-'))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function scanTree(files: Record<string, string>) {
  const root = writeTree(files)
  try {
    return scanDirectDbWrites(root, {
      moveLedger: EMPTY_MOVE_LEDGER,
      drizzleBaseline: EMPTY,
      rawSqlWriteBaseline: EMPTY,
      dynamicSqlBaseline: EMPTY,
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const BARE_RECEIVER_WRITES = [
  'export function bypass(s: any, tables: any, findings: any) {',
  '  const { db } = s',
  '  db.update(tables.findings).set({}).run()',
  '  db.transaction((tx: any) => tx.insert(findings).values({}))',
  '}',
  '',
].join('\n')

test('untyped bare-identifier receivers writing findings fail closed outside store-owned files', () => {
  const result = scanTree({ 'src/server/verify/some-module.ts': BARE_RECEIVER_WRITES })
  // db.update, db.transaction's tx.insert are findings writes; the `db.transaction` call itself is not write-shaped.
  assert.deepEqual(
    result.findingsWriteHits.map(h => [h.line, h.target]),
    [
      [3, 'findings'],
      [4, 'findings'],
    ],
  )
  assert.match(result.findingsWriteHits[0]!.method, /receiver type unresolved/)
  assert.equal(result.ok, false)
})

test('control: property-access receiver (this.db.insert(findings)) is flagged', () => {
  const result = scanTree({
    'src/server/verify/some-module.ts':
      'export class X { db: any; f(findings: any) { this.db.insert(findings).values({}) } }\n',
  })
  assert.equal(result.findingsWriteHits.length, 1)
  assert.equal(result.ok, false)
})

test('clean twin: the same bare-receiver writes inside a store-owned repo file stay allowed', () => {
  const result = scanTree({ 'src/server/storage/repos/some-repo.ts': BARE_RECEIVER_WRITES })
  assert.equal(result.findingsWriteHits.length, 0)
  assert.equal(result.ok, true)
})

const TYPED_MODULE = [
  "import type { BaseSQLiteDatabase } from 'drizzle-orm'",
  "import { findings as f, runs } from '../storage/schema.ts'",
  'export function writer(store: { db: BaseSQLiteDatabase }, cache: Map<string, number>) {',
  '  const { db } = store',
  '  db.transaction(tx => tx.insert(f).values({}))',
  '  db.update(runs).set({})',
  "  cache.delete('findings')",
  '  const local = { delete(_t: unknown) {} }',
  '  local.delete(f)',
  '}',
  '',
].join('\n')

test('typed: tx.insert of an aliased findings table is a findings write; Map/local delete are not writes', () => {
  const result = scanTree({ ...DRIZZLE_STUB, 'src/server/verify/typed-module.ts': TYPED_MODULE })
  assert.deepEqual(
    result.findingsWriteHits.map(h => [h.line, h.method, h.target]),
    [[5, 'tx.insert', 'findings']],
  )
  assert.deepEqual(
    result.directDbWriteHits.map(h => [h.line, h.method, h.target]),
    [[6, 'db.update', 'runs']],
  )
  assert.equal(result.ok, false)
})

test('real process: the CLI fails on a typed bare-receiver findings write and passes its store-owned twin', () => {
  const run = (files: Record<string, string>) => {
    const root = writeTree(files)
    try {
      return spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' })
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  const bad = run({ ...DRIZZLE_STUB, 'src/server/verify/typed-module.ts': TYPED_MODULE })
  assert.equal(bad.status, 1, bad.stderr)
  assert.match(bad.stderr, /Direct findings-table write forbidden .*typed-module\.ts:5 \(tx\.insert\(findings\)\)/)

  const twin = run({ ...DRIZZLE_STUB, 'src/server/storage/repos/typed-repo.ts': TYPED_MODULE.replaceAll('../storage/', '../') })
  assert.equal(twin.status, 0, twin.stderr)
  assert.match(twin.stdout, /^PASS: direct DB writes ratchet/)
})
