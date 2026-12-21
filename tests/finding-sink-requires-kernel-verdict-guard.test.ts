/**
 * H2 single-confirm-path guard (<5s, static + loopback-free runtime).
 *
 * a) Confirmed finding rows: production code reaches the findings table only through the store's
 *    `upsertChainFinding` / `upsertFindingRecord` writers (`scripts/check-direct-db-writes.ts` bans raw writes). The set
 *    of production files that call them is a frozen, shrink-only ledger (`FINDING_ROW_WRITERS`); a `status: 'confirmed'`
 *    object property is allowed only inside a `FindingSink.confirm(...)` argument, the sink itself, or a named
 *    witness-gated site; and no `updateProposedFinding` patch may set `status: 'confirmed'`.
 * b) `KernelConfirmedVerdict` is minted or cast only inside the kernel manifest (the real-tree brand-cast gate).
 * c) A bypassing non-kernel record is rejected at compile time (the H2 `@ts-expect-error` negatives in
 *    `tests/type-contracts/nominal-brands.typecheck.ts`, checked by `tsc`) and at runtime (`persistOobReceiptFinding`
 *    refuses a hand-built or unfrozen verification before touching storage; `kernel.verifyReceipt` mints only a confirm).
 * d) `scripts/check-direct-db-writes.ts` identifies a Drizzle write by the TYPE of the called method (declared by
 *    `drizzle-orm`), never the receiver's spelling: bare `db` / `tx` receivers and aliased table imports are caught,
 *    Map/local `delete` calls are not, and an untyped (`any`) receiver fails closed as a write.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, sep } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { scanDirectDbWrites } from '../scripts/check-direct-db-writes.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'
import { BASELINE_FILE, checkBrandCasts } from '../scripts/check-brand-casts.ts'
import type { BrandCastBaseline } from '../scripts/check-brand-casts.ts'
import { createKernel, mintKernelConfirmedVerdict } from '../src/server/kernel/index.ts'
import { buildOobReceipt, type ReceiptTranscript } from '../src/server/proof-receipt.ts'
import type { Run, Store } from '../src/server/store.ts'
import {
  persistOobReceiptFinding,
  type OobReceiptFindingInput,
} from '../src/server/verify/inline/exec-verify-finding-store.ts'

const ROOT = join(import.meta.dirname, '..')
const SOURCE_RE = /\.(?:m?ts|tsx)$/
const TEST_RE = /\.test\.(?:m?ts|tsx)$/
const STORAGE_LAYER = [`src${sep}server${sep}storage${sep}`, `src${sep}server${sep}store`]
const SINK = 'src/server/verify/finding-sink.ts'

/**
 * Shrink-only: production files (outside the storage layer) that write finding rows. Every entry names why it is not
 * yet `FindingSink.confirm`; a new writer fails, and a listed file that stops writing must leave the ledger.
 */
const FINDING_ROW_WRITERS: ReadonlyMap<string, string> = new Map([
  [SINK, 'the one kernel confirm path'],
  [
    'src/server/verify/inline/exec-verify-finding-store.ts',
    'late OOB promotion (input requires the kernel.verifyReceipt KernelConfirmedVerdict) + non-confirmed baseline leads',
  ],
  [
    'src/server/verify/inline/exec-verify.ts',
    'H2 residual: replay-spec verdict writer (follow-up stream)',
  ],
  [
    'src/server/verify/inline/exec-verify-replay.ts',
    'H2 residual: replay-spec confirmation (follow-up stream)',
  ],
])

/** `file#function` sites (besides the sink and `.confirm(...)` arguments) allowed to spell `status: 'confirmed'`. */
const CONFIRMED_LITERAL_SITES: ReadonlyMap<string, string> = new Map([
  [
    'src/server/verify/inline/exec-verify-finding-store.ts#writeOobReceiptConfirm',
    'witness-gated: module-private transactional body of persistOobReceiptFinding, reached only after its ' +
      'KernelConfirmedVerdict runtime check (OobReceiptFindingInput.verification)',
  ],
  [
    'src/server/oracle-spec.ts#evaluateProofPromotion',
    'not a finding: OracleSpec promotion-readiness result',
  ],
])

const FINDING_ROW_WRITER_METHODS: ReadonlySet<string> = new Set([
  'upsertChainFinding',
  'upsertFindingRecord',
])

function productionSources(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
    const rel = join(dir, entry.name)
    if (entry.name === 'node_modules' || entry.isSymbolicLink()) continue
    if (entry.isDirectory()) out.push(...productionSources(rel))
    else if (SOURCE_RE.test(entry.name) && !TEST_RE.test(entry.name)) out.push(rel)
  }
  return out
}

const isConfirmedLiteral = (n: ts.Node): boolean =>
  ts.isPropertyAssignment(n) &&
  (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name)) &&
  n.name.text === 'status' &&
  ts.isStringLiteralLike(n.initializer) &&
  n.initializer.text === 'confirmed'

const calleeName = (call: ts.CallExpression): string | null =>
  ts.isPropertyAccessExpression(call.expression) ? call.expression.name.text : null

/** Name of the nearest named function-like ancestor (`<anonymous>` when none). */
function enclosingFunction(n: ts.Node): string {
  for (let cur = n.parent; cur && !ts.isSourceFile(cur); cur = cur.parent) {
    if ((ts.isFunctionDeclaration(cur) || ts.isMethodDeclaration(cur)) && cur.name)
      return cur.name.getText()
    if (!ts.isVariableDeclaration(cur) || !ts.isIdentifier(cur.name) || !cur.initializer) continue
    if (ts.isArrowFunction(cur.initializer) || ts.isFunctionExpression(cur.initializer))
      return cur.name.text
  }
  return '<anonymous>'
}

const insideCallNamed = (n: ts.Node, name: string): boolean => {
  for (let cur = n.parent; cur && !ts.isSourceFile(cur); cur = cur.parent) {
    if (ts.isCallExpression(cur) && calleeName(cur) === name) return true
  }
  return false
}

interface ConfirmScan {
  readonly writers: ReadonlySet<string>
  readonly literalViolations: readonly string[]
  readonly patchViolations: readonly string[]
}

function scanConfirmWrites(): ConfirmScan {
  const writers = new Set<string>()
  const literalViolations: string[] = []
  const patchViolations: string[] = []
  for (const abs of [...productionSources('src'), ...productionSources('worker')]) {
    const rel = relative(ROOT, join(ROOT, abs)).split(sep).join('/')
    const text = readFileSync(join(ROOT, abs), 'utf8')
    const writes = [...FINDING_ROW_WRITER_METHODS].some(m => text.includes(m))
    if (!writes && !text.includes('confirmed')) continue
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
    const storage = STORAGE_LAYER.some(prefix => abs.startsWith(prefix))
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && !storage) {
        const name = calleeName(n)
        if (name !== null && FINDING_ROW_WRITER_METHODS.has(name)) writers.add(rel)
        if (
          name === 'updateProposedFinding' &&
          n.arguments.some(a => containsConfirmedLiteral(a))
        ) {
          patchViolations.push(`${rel}:${sf.getLineAndCharacterOfPosition(n.getStart()).line + 1}`)
        }
      }
      if (isConfirmedLiteral(n) && !storage && rel !== SINK && !insideCallNamed(n, 'confirm')) {
        const site = `${rel}#${enclosingFunction(n)}`
        if (!CONFIRMED_LITERAL_SITES.has(site)) literalViolations.push(site)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  return { writers, literalViolations, patchViolations }
}

function containsConfirmedLiteral(n: ts.Node): boolean {
  let hit = false
  const visit = (c: ts.Node): void => {
    if (hit) return
    if (isConfirmedLiteral(c)) hit = true
    else ts.forEachChild(c, visit)
  }
  visit(n)
  return hit
}

test('a) confirmed finding rows: frozen writer ledger, no stray confirmed literal, no confirming patch', () => {
  const { writers, literalViolations, patchViolations } = scanConfirmWrites()
  const unlisted = [...writers].filter(f => !FINDING_ROW_WRITERS.has(f)).sort()
  assert.deepEqual(
    unlisted,
    [],
    `new finding-row writers must persist through FindingSink.confirm: ${unlisted}`,
  )
  const stale = [...FINDING_ROW_WRITERS.keys()].filter(f => !writers.has(f)).sort()
  assert.deepEqual(
    stale,
    [],
    `shrink FINDING_ROW_WRITERS (no longer writes finding rows): ${stale}`,
  )
  assert.deepEqual(
    literalViolations,
    [],
    'status: confirmed outside FindingSink.confirm / witness-gated sites',
  )
  assert.deepEqual(patchViolations, [], 'updateProposedFinding may never confirm a finding')
  const unusedSites = [...CONFIRMED_LITERAL_SITES.keys()].filter(site => {
    const [file, fn] = site.split('#') as [string, string]
    return !readFileSync(join(ROOT, file), 'utf8').includes(fn)
  })
  assert.deepEqual(unusedSites, [], `prune CONFIRMED_LITERAL_SITES: ${unusedSites}`)
})

test('b) KernelConfirmedVerdict is minted or cast only inside the kernel manifest', () => {
  const baseline = JSON.parse(readFileSync(join(ROOT, BASELINE_FILE), 'utf8')) as BrandCastBaseline
  const report = checkBrandCasts(ROOT, baseline)
  const kernelVerdictEscapes = report.violations.filter(v =>
    /KernelConfirmedVerdict|mintKernelConfirmedVerdict/.test(v.detail),
  )
  assert.deepEqual(kernelVerdictEscapes, [])
})

test('c) compile-time: the H2 type-contract negatives stay pinned beside their positive controls', () => {
  const contracts = readFileSync(
    join(ROOT, 'tests/type-contracts/nominal-brands.typecheck.ts'),
    'utf8',
  )
  for (const pin of [
    '// @ts-expect-error H2: a hand-built (unminted) receipt verification never reaches a confirmed OOB row',
    '// @ts-expect-error H2: a baseline row can never be written `confirmed`',
    '// @ts-expect-error H2: a matrix_tenancy outcome is not a kernel confirmation',
    '// @ts-expect-error H2: a worker script_proof outcome is not a kernel confirmation',
  ]) {
    assert.ok(contracts.includes(pin), `missing compile-time negative: ${pin}`)
  }
})

const ORIGIN = 'http://127.0.0.1:4599'
const TOKEN = 'kovo-canary-h2bb00112233445566778899'

/** The late promotion's hand-built 1-entry receipt + transcript (one carrier, one delivered late callback). */
function lateOobReceipt(boundaryExchangeId: string | null): {
  readonly receipt: ReturnType<typeof buildOobReceipt>
  readonly transcript: ReceiptTranscript
} {
  const receipt = buildOobReceipt({
    vulnClass: 'ssrf',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/integrations/preview',
    exchangeIds: ['carrier'],
    oobEventId: 'evt-late',
    claimedDelta:
      'The target fetched the injected SSRF canary after its HTTP response (durable late callback).',
  })
  const transcript: ReceiptTranscript = {
    entries: [
      {
        exchangeId: 'carrier',
        step: {
          id: 'carrier',
          arm: 'probe',
          method: 'POST',
          route: '/api/integrations/preview',
          pathAndQuery: '/api/integrations/preview',
          status: 202,
          actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          body: '{"queued":true}',
          requestHeaders: null,
          responseHeaders: null,
        },
        carrierText: `/api/integrations/preview\n{}\n{"url":"http://collector.kovo.invalid/c/${TOKEN}"}`,
      },
    ],
    oobEvents: [
      {
        id: 'evt-late',
        callbackId: 'cb-late',
        canaryId: 'can-late',
        token: TOKEN,
        targetOrigin: ORIGIN,
        delivered: true,
        stage: 'late',
        receivedAtMs: 1_700_000_004_400,
        latencyMs: 4_200,
        ...(boundaryExchangeId
          ? {
              custodyBoundary: {
                tier: 'response_secret_readback' as const,
                probeExchangeId: boundaryExchangeId,
              },
            }
          : {}),
      },
    ],
  }
  return { receipt, transcript }
}

/** Storage that fails the test on first touch: the witness gate must refuse before any read or write. */
const untouchableStorage = new Proxy({} as Store, {
  get(_t, prop) {
    throw new Error(`storage touched: ${String(prop)}`)
  },
})
const run = { id: 'run-h2', candidates: [], approved: [] } as unknown as Run

test('c) runtime: hand-built, unfrozen or unconfirmed OOB verifications never reach storage', () => {
  const kernel = createKernel()
  // The R3-05 rejecting shape: the K4 tier was witnessed on another carrier -> the kernel never mints a witness.
  const forgedTier = lateOobReceipt('ex-other-carrier')
  const rejected = kernel.verifyReceipt(forgedTier.receipt, forgedTier.transcript)
  assert.equal(rejected.confirmed, false)
  assert.equal(Object.isFrozen(rejected), false, 'a rejection is never a frozen witness')
  const blind = lateOobReceipt(null)
  assert.equal(kernel.verifyReceipt(blind.receipt, blind.transcript).confirmed, false)

  const base = {
    vulnClass: 'ssrf' as const,
    origin: ORIGIN,
    param: null,
    carrier: { id: 'carrier', assignmentId: null },
    receipt: forgedTier.receipt,
    subscriptionId: 'sub-late',
  }
  const handBuilt = { ...rejected, confirmed: true }
  const witness = mintKernelConfirmedVerdict({ ...rejected, confirmed: true })
  for (const verification of [rejected, handBuilt, { ...witness }]) {
    const input = { ...base, verification } as unknown as OobReceiptFindingInput
    assert.throws(
      () => persistOobReceiptFinding(untouchableStorage, run, input),
      (err: Error & { code?: string }) =>
        err.code === 'invariant.oob_receipt_requires_kernel_verdict',
    )
  }
})

test('c) clean twin: the carrier-bound tier confirms and its minted witness passes the gate', () => {
  const kernel = createKernel()
  const twin = lateOobReceipt('carrier')
  const verdict = kernel.verifyReceipt(twin.receipt, twin.transcript)
  assert.equal(verdict.confirmed, true, verdict.reason)
  if (!verdict.confirmed) return
  assert.ok(Object.isFrozen(verdict), 'the facade hands a confirm back only as its frozen witness')
  const input: OobReceiptFindingInput = {
    vulnClass: 'ssrf',
    origin: ORIGIN,
    param: null,
    carrier: { id: 'carrier', assignmentId: null },
    receipt: twin.receipt,
    verification: verdict,
    subscriptionId: 'sub-late',
  }
  // The gate admits the witness; `run` has no approved asset so the persist step ends before any storage write.
  assert.equal(persistOobReceiptFinding(untouchableStorage, run, input), false)
})

const EMPTY_BASELINE = Object.freeze({})
const DIRECT_DB_WRITES_SCRIPT = fileURLToPath(
  new URL('../scripts/check-direct-db-writes.ts', import.meta.url),
)

/** Minimal stand-in for the `drizzle-orm` package: write methods declared by the package, tables typed by name. */
const DRIZZLE_STUB: Record<string, string> = {
  'node_modules/drizzle-orm/package.json': JSON.stringify({
    name: 'drizzle-orm',
    version: '0.0.0',
    types: 'index.d.ts',
  }),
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
      drizzleBaseline: EMPTY_BASELINE,
      rawSqlWriteBaseline: EMPTY_BASELINE,
      dynamicSqlBaseline: EMPTY_BASELINE,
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

test('d) untyped bare-identifier receivers writing findings fail closed outside store-owned files', () => {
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

test('d) control: property-access receiver (this.db.insert(findings)) is flagged', () => {
  const result = scanTree({
    'src/server/verify/some-module.ts':
      'export class X { db: any; f(findings: any) { this.db.insert(findings).values({}) } }\n',
  })
  assert.equal(result.findingsWriteHits.length, 1)
  assert.equal(result.ok, false)
})

test('d) clean twin: the same bare-receiver writes inside a store-owned repo file stay allowed', () => {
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

test('d) typed: tx.insert of an aliased findings table is a findings write; Map/local delete are not writes', () => {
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

test('d) real process: the CLI fails on a typed bare-receiver findings write and passes its store-owned twin', () => {
  const run = (files: Record<string, string>) => {
    const root = writeTree(files)
    try {
      return spawnSync(process.execPath, [DIRECT_DB_WRITES_SCRIPT, '--root', root], {
        encoding: 'utf8',
      })
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  const bad = run({ ...DRIZZLE_STUB, 'src/server/verify/typed-module.ts': TYPED_MODULE })
  assert.equal(bad.status, 1, bad.stderr)
  assert.match(
    bad.stderr,
    /Direct findings-table write forbidden .*typed-module\.ts:5 \(tx\.insert\(findings\)\)/,
  )

  const twin = run({
    ...DRIZZLE_STUB,
    'src/server/storage/repos/typed-repo.ts': TYPED_MODULE.replaceAll('../storage/', '../'),
  })
  assert.equal(twin.status, 0, twin.stderr)
  assert.match(twin.stdout, /^PASS: direct DB writes ratchet/)
})
