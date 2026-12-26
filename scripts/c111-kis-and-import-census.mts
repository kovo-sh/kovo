#!/usr/bin/env node
/**
 * c111 Wave 0 `G0` scorecard census (`W0-D`): deterministic, read-only, `$0` (no LLM, no network, no writes except the
 * optional `--json` report). Five sections over the synced proof-GT cassette bundle, the parity corpus, and the repo:
 *
 *   1. KIS v2 -> v3 upcast parity: every stored `kis-tagged/v1` capsule is re-encoded as `kis-cas/v3` (content-addressed
 *      exchanges) and read back through the single KIS reader; SHA-256 integrity errors, canonical capsule-digest
 *      mismatches, and kernel verdict diffs (`evaluateSnapshot` on both decodes) must all be 0.
 *   2. Cassette reconciliation: dynamic per-target / per-cohort denominators and one exact disposition per record
 *      (ground truth via the ONE `pairAccounting` fold, incl. `twin_absent`; decoys by their replayed verdict).
 *   3. B1-B4 partition of every `victim_object_binding_missing` record, from typed capsule structure only:
 *      B2 the owner seed names a host DB-planted row (`kis-planted-row-codec.ts`); B1 the owner seed was minted on the
 *      wire by a recorded state-changing 2xx/3xx owner exchange (creatable; `prg` = 3xx + Location); B3 not creatable
 *      or planted but a control exchange records an HTTP denial (401/403/404); B4 none of these (unplanted immutable).
 *   4. Off-wire RBAC Tier 1a: kernel-confirmed ground-truth findings whose `IntraTenantRolePremise` is off-wire
 *      (`whitebox_guard`, `schema_role_annotation`): cassettes (replayed now) and parity-corpus TP
 *      pins (confirmed by the `kernel-parity-pin` gate).
 *   5. Canonical TypeScript-AST import census of the frozen authz monoliths: the `legacy-oracle-freeze.json` entries
 *      whose replacement is the authz causal bridge (`settleCausalAuthz`), split by kernel / non-kernel `src/` /
 *      `scripts/` / `tests/`. The freeze manifest is retired (absent): the census then reports 0 monoliths.
 *
 * Privacy: stdout carries aggregates only; target slugs appear in `--json` only when it is written outside the repo.
 * Exit: 0 = census computed and upcast parity holds; 1 = upcast parity broken; 2 = usage / input error.
 */
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import type { IntraTenantRolePremise } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { isSafeMethod } from '../src/server/core/http/method-semantics.ts'
import { redact } from '../src/server/redact.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
  recordKernelCall,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  decodeKisPlantedRow,
  kisPlantedCustodyRowsOf,
} from '../src/server/verify/replay/kis-planted-row-codec.ts'
import {
  externalizeKisExchanges,
  KIS_CAS_CODEC,
  KIS_INLINE_ONLY,
  kisInsertExchangeResolver,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { atomicWriteJsonSync } from './lib/atomic-json.mts'
import { PROOF_GT_CASSETTES_REL } from './lib/kovo-paths.mts'
import { type ProofGtCassetteV1, readProofGtCassettes } from './lib/proof-gt-cassette.mts'
import {
  pairAccounting,
  type PairRow,
  type ProofGtVerdictKind,
} from './lib/proof-gt-pair-accounting.mts'
import { isInsideRepo } from './lib/public-summary.mts'
import { extractResolvedImports, loadResolverConfig, toPosix } from './lib/ts-imports.ts'
import './lib/script-beacon.mts' // [stale-watch]

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEFAULT_CASSETTES = join(homedir(), PROOF_GT_CASSETTES_REL, 'latest.jsonl.gz')
const CENSUS_SCHEMA = 'kovo.c111-g0-census/v1'
const VOBM = 'victim_object_binding_missing'
const OFF_WIRE_PREMISES: readonly IntraTenantRolePremise['kind'][] = [
  'whitebox_guard',
  'schema_role_annotation',
]
const AUTHZ_BRIDGE = 'settleCausalAuthz'
const DENIAL_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])
const SOURCE_EXT = /\.(?:ts|tsx|mts|cts)$/
const IMPORT_BUCKETS = ['src/server/kernel/', 'src/', 'scripts/', 'tests/'] as const
type ImportBucket = (typeof IMPORT_BUCKETS)[number]

class CensusUsageError extends Error {}

type Tally = Record<string, number>
const bump = (t: Tally, key: string, by = 1): void => void (t[key] = (t[key] ?? 0) + by)
const sorted = (t: Tally): Tally =>
  Object.fromEntries(Object.entries(t).sort(([a], [b]) => a.localeCompare(b)))
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
/** Structural field view of a sealed snapshot (plain JSON object) without an escape cast; fails loudly otherwise. */
const fieldsOf = (v: unknown): Record<string, unknown> => {
  if (!isObj(v)) throw new Error('c111 census: expected a plain-object kernel snapshot')
  return v
}
const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

/** Key-sorted JSON: the one serialization the capsule digests are taken over. */
function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`
  if (isObj(v)) {
    const keys = Object.keys(v).sort()
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`
  }
  return JSON.stringify(v) ?? 'null'
}

/** Verdict identity compared across decodes: `unreplayable` | `confirmed` | `rejected:<reason>`. */
function verdictKey(snapshot: KernelInputSnapshotV1): string {
  const r = evaluateSnapshot(snapshot)
  if (r === null) return 'unreplayable'
  return r.confirmed ? 'confirmed' : `rejected:${r.rejectedBy ?? r.reasonCode ?? 'unknown'}`
}
const verdictKind = (key: string): ProofGtVerdictKind =>
  key === 'confirmed' ? 'confirmed' : key === 'unreplayable' ? 'unreplayable' : 'rejected'

interface CaseFacts {
  readonly cassette: ProofGtCassetteV1
  /** `null` = the stored capsule is unreadable (counted, never replayed). */
  readonly snapshot: KernelInputSnapshotV1 | null
  readonly verdict: string
}

// ---- 1. KIS v2 -> v3 upcast parity ---------------------------------------------------------------------------------
function upcastParity(cassettes: readonly ProofGtCassetteV1[]) {
  const storedCodecs: Tally = {}
  const storedReadErrors: Tally = {}
  const upcastReadErrors: Tally = {}
  let sha256Errors = 0,
    digestMismatches = 0,
    verdictDiffs = 0,
    externalizedExchanges = 0,
    upcast = 0
  const facts: CaseFacts[] = []
  for (const cassette of cassettes) {
    const stored = readKernelInputSnapshot(JSON.stringify(cassette.snapshot), KIS_INLINE_ONLY)
    if (!stored.ok) {
      bump(storedReadErrors, stored.reason)
      facts.push({ cassette, snapshot: null, verdict: 'unreadable' })
      continue
    }
    bump(storedCodecs, stored.storage)
    const verdict = verdictKey(stored.snapshot)
    facts.push({ cassette, snapshot: stored.snapshot, verdict })
    const encoded = recordKernelCall(stored.snapshot)
    const { tree, exchanges } = externalizeKisExchanges(encoded)
    externalizedExchanges += exchanges.length
    const casText = JSON.stringify({ ...(tree as Record<string, unknown>), codec: KIS_CAS_CODEC })
    const v3 = readKernelInputSnapshot(casText, kisInsertExchangeResolver(exchanges))
    if (!v3.ok) {
      const integrity = ['digest_mismatch', 'missing_exchange', 'malformed_exchange_ref'].includes(
        v3.reason,
      )
      if (integrity) sha256Errors++
      bump(upcastReadErrors, v3.reason)
      continue
    }
    upcast++
    if (sha256(canonicalJson(encoded)) !== sha256(canonicalJson(recordKernelCall(v3.snapshot))))
      digestMismatches++
    if (verdictKey(v3.snapshot) !== verdict) verdictDiffs++
  }
  const readErrors = Object.values(upcastReadErrors).reduce((a, b) => a + b, 0)
  const section = {
    records: cassettes.length,
    storedCodecs: sorted(storedCodecs),
    storedReadErrors: sorted(storedReadErrors),
    upcast,
    externalizedExchanges,
    upcastReadErrors: sorted(upcastReadErrors),
    sha256Errors,
    digestMismatches,
    verdictDiffs,
    parity: sha256Errors === 0 && digestMismatches === 0 && verdictDiffs === 0 && readErrors === 0,
  }
  return { section, facts }
}

// ---- 2. Cassette reconciliation ------------------------------------------------------------------------------------
function reconcile(facts: readonly CaseFacts[], withSlugs: boolean) {
  const readable = facts.filter(f => f.snapshot !== null)
  const rows: PairRow[] = readable.map(f => ({
    caseId: f.cassette.caseId,
    app: f.cassette.app,
    findingId: f.cassette.findingId,
    pairedFindingIds: f.cassette.pairedFindingIds ?? [],
    isDecoy: f.cassette.isDecoy,
    kernelOracle: f.snapshot!.oracle,
    verdictKind: verdictKind(f.verdict),
  }))
  const acct = pairAccounting(rows)
  const dispositionOf = new Map<string, string>()
  rows.forEach((r, i) => {
    const d = acct.dispositions[i]
    dispositionOf.set(r.caseId, d ? `gt:${d.kind}` : `decoy:${r.verdictKind}`)
  })
  const creditedIds = new Set(rows.filter((_, i) => acct.credited[i]).map(r => r.caseId))
  const slugs = [...new Set(facts.map(f => f.cassette.app))].sort()
  const targets = slugs.map((app, i) => {
    const mine = facts.filter(f => f.cassette.app === app)
    const dispositions: Tally = {}
    const baselineDrift: Tally = {}
    for (const f of mine) {
      bump(dispositions, dispositionOf.get(f.cassette.caseId) ?? 'snapshot_unreadable')
      const now = verdictKind(f.verdict)
      bump(baselineDrift, `${f.cassette.baselineVerdict ?? 'unstamped'}->${now}`)
    }
    return {
      target: `target-${String(i + 1).padStart(2, '0')}`,
      ...(withSlugs ? { app } : {}),
      records: mine.length,
      groundTruth: mine.filter(f => !f.cassette.isDecoy).length,
      decoys: mine.filter(f => f.cassette.isDecoy).length,
      credited: mine.filter(f => creditedIds.has(f.cassette.caseId)).length,
      dispositions: sorted(dispositions),
      baselineToReplay: sorted(baselineDrift),
    }
  })
  const cohorts: Record<
    string,
    { records: number; groundTruth: number; decoys: number; targets: number }
  > = {}
  for (const cohort of [...new Set(facts.map(f => f.cassette.cohort ?? 'unstamped'))].sort()) {
    const mine = facts.filter(f => (f.cassette.cohort ?? 'unstamped') === cohort)
    cohorts[cohort] = {
      records: mine.length,
      groundTruth: mine.filter(f => !f.cassette.isDecoy).length,
      decoys: mine.filter(f => f.cassette.isDecoy).length,
      targets: new Set(mine.map(f => f.cassette.app)).size,
    }
  }
  const totals: Tally = {}
  for (const t of targets) for (const [k, v] of Object.entries(t.dispositions)) bump(totals, k, v)
  const dispositionTotal = Object.values(totals).reduce((a, b) => a + b, 0)
  return {
    targetCount: slugs.length,
    records: facts.length,
    cohorts,
    dispositions: sorted(totals),
    reconciled: dispositionTotal === facts.length,
    twinAbsent: totals['gt:twin_absent'] ?? 0,
    confirmedUncredited: rows.filter(
      (r, i) => r.verdictKind === 'confirmed' && !r.isDecoy && !acct.credited[i],
    ).length,
    decoyConfirmed: acct.gate.fpP0,
    provable0fp: acct.provable0fp,
    provableBreakdown: acct.provableBreakdown,
    accountingHealth: acct.accountingHealth.status,
    targets,
  }
}

// ---- 3. B1-B4 partition of victim_object_binding_missing -----------------------------------------------------------
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])
const headerValue = (bag: unknown, name: string): unknown =>
  isObj(bag) ? Object.entries(bag).find(([k]) => k.toLowerCase() === name)?.[1] : undefined

function bindingClass(snapshot: KernelInputSnapshotV1): {
  cls: 'B1' | 'B2' | 'B3' | 'B4'
  prg: boolean
} {
  const s = fieldsOf(snapshot)
  const factById = new Map(
    arr(s.facts)
      .filter(isObj)
      .map(f => [String(f.exchangeId), f]),
  )
  const seeds = arr(s.canaries)
    .filter(isObj)
    .filter(c => c.purpose === 'victim_seed')
  const sealed = new Set(kisPlantedCustodyRowsOf(snapshot).map(r => r.plaintext))
  if (
    seeds.some(c => {
      const d = decodeKisPlantedRow(c)
      return sealed.has(String(c.value)) || (d.ok && d.slot.kind !== 'none')
    })
  )
    return { cls: 'B2', prg: false }
  const mints = seeds
    .map(c =>
      typeof c.mintedInExchangeId === 'string' ? factById.get(c.mintedInExchangeId) : undefined,
    )
    .filter(isObj)
    .filter(
      f =>
        !isSafeMethod(f.method) &&
        typeof f.status === 'number' &&
        f.status >= 200 &&
        f.status < 400,
    )
  if (mints.length > 0) {
    const prg = mints.some(
      f => Number(f.status) >= 300 && headerValue(f.responseHeaders, 'location') !== undefined,
    )
    return { cls: 'B1', prg }
  }
  const claims = isObj(s.claims) ? s.claims : {}
  const controls = [...arr(claims.controls), ...arr(claims.anonControls)].map(id =>
    factById.get(String(id)),
  )
  if (controls.some(f => isObj(f) && DENIAL_STATUSES.has(Number(f.status))))
    return { cls: 'B3', prg: false }
  return { cls: 'B4', prg: false }
}

function bindingPartition(facts: readonly CaseFacts[]) {
  const partition: Tally = { B1: 0, B2: 0, B3: 0, B4: 0 }
  const bySide: Tally = {}
  let prg = 0,
    viaReplay = 0,
    viaBaseline = 0
  for (const f of facts) {
    const now = f.verdict === `rejected:${VOBM}`
    const baseline = f.cassette.baselineRejectReason === VOBM
    if (f.snapshot === null || (!now && !baseline)) continue
    if (now) viaReplay++
    if (baseline) viaBaseline++
    const c = bindingClass(f.snapshot)
    bump(partition, c.cls)
    bump(bySide, `${c.cls}:${f.cassette.isDecoy ? 'decoy' : 'groundTruth'}`)
    if (c.prg) prg++
  }
  const records = Object.values(partition).reduce((a, b) => a + b, 0)
  return { records, viaReplay, viaBaseline, partition, b1Prg: prg, bySide: sorted(bySide) }
}

// ---- 4. Off-wire RBAC Tier 1a ---------------------------------------------------------------------------------------
const premiseKind = (v: unknown): string | null =>
  isObj(v) && typeof v.kind === 'string' ? v.kind : null
const isOffWire = (kind: string | null): kind is IntraTenantRolePremise['kind'] =>
  kind !== null && (OFF_WIRE_PREMISES as readonly string[]).includes(kind)

function offWireRbac(facts: readonly CaseFacts[], corpusDir: string) {
  const cassettes: Tally = Object.fromEntries(OFF_WIRE_PREMISES.map(k => [k, 0]))
  for (const f of facts) {
    if (f.cassette.isDecoy || f.verdict !== 'confirmed' || f.snapshot === null) continue
    const kind = premiseKind(fieldsOf(f.snapshot).policyPremise)
    if (isOffWire(kind)) bump(cassettes, kind)
  }
  const corpus: Tally = Object.fromEntries(OFF_WIRE_PREMISES.map(k => [k, 0]))
  const corpusCases = new Set<string>()
  for (const file of existsSync(corpusDir)
    ? readdirSync(corpusDir)
        .filter(n => n.endsWith('.json'))
        .sort()
    : []) {
    const fixture: unknown = JSON.parse(readFileSync(join(corpusDir, file), 'utf8'))
    if (!isObj(fixture)) continue
    for (const [key, pins] of Object.entries(fixture)) {
      if (!key.endsWith('Pins')) continue
      for (const pin of arr(pins).filter(isObj)) {
        if (pin.side !== 'tp') continue
        const input = isObj(pin.input) ? pin.input : {}
        const snap = isObj(pin.snapshot) ? pin.snapshot : {}
        const kind = premiseKind(input.premise) ?? premiseKind(snap.policyPremise)
        if (!isOffWire(kind)) continue
        bump(corpus, kind)
        corpusCases.add(file)
      }
    }
  }
  const sum = (t: Tally): number => Object.values(t).reduce((a, b) => a + b, 0)
  return {
    premiseKinds: [...OFF_WIRE_PREMISES],
    cassettes: {
      confirmedGroundTruth: sum(cassettes),
      byPremise: sorted(cassettes),
      authority: 'replayed',
    },
    parityCorpus: {
      tpPins: sum(corpus),
      cases: corpusCases.size,
      byPremise: sorted(corpus),
      authority: 'kernel-parity-pin',
    },
    tier1aTotal: sum(cassettes) + sum(corpus),
  }
}

// ---- 5. AST import census of the frozen authz monoliths -----------------------------------------------------------
function frozenAuthzMonoliths(repoRoot: string): string[] {
  const path = join(repoRoot, 'scripts', 'legacy-oracle-freeze.json')
  // Retired manifest (the line-count freeze wall is gone): no frozen monoliths to census.
  if (!existsSync(path)) return []
  const manifest: unknown = JSON.parse(readFileSync(path, 'utf8'))
  return arr(isObj(manifest) ? manifest.files : [])
    .filter(isObj)
    .filter(e => typeof e.file === 'string' && String(e.replacement ?? '').includes(AUTHZ_BRIDGE))
    .map(e => String(e.file))
    .sort()
}

function* sourceFiles(repoRoot: string, dir: string): Generator<string> {
  const abs = join(repoRoot, dir)
  if (!existsSync(abs)) return
  for (const entry of readdirSync(abs, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue
    const rel = `${dir}/${entry.name}`
    if (entry.isDirectory()) yield* sourceFiles(repoRoot, rel)
    else if (SOURCE_EXT.test(entry.name)) yield rel
  }
}

const bucketOf = (rel: string): ImportBucket => IMPORT_BUCKETS.find(b => rel.startsWith(b))!

function importCensus(repoRoot: string) {
  const monoliths = frozenAuthzMonoliths(repoRoot)
  const stems = monoliths.map(m => m.slice(m.lastIndexOf('/') + 1).replace(SOURCE_EXT, ''))
  const config = loadResolverConfig(repoRoot)
  type Cell = { sites: number; valueSites: number; typeOnlySites: number; files: Set<string> }
  const cells = new Map(
    monoliths.map(m => [
      m,
      new Map(
        IMPORT_BUCKETS.map(b => [
          b,
          {
            sites: 0,
            valueSites: 0,
            typeOnlySites: 0,
            files: new Set<string>(),
          } as Cell,
        ]),
      ),
    ]),
  )
  let scanned = 0
  for (const top of ['src', 'scripts', 'tests']) {
    for (const rel of sourceFiles(repoRoot, top)) {
      scanned++
      const text = readFileSync(join(repoRoot, rel), 'utf8')
      if (!stems.some(stem => text.includes(stem))) continue
      for (const edge of extractResolvedImports(toPosix(rel), config, text)) {
        const cell = edge.resolved ? cells.get(edge.resolved)?.get(bucketOf(rel)) : undefined
        if (!cell) continue
        cell.sites++
        if (edge.kind === 'value') cell.valueSites++
        else cell.typeOnlySites++
        cell.files.add(rel)
      }
    }
  }
  const view = (c: Cell) => ({
    sites: c.sites,
    valueSites: c.valueSites,
    typeOnlySites: c.typeOnlySites,
    files: c.files.size,
  })
  const perMonolith = monoliths.map(m => ({
    file: m,
    buckets: Object.fromEntries(
      IMPORT_BUCKETS.map(b => [
        b === 'src/' ? 'src/ (non-kernel)' : b,
        view(cells.get(m)!.get(b)!),
      ]),
    ),
  }))
  const totals = Object.fromEntries(
    IMPORT_BUCKETS.map(b => {
      const files = new Set(monoliths.flatMap(m => [...cells.get(m)!.get(b)!.files]))
      const sites = monoliths.reduce((a, m) => a + cells.get(m)!.get(b)!.sites, 0)
      return [b === 'src/' ? 'src/ (non-kernel)' : b, { sites, files: files.size }]
    }),
  )
  return {
    selector: `legacy-oracle-freeze.json replacement names ${AUTHZ_BRIDGE}`,
    monolithCount: monoliths.length,
    filesScanned: scanned,
    totals,
    perMonolith,
  }
}

// ---- CLI ------------------------------------------------------------------------------------------------------------
function parseCensusArgs(argv: readonly string[]): { cassettes: string; json: string | null } {
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: { cassettes: { type: 'string' }, json: { type: 'string' } },
      strict: true,
      allowPositionals: false,
    })
    return {
      cassettes: resolve(values.cassettes ?? DEFAULT_CASSETTES),
      json: values.json ? resolve(values.json) : null,
    }
  } catch (err) {
    throw new CensusUsageError(
      `usage: c111-kis-and-import-census.mts [--cassettes <path>] [--json <out>] (${
        err instanceof Error ? err.message : String(err)
      })`,
    )
  }
}

function render(report: ReturnType<typeof buildCensus>): string {
  const u = report.upcastParity,
    r = report.reconciliation,
    b = report.bindingPartition
  const o = report.offWireRbacTier1a,
    i = report.monolithImports
  const kv = (t: Tally): string =>
    Object.entries(t)
      .map(([k, v]) => `${k}=${v}`)
      .join(' ') || '(none)'
  return [
    `c111 G0 census (${CENSUS_SCHEMA})`,
    `1. KIS v2->v3 upcast: records=${u.records} upcast=${u.upcast} sha256Errors=${u.sha256Errors} ` +
      `digestMismatches=${u.digestMismatches} verdictDiffs=${u.verdictDiffs} parity=${u.parity ? 'PASS' : 'FAIL'}`,
    `   stored codecs: ${kv(u.storedCodecs)}; stored read errors: ${kv(u.storedReadErrors)}`,
    `2. Cassette reconciliation: targets=${r.targetCount} records=${r.records} reconciled=${r.reconciled} ` +
      `twinAbsent=${r.twinAbsent} confirmedUncredited=${r.confirmedUncredited} decoyConfirmed=${r.decoyConfirmed} ` +
      `provable0fp=${r.provable0fp}`,
    `   dispositions: ${kv(r.dispositions)}`,
    ...Object.entries(r.cohorts).map(
      ([c, v]) =>
        `   cohort ${c}: records=${v.records} groundTruth=${v.groundTruth} decoys=${v.decoys} targets=${v.targets}`,
    ),
    ...r.targets.map(
      t =>
        `   ${t.target}: records=${t.records} groundTruth=${t.groundTruth} decoys=${t.decoys} ` +
        `credited=${t.credited} ${kv(t.dispositions)}`,
    ),
    `3. ${VOBM}: records=${b.records} ${kv(b.partition)} (B1 prg=${b.b1Prg})`,
    `4. Off-wire RBAC Tier 1a: total=${o.tier1aTotal} cassettes=${o.cassettes.confirmedGroundTruth} ` +
      `(${kv(o.cassettes.byPremise)}) parityCorpusTpPins=${o.parityCorpus.tpPins} (${kv(o.parityCorpus.byPremise)})`,
    `5. Frozen authz monolith imports (${i.monolithCount} files, ${i.filesScanned} scanned): ` +
      Object.entries(i.totals)
        .map(([k, v]) => `${k} sites=${v.sites} files=${v.files}`)
        .join('; '),
    ...i.perMonolith.map(
      m =>
        `   ${m.file}: ` +
        Object.entries(m.buckets)
          .map(([k, v]) => `${k}=${v.sites}/${v.files}`)
          .join(' '),
    ),
    '',
  ].join('\n')
}

function buildCensus(cassettesPath: string, withSlugs: boolean) {
  if (!existsSync(cassettesPath))
    throw new CensusUsageError(`cassette bundle not found: ${cassettesPath}`)
  const cassettes = readProofGtCassettes(cassettesPath).sort((a, b) =>
    a.caseId.localeCompare(b.caseId),
  )
  const { section, facts } = upcastParity(cassettes)
  return {
    schema: CENSUS_SCHEMA,
    upcastParity: section,
    reconciliation: reconcile(facts, withSlugs),
    bindingPartition: bindingPartition(facts),
    offWireRbacTier1a: offWireRbac(facts, join(REPO_ROOT, 'tests', 'parity', 'corpus')),
    monolithImports: importCensus(REPO_ROOT),
  }
}

function main(argv: readonly string[]): number {
  try {
    const args = parseCensusArgs(argv)
    const withSlugs = args.json !== null && !isInsideRepo(args.json)
    const report = buildCensus(args.cassettes, withSlugs)
    process.stdout.write(render(report))
    if (args.json) {
      atomicWriteJsonSync(args.json, report)
      process.stdout.write(`wrote ${relative(process.cwd(), args.json) || args.json}\n`)
    }
    return report.upcastParity.parity ? 0 : 1
  } catch (err) {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
    process.stderr.write(`c111-kis-and-import-census: ${redact(msg)}\n`)
    return 2
  }
}

const entry = process.argv[1]
if (entry && existsSync(entry) && pathToFileURL(realpathSync(entry)).href === import.meta.url) {
  process.exitCode = main(process.argv.slice(2))
}
