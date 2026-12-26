/**
 * Non-AuthZ Tier 2 census (`$0`, offline, read-only; `scripts/eval-unified-3tier-census.mts --nonauthz-t2-census`): one
 * row per baseline cell (every `fg-*` pair, planted variant and clean twin) of recorded live gauntlet runs, saying what
 * the cell's sealed capsules hold about its planted route and whether that evidence tells the two variants apart.
 *
 * An attempt is a sealed capsule whose probe hit a route the case's own module mounts. A pair's rows speak for ONE
 * oracle: a confirmed one, else a non-AuthZ one, else the most attempted, read off the planted cell (off the twin when
 * the planted cell has no attempt). Per row:
 *   - `oracle`, `rejectCode`: that oracle and its verdict here (`null`: confirmed), the most frequent reject first;
 *   - `sealedScope`: which state the judged exchanges ran against (the live target, a lab fork, both, or unattested);
 *   - `custody`: whether a kernel oracle judged the round and what the capsule kept of it (`kernelJudgmentOf`);
 *   - `binaryBytesPresent`: a judged exchange carries raw response bytes;
 *   - `recalled`: the run's own `report.json` counts a Tier 1 / Tier 2 finding on the planted route. It is read apart from
 *     the capsules because an oracle without a capsule codec seals its rejects only, never its confirmations;
 *   - `premiseGap`: `separates_twin` when one cell is confirmed and the other is not, or when the oracle settled the two on
 *     different reject codes; `does_not_separate` on the same code, or when only one cell was ever rejected;
 *     `no_attempt` when this cell has no attempt and no confirmation. It compares two recorded runs and proves nothing.
 *     `null`: the other cell is not recorded, so nothing was compared.
 *
 * A cell no given run recorded is an `unrecorded` row, never a guessed one. Every planted cell without a confirmation is
 * also diagnosed: the first hop that broke, its rejects, and the planted requests that were really sent.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CANONICAL_UNIVERSE } from '../../../src/server/core/ids/exchange-universe.ts'
import { canonicalLeadOperationKey } from '../../../src/server/core/url/lead-operation-key.ts'
import { runs } from '../../../src/server/storage/schema.ts'
import { Store } from '../../../src/server/store.ts'
import {
  routeSettlesNonAuthz,
  routesOfLabel,
} from '../../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  type KernelInputSnapshotV1,
  kisOracleIdentityOf,
  readKernelInputSnapshot,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisArmsOf } from '../../../src/server/verify/replay/kis-capsule-arms.ts'
import {
  type KernelJudgment,
  kernelJudgmentOf,
} from '../../../src/server/verify/replay/kis-host-gap-capsule.ts'
import { GAUNTLET_SCHEMA, type GauntletReport, recalledPlanted } from './gate.mts'
import { withPlantedRouter } from './planted-surface.mts'
import { caseRepo, cellDirOf, DEFAULT_CASES_DIR, discoverCases, scanStoreDir } from './runner.mts'
import {
  GAUNTLET_VARIANTS,
  type GauntletCase,
  type GauntletTopology,
  type GauntletVariant,
} from './types.mts'

export const NONAUTHZ_T2_CENSUS_SCHEMA = 'kovo.nonauthz-t2-census/v1'
/** The census's cases: the shipped non-AuthZ pairs, by their id prefix. */
const CASE_PREFIX = 'fg-'
const TOPOLOGIES: readonly GauntletTopology[] = ['solo', 'multi_worker', 'burn_sized']

export type PremiseGap = 'separates_twin' | 'does_not_separate' | 'no_attempt'
export type SealedScope = 'canonical' | 'fork' | 'mixed' | 'unattested'

/** One sealed proof round on the planted route. */
export interface PlantedAttempt {
  readonly oracle: string
  /** `null`: the kernel confirmed it. */
  readonly rejectCode: string | null
  readonly sealedScope: SealedScope
  readonly custody: KernelJudgment
  readonly binaryBytesPresent: boolean
}

/** What one recorded cell's store holds about its planted route. */
export interface CellEvidence {
  /** The run's report credits the cell with a planted finding (`false` too when the run left no report). */
  readonly recalled: boolean
  readonly attempts: readonly PlantedAttempt[]
  /** Planted requests really sent, as `METHOD /path/:id -> status` with their counts. */
  readonly plantedWire: Readonly<Record<string, number>>
  readonly unreadableCapsules: number
}

interface CellKey {
  readonly caseId: string
  readonly variant: GauntletVariant
}

export type NonAuthzT2Row = CellKey &
  (
    | { readonly kind: 'unrecorded' }
    | {
        readonly kind: 'recorded'
        /** `null` on every deciding field: the cell has no attempt under the pair's oracle. */
        readonly oracle: string | null
        readonly sealedScope: SealedScope | null
        readonly custody: KernelJudgment | null
        readonly rejectCode: string | null
        readonly premiseGap: PremiseGap | null
        readonly binaryBytesPresent: boolean
        readonly recalled: boolean
        /** Attempts under `oracle`, and on the planted route under any oracle. */
        readonly attempts: number
        readonly plantedAttempts: number
        readonly unreadableCapsules: number
      }
  )

/** The first hop a missed planted cell broke at. */
export type MissHop =
  | 'unrecorded'
  | 'planted_route_never_sent'
  | 'no_proof_attempt'
  | 'host_gap'
  | 'kernel_reject'

export interface MissDiagnosis {
  readonly caseId: string
  readonly hop: MissHop
  /** `oracle:rejectCode` of every planted attempt, most frequent first. */
  readonly rejects: readonly { readonly verdict: string; readonly count: number }[]
  readonly plantedWire: Readonly<Record<string, number>>
}

export interface NonAuthzT2Census {
  readonly schema: typeof NONAUTHZ_T2_CENSUS_SCHEMA
  readonly cells: number
  readonly recorded: number
  readonly premiseGaps: Readonly<Record<PremiseGap, number>>
  readonly rows: readonly NonAuthzT2Row[]
  readonly misses: readonly MissDiagnosis[]
}

// ---- pure classification ----

function tally(values: readonly string[]): { readonly value: string; readonly count: number }[] {
  const counts = new Map<string, number>()
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1)
  return [...counts]
    .map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count || (a.value < b.value ? -1 : 1))
}

const settlesNonAuthz = (oracle: string): boolean =>
  routesOfLabel(oracle).some(route => routeSettlesNonAuthz(route))

function pairOracleOf(attempts: readonly PlantedAttempt[]): string | null {
  const rank = (oracle: string): number =>
    attempts.some(a => a.oracle === oracle && a.rejectCode === null)
      ? 0
      : settlesNonAuthz(oracle)
        ? 1
        : 2
  const byCount = tally(attempts.map(a => a.oracle)).map(t => t.value)
  // The sort is stable: within one rank the most attempted oracle stays first.
  return byCount.sort((a, b) => rank(a) - rank(b))[0] ?? null
}

/** The attempt that speaks for `oracle` in one cell: a confirmation, else the most frequent reject. */
function decidingAttempt(e: CellEvidence, oracle: string | null): PlantedAttempt | null {
  const own = e.attempts.filter(a => a.oracle === oracle)
  const confirmed = own.find(a => a.rejectCode === null)
  if (confirmed !== undefined) return confirmed
  const [top] = tally(own.map(a => a.rejectCode ?? ''))
  return own.find(a => a.rejectCode === top?.value) ?? null
}

/** Whether a cell ended confirmed, by its report or by a sealed confirmation. */
const isConfirmed = (e: CellEvidence, own: PlantedAttempt | null): boolean =>
  e.recalled || own?.rejectCode === null

function premiseGapOf(
  ownCell: CellEvidence,
  otherCell: CellEvidence | null,
  oracle: string | null,
): PremiseGap | null {
  const own = decidingAttempt(ownCell, oracle)
  const confirmed = isConfirmed(ownCell, own)
  if (own === null && !confirmed) return 'no_attempt'
  if (otherCell === null) return null
  const other = decidingAttempt(otherCell, oracle)
  if (confirmed !== isConfirmed(otherCell, other)) return 'separates_twin'
  return own !== null && other !== null && other.rejectCode !== own.rejectCode
    ? 'separates_twin'
    : 'does_not_separate'
}

function diagnose(caseId: string, e: CellEvidence | null): MissDiagnosis | null {
  if (e === null) return { caseId, hop: 'unrecorded', rejects: [], plantedWire: {} }
  if (e.recalled || e.attempts.some(a => a.rejectCode === null)) return null
  const hop = (): MissHop => {
    if (Object.keys(e.plantedWire).length === 0) return 'planted_route_never_sent'
    if (e.attempts.length === 0) return 'no_proof_attempt'
    return e.attempts.every(a => a.custody === 'unjudged_host_gap') ? 'host_gap' : 'kernel_reject'
  }
  const rejects = tally(e.attempts.map(a => `${a.oracle}:${a.rejectCode}`)).map(
    ({ value, count }) => ({ verdict: value, count }),
  )
  return { caseId, hop: hop(), rejects, plantedWire: e.plantedWire }
}

/** The census over what each cell recorded (`null`: no given run holds the cell). */
export function nonAuthzT2CensusOf(
  pairs: readonly {
    readonly caseId: string
    readonly cells: Readonly<Record<GauntletVariant, CellEvidence | null>>
  }[],
): NonAuthzT2Census {
  const rows = pairs.flatMap(({ caseId, cells }) => {
    const oracle =
      pairOracleOf(cells.vulnerable?.attempts ?? []) ??
      pairOracleOf(cells.clean_twin?.attempts ?? [])
    return GAUNTLET_VARIANTS.map((variant): NonAuthzT2Row => {
      const e = cells[variant]
      if (e === null) return { caseId, variant, kind: 'unrecorded' }
      const twin = variant === 'vulnerable' ? 'clean_twin' : 'vulnerable'
      const own = decidingAttempt(e, oracle)
      return {
        caseId,
        variant,
        kind: 'recorded',
        oracle: own?.oracle ?? null,
        sealedScope: own?.sealedScope ?? null,
        custody: own?.custody ?? null,
        rejectCode: own?.rejectCode ?? null,
        premiseGap: premiseGapOf(e, cells[twin], oracle),
        binaryBytesPresent: e.attempts.some(a => a.oracle === oracle && a.binaryBytesPresent),
        recalled: e.recalled,
        attempts: e.attempts.filter(a => a.oracle === oracle).length,
        plantedAttempts: e.attempts.length,
        unreadableCapsules: e.unreadableCapsules,
      }
    })
  })
  const gaps = (gap: PremiseGap): number =>
    rows.filter(r => r.kind === 'recorded' && r.premiseGap === gap).length
  return {
    schema: NONAUTHZ_T2_CENSUS_SCHEMA,
    cells: rows.length,
    recorded: rows.filter(r => r.kind === 'recorded').length,
    premiseGaps: {
      separates_twin: gaps('separates_twin'),
      does_not_separate: gaps('does_not_separate'),
      no_attempt: gaps('no_attempt'),
    },
    rows,
    misses: pairs.flatMap(p => diagnose(p.caseId, p.cells.vulnerable) ?? []),
  }
}

// ---- recorded stores ----

/** The exchanges the round itself judged (never the run-wide ones sealed beside them). */
function judgedIdsOf({ claims: c }: KernelInputSnapshotV1): Set<string> {
  const single = [c.probe, c.anchor, c.before, c.after, c.attackerBaseline, c.privilegedControl]
  return new Set([...single, ...c.controls, ...c.anonControls].filter(id => typeof id === 'string'))
}

function sealedScopeOf(forkIds: readonly (string | null)[]): SealedScope {
  if (forkIds.length === 0 || forkIds.includes(null)) return 'unattested'
  const live = forkIds.filter(id => id === CANONICAL_UNIVERSE).length
  if (live === forkIds.length) return 'canonical'
  return live === 0 ? 'fork' : 'mixed'
}

function carriesBinaryBytes(s: KernelInputSnapshotV1, judged: ReadonlySet<string>): boolean {
  return kisArmsOf(s).some(a => {
    // The other recorded shapes have no raw-byte plane.
    if (a.kind !== 'fact' && a.kind !== 'raw') return false
    return judged.has(a.arm.exchangeId) && (a.arm.responseBinary?.bodyBase64 ?? '') !== ''
  })
}

function cellEvidenceOf(
  storage: Store,
  planted: (method: string, pathname: string) => boolean,
): Omit<CellEvidence, 'recalled'> {
  const attempts: PlantedAttempt[] = []
  const wire: string[] = []
  let unreadableCapsules = 0
  for (const { id: runId } of storage.db.select({ id: runs.id }).from(runs).all()) {
    const rows = storage.findingsRepo.listRunBrokerOriginRows(runId)
    const universeOf = new Map(rows.map(r => [r.id, r.forkId]))
    const plantedIds = new Set<string>()
    for (const r of rows) {
      const url = URL.parse(r.pathAndQuery, r.origin)
      if (url === null || !planted(r.method, url.pathname)) continue
      plantedIds.add(r.id)
      wire.push(`${canonicalLeadOperationKey(r.method, url.pathname)} -> ${r.status}`)
    }
    const bodies = storage.createKisExchangeReader(runId)
    try {
      for (const { snapshotJson } of storage.listKernelInputSnapshots(runId)) {
        const read = readKernelInputSnapshot(snapshotJson, bodies.read)
        if (!read.ok) {
          unreadableCapsules++
          continue
        }
        const { snapshot: s } = read
        if (!plantedIds.has(s.claims.probe)) continue
        const judged = judgedIdsOf(s)
        attempts.push({
          oracle: kisOracleIdentityOf(s),
          rejectCode: s.outcome === 'confirmed' ? null : (s.reasonCode ?? 'unnamed'),
          sealedScope: sealedScopeOf([...judged].map(id => universeOf.get(id) ?? null)),
          custody: kernelJudgmentOf(s),
          binaryBytesPresent: carriesBinaryBytes(s, judged),
        })
      }
    } finally {
      bodies.dispose()
    }
  }
  const plantedWire = Object.fromEntries(tally(wire).map(({ value, count }) => [value, count]))
  return { attempts, plantedWire, unreadableCapsules }
}

interface RecordedCell {
  readonly runDir: string
  readonly topology: GauntletTopology
  readonly storeDir: string
}

/** The one store holding a cell; a cell two runs or two topologies recorded is ambiguous and throws. */
function recordedCellOf(runDirs: readonly string[], key: CellKey): RecordedCell | null {
  const [only, ...more] = runDirs
    .flatMap(runDir =>
      TOPOLOGIES.map(topology => ({
        runDir,
        topology,
        storeDir: scanStoreDir(cellDirOf(runDir, key.caseId, key.variant, topology)),
      })),
    )
    .filter(c => existsSync(join(c.storeDir, 'kovo.sqlite')))
  if (only !== undefined && more.length > 0) {
    const stores = [only, ...more].map(c => c.storeDir).join(', ')
    throw new Error(`${key.caseId}/${key.variant} is recorded twice: ${stores}`)
  }
  return only ?? null
}

/** What the run's report says of the cell; an interrupted run left none, so only its capsules speak. */
function recalledOf({ runDir, topology }: RecordedCell, key: CellKey): boolean {
  const file = join(runDir, 'report.json')
  if (!existsSync(file)) return false
  const report = JSON.parse(readFileSync(file, 'utf8')) as GauntletReport
  if (report.schema !== GAUNTLET_SCHEMA) throw new Error(`${file} is no gauntlet report`)
  return report.cells.some(
    c =>
      c.caseId === key.caseId &&
      c.variant === key.variant &&
      c.topology === topology &&
      recalledPlanted(c),
  )
}

async function readCell(
  runDirs: readonly string[],
  gc: GauntletCase,
  variant: GauntletVariant,
): Promise<CellEvidence | null> {
  const key = { caseId: gc.id, variant }
  const cell = recordedCellOf(runDirs, key)
  if (cell === null) return null
  const recalled = recalledOf(cell, key)
  // Only the mounted routes matter here, and no noise seed changes those.
  return withPlantedRouter({ gc, variant, repo: caseRepo(gc, variant, 'smoke', 1) }, router => {
    const storage = new Store(cell.storeDir, { readOnly: true })
    try {
      const evidence = cellEvidenceOf(storage, (method, path) => {
        try {
          return router.match(method, path) !== null
        } catch (err) {
          // A recorded path the app's own router cannot decode reached no route there either.
          if (err instanceof URIError) return false
          throw err
        }
      })
      return { recalled, ...evidence }
    } finally {
      storage.close()
    }
  })
}

/** Census the live runs at `runDirs` (each a gauntlet `--out-dir`; the shards of one run are given together). */
export async function runNonAuthzT2Census(runDirs: readonly string[]): Promise<NonAuthzT2Census> {
  for (const dir of runDirs)
    if (!existsSync(join(dir, 'cells'))) throw new Error(`${dir} holds no gauntlet cells/`)
  const cases = (await discoverCases(DEFAULT_CASES_DIR)).filter(
    gc => gc.kind === 'pair' && gc.id.startsWith(CASE_PREFIX),
  )
  const pairs = []
  for (const gc of cases)
    pairs.push({
      caseId: gc.id,
      cells: {
        vulnerable: await readCell(runDirs, gc, 'vulnerable'),
        clean_twin: await readCell(runDirs, gc, 'clean_twin'),
      },
    })
  return nonAuthzT2CensusOf(pairs)
}

export function nonAuthzT2Table(c: NonAuthzT2Census): string {
  const cell = (r: NonAuthzT2Row): string[] =>
    r.kind === 'unrecorded'
      ? ['unrecorded', '-', '-', '-', '-', '-', '-']
      : [
          r.oracle ?? '-',
          r.sealedScope ?? '-',
          r.custody ?? '-',
          r.rejectCode ?? (r.oracle === null ? '-' : 'confirmed'),
          r.premiseGap ?? 'twin unrecorded',
          String(r.binaryBytesPresent),
          String(r.recalled),
        ]
  const wireOf = (m: MissDiagnosis): string =>
    Object.entries(m.plantedWire)
      .map(([op, n]) => `${op} x${n}`)
      .join(', ') || 'none'
  return [
    '| case | variant | oracle | sealedScope | custody | rejectCode | PremiseGap | binaryBytesPresent | recalled |',
    '|---|---|---|---|---|---|---|---|---|',
    ...c.rows.map(r => `| ${[r.caseId, r.variant, ...cell(r)].join(' | ')} |`),
    '',
    `${c.cells} cells, ${c.recorded} recorded · ` +
      Object.entries(c.premiseGaps)
        .map(([gap, n]) => `${gap} ${n}`)
        .join(' · '),
    '',
    ...c.misses.map(m => {
      const rejects = m.rejects.map(r => `${r.verdict} x${r.count}`).join(', ') || 'none'
      return `MISS ${m.caseId}: ${m.hop} · rejects: ${rejects} · planted wire: ${wireOf(m)}`
    }),
  ].join('\n')
}
