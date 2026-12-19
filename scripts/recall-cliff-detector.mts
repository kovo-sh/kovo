#!/usr/bin/env node
/**
 * Recall-cliff detector (ENCODE-RECALL-LOOP a + c, `$0`, deterministic): folds a blind-safe `scripts/recall-death-map.mjs`
 * summary (`--json` report or its Markdown table; truncated Markdown fails closed) plus an optional seeder diagnostic
 * (`{ cells: [{ status: 'refused' | 'seeded', bugs }] }`) into the Stage 0–6 recall funnel and ranks the Top 3 Recall
 * Cliffs by `bugs_lost`. Foundry's post-wave hook calls `main()` beside `scripts/agent-friction-census.mts`.
 *
 * Blindness: aggregate counts only. No target label, run id (stored as a sha256 prefix), route or free text is emitted;
 * reject codes appear only when the reject lattice registers them (else `unregistered`). Sealed cells (death-map
 * `firewalled` OR the manifest `resolveLabelCohort` predicate) count in the funnel but never feed cliffs, the council or
 * enqueued rows. A scored pair `target` (known confirmed + max(ub, ground-truth) ceiling) puts its lost bugs on the
 * earliest broken hop: 1 unreachable (no 2xx) → 2 never-requested (no lead / kernel input / prove / verdict) →
 * 3 requested-never-proved (no kernel-judged verdict; sealed: no kernel input) → 4 wrong-oracle (dominant judged class
 * `taxonomy_unclassified`) → 5 right-oracle-rejected (any other judged class); sealed judged cells → "4/5 sealed".
 *
 * Failure modes (stage, + dominant code for 4/5) carrying `>= --council-threshold` (0.15) of missed bugs are 3-seat
 * Bitter-Lesson Recall Council candidates under a fingerprint (an unchanged wave reports `unchanged`).
 * `--enqueue-cliffs --run-id` upserts `track=recall` P0 (candidate) / P1 coord-backlog rows only for a fresh run id
 * whose cliffs changed. `--append` upserts `## Top 3 Recall Cliffs ($0)`; the snapshot (`--write-snapshot`, default
 * `<state>/recall-funnel-latest.json`) is always written and rendered by `scripts/sync-priorities.mjs`. Writes are 0600.
 * Without `--death-map` (Foundry's post-wave hook runs `--json` alone) it only reads that snapshot: `--json` prints
 * `{ kind: 'ok', ...snapshot } | { kind: 'absent' } | { kind: 'invalid', reason }`, else the Markdown funnel; exit 0.
 * Exit: 0 ok, 2 usage / invalid input. Flags: see USAGE.
 */
import { createHash } from 'node:crypto'
import { closeSync, constants, fstatSync, mkdirSync, openSync, readSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { writeFileAtomic } from '../src/server/core/scratch/shared-plane-files.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'
import {
  addItem,
  BacklogInputError,
  defaultBacklogPath,
  mutateBacklog,
  validateInput,
} from './lib/coord-backlog.mts'
import { resolveLocalPath } from './lib/kovo-paths.mts'
import {
  bodyLines,
  pct,
  renderRecallFunnelLines,
  STAGE_LABEL,
} from './lib/recall-funnel-render.mts'

export { renderRecallFunnelLines }

type Manifest = { repos: Record<string, unknown> }
// The one held-out predicate (untyped .mjs): a firewalled flag is never trusted alone, the label is re-derived.
const corpus: {
  DEFAULT_MANIFEST: string
  loadManifest: (path: string, opts: { required: boolean }) => Manifest
  resolveLabelCohort: (manifest: Manifest, label: string) => { heldOut: boolean }
} = createRequire(import.meta.url)('./lib/oss-corpus-manifest.mjs')

const SNAPSHOT_SCHEMA = 'kovo.recall-funnel/v1'
/** Foundry recall-cliff-hook's own wrapper: a foreign writer of the snapshot path, named in the decode error. */
const HOOK_WRAPPER_SCHEMA = 'kovo-recall-funnel-latest/v1'
const DEATH_MAP_SCHEMA = 'kovo.recall-death-map/v1'
export const RECALL_FUNNEL_SNAPSHOT = 'recall-funnel-latest.json'
const SECTION_HEADING = '## Top 3 Recall Cliffs ($0)'
// Physical read ceilings: a larger input is refused (exit 2), a larger snapshot reads as invalid, never partially.
const INPUT_BYTES = 64 * 1024 * 1024
const SNAPSHOT_BYTES = 4 * 1024 * 1024
const COUNCIL_SHARE_THRESHOLD = 0.15
const TOP_CLIFFS = 3
const TOP_CODES = 3
const EXIT_USAGE = 2
/** Death-map Markdown truncation marker (`renderMarkdown` MAX_MARKDOWN_LINES): a truncated table fails closed. */
const MD_TRUNCATED = 'more lines omitted (use --json)'
const RUN_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/
/** Lattice classes that are host-side gaps, never a kernel judgment of the attempt. */
const UNJUDGED_CLASSES: ReadonlySet<string> = new Set(['glue', 'integrity', 'inconclusive'])

type StageKey = keyof typeof STAGE_LABEL
type LostStage = Exclude<StageKey, 'confirmed'>
const STAGE_ORDER = Object.keys(STAGE_LABEL) as StageKey[]
const COUNCIL_STATUSES: readonly CouncilStatus[] = ['none', 'new', 'unchanged']
/** Owning shared primitive per rankable stage: the lease an enqueued recall row hands to its worker. */
const STAGE_OWNER: Readonly<Record<Exclude<LostStage, 'sealed_oracle_withheld'>, string>> = {
  seeder_refused: 'scripts/recall-factory.mjs',
  unreachable: 'src/server/core/coverage/host-coverage-ledger.ts',
  never_requested: 'src/server/core/coverage/obligation-priority.ts',
  requested_never_proved: 'src/server/verify/coding-prove/prove-host.ts',
  wrong_oracle: 'src/server/verify/coding-prove/oracle-spec-registry.ts',
  right_oracle_rejected: 'src/server/verify/leads/reject-lattice.ts',
}

export class RecallCliffInputError extends Error {}
const fail = (msg: string): never => {
  throw new RecallCliffInputError(msg)
}

type RejectCount = { code: string; count: number }
interface Cell {
  sealed: boolean
  bugs: number
  confirmed: number
  reached: boolean
  requested: boolean
  kernelInputSnapshots: number | null
  verifyRejects: RejectCount[]
}
type DeathMapCells = {
  cells: Cell[]
  unscoredCells: number
  controlCells: number
  truncated: boolean
}
interface StageRow {
  stage: StageKey
  bugs: number
  sealedBugs: number
  cells: number
  share: number | null
  topRejectCodes: RejectCount[]
}
interface Cliff {
  mode: string
  stage: LostStage
  bugsLost: number
  share: number
  councilCandidate: boolean
}
type CouncilStatus = 'none' | 'new' | 'unchanged'
type EnqueueOutcome =
  | { kind: 'not_requested' }
  | { kind: 'skipped'; reason: 'unchanged_run' | 'unchanged_cliffs' | 'no_cliffs' }
  | { kind: 'enqueued'; rows: { id: string; action: string; priority: string }[] }
export interface RecallFunnelSnapshot {
  schema: typeof SNAPSHOT_SCHEMA
  generatedAt: string
  runKey: string | null
  inputTruncated: boolean
  scoredCells: number
  sealedCells: number
  unscoredCells: number
  controlCells: number
  totalBugs: number
  missedBugs: number
  funnel: StageRow[]
  cliffs: Cliff[]
  cliffFingerprint: string
  council: { threshold: number; status: CouncilStatus; fingerprint: string | null; modes: string[] }
  /** The last run that enqueued cliffs (carried forward across non-enqueuing runs): the run-id / cliff dedup key. */
  enqueueLedger: { runKey: string; cliffFingerprint: string } | null
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const count = (v: unknown): number | null =>
  typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : null
const round4 = (x: number) => Math.round(x * 10_000) / 10_000
const sha16 = (text: string) => createHash('sha256').update(text).digest('hex').slice(0, 16)
/** Blind vocabulary: only lattice-registered reject codes survive; everything else collapses to `unregistered`. */
const blindCode = (code: unknown): string =>
  typeof code === 'string' && isClassifiedRejectCode(code)
    ? code.trim().toLowerCase()
    : 'unregistered'

type ReadResult = { kind: 'ok'; text: string } | { kind: 'absent' } | { kind: 'oversized' }
function readBounded(path: string, maxBytes: number): ReadResult {
  let fd: number
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK)
  } catch (err) {
    if (isObject(err) && err.code === 'ENOENT') return { kind: 'absent' }
    throw err
  }
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) throw new RecallCliffInputError(`${path} is not a regular file`)
    if (st.size > maxBytes) return { kind: 'oversized' }
    const buf = Buffer.allocUnsafe(st.size)
    let off = 0
    while (off < st.size) {
      const n = readSync(fd, buf, off, st.size - off, null)
      if (n === 0) break
      off += n
    }
    return { kind: 'ok', text: buf.toString('utf8', 0, off) }
  } finally {
    closeSync(fd)
  }
}

function readInput(path: string, flag: string): string {
  const r = readBounded(path, INPUT_BYTES)
  if (r.kind === 'ok') return r.text
  return fail(
    r.kind === 'absent'
      ? `${flag} file does not exist`
      : `${flag} file exceeds ${INPUT_BYTES} bytes`,
  )
}

function parseJson(text: string, flag: string): unknown {
  try {
    return JSON.parse(text)
  } catch (err) {
    return fail(`${flag} JSON does not parse: ${err instanceof Error ? err.message : err}`)
  }
}

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

function assertNever(x: never): never {
  throw new Error(`unreachable: ${JSON.stringify(x)}`)
}

function ceilingOf(ub: number | null, gt: number | null): number | null {
  return ub === null && gt === null ? null : Math.max(ub ?? 0, gt ?? 0)
}

function rejectsOf(v: unknown): RejectCount[] {
  return (Array.isArray(v) ? v : []).flatMap(r => {
    const n = isObject(r) ? count(r.count) : null
    return isObject(r) && typeof r.reasonCode === 'string' && n !== null
      ? [{ code: r.reasonCode, count: n }]
      : []
  })
}

/** Death-map `--json` report targets -> scored cells (controls and unscored cells are only counted). */
function cellsFromJson(report: unknown, sealedOf: SealedOf): DeathMapCells {
  if (!isObject(report) || report.schema !== DEATH_MAP_SCHEMA || !Array.isArray(report.targets))
    return fail(`--death-map JSON is not a ${DEATH_MAP_SCHEMA} report`)
  const out: DeathMapCells = {
    cells: [],
    unscoredCells: 0,
    controlCells: 0,
    truncated: report.truncated === true,
  }
  for (const t of report.targets) {
    if (!isObject(t)) return fail('--death-map JSON target rows must be objects')
    if (t.pairRole !== 'target') {
      out.controlCells += 1
      continue
    }
    const confirmed = count(t.confirmed)
    const bugs = ceilingOf(count(t.ubCeiling), count(t.groundTruthCeiling))
    if (confirmed === null || bugs === null) {
      out.unscoredCells += 1
      continue
    }
    const stageRows = isObject(t.stageRows) ? t.stageRows : {}
    const leads = count(stageRows.verificationLeads) ?? 0
    const kis = count(stageRows.kernelInputSnapshots)
    const verifyRejects = rejectsOf(t.top3Rejections)
    const http2xx = count(t.http2xx)
    out.cells.push({
      sealed: sealedOf(t.target, t.firewalled === true || t.heldOut === true),
      bugs,
      confirmed,
      reached: http2xx !== null ? http2xx > 0 : (count(t.harvested2xxOps) ?? 0) > 0,
      requested:
        confirmed > 0 ||
        isObject(t.firstProve) ||
        leads > 0 ||
        (kis ?? 0) > 0 ||
        verifyRejects.length > 0,
      kernelInputSnapshots: kis,
      verifyRejects,
    })
  }
  return out
}

/** Death-map Markdown table (`renderMarkdown`): label, conf, ub[ gt:N], 2xx ops, 2xx rate, …, top rejections. */
function cellsFromMarkdown(text: string, sealedOf: SealedOf): DeathMapCells {
  if (text.includes(MD_TRUNCATED))
    return fail('--death-map Markdown is truncated; pass the --json report instead')
  const lines = text.split('\n')
  const header = lines.findIndex(l => l.startsWith('| target | conf | ub |'))
  if (header < 0) return fail('--death-map Markdown has no recall death-map table')
  const out: DeathMapCells = { cells: [], unscoredCells: 0, controlCells: 0, truncated: false }
  for (const line of lines.slice(header + 2)) {
    if (!line.startsWith('|')) break
    const col = line.split(' | ').map(c => c.replace(/^\| ?| ?\|$/g, '').trim())
    if (col.length < 10) return fail('--death-map Markdown table row has too few columns')
    const label = col[0] ?? ''
    if (label.startsWith('(twin) ') || label.startsWith('(?) ')) {
      out.controlCells += 1
      continue
    }
    const confirmed = toCount(col[1])
    const [ubText = '-', gtText] = (col[2] ?? '-').split(' gt:')
    const bugs = ceilingOf(toCount(ubText), gtText === undefined ? null : toCount(gtText))
    if (confirmed === null || bugs === null) {
      out.unscoredCells += 1
      continue
    }
    const ok2xx = /\((\d+)\/\d+\)/.exec(col[4] ?? '')
    const verifyRejects = (col[8] ?? '-')
      .split(' ')
      .map(tok => /^(.+):(\d+)$/.exec(tok))
      .flatMap(m => (m ? [{ code: m[1] ?? '', count: Number(m[2]) }] : []))
    out.cells.push({
      sealed: sealedOf(label, false),
      bugs,
      confirmed,
      reached: ok2xx ? Number(ok2xx[1]) > 0 : (toCount(col[3]) ?? 0) > 0,
      requested: confirmed > 0 || verifyRejects.length > 0,
      kernelInputSnapshots: null,
      verifyRejects,
    })
  }
  return out
}

const toCount = (s: string | undefined): number | null =>
  s !== undefined && /^\d+$/.test(s.trim()) ? Number(s.trim()) : null

/** Held-out status: the upstream firewall flag OR the manifest predicate (unmatched / ambiguous labels fail closed). */
type SealedOf = (label: unknown, firewalled: boolean) => boolean
const sealedBy =
  (manifest: Manifest): SealedOf =>
  (label, firewalled) =>
    firewalled || corpus.resolveLabelCohort(manifest, String(label)).heldOut

function parseDeathMap(text: string, sealedOf: SealedOf): DeathMapCells {
  if (!text.trimStart().startsWith('{')) return cellsFromMarkdown(text, sealedOf)
  return cellsFromJson(parseJson(text, '--death-map'), sealedOf)
}

/** Seeder diagnostic: `{ cells: [{ status: 'refused' | 'seeded', bugs: n }] }`; only counts are read. */
function seederRefusedBugs(text: string): { bugs: number; cells: number } {
  const parsed = parseJson(text, '--seeder-diagnostic')
  if (!isObject(parsed) || !Array.isArray(parsed.cells))
    return fail('--seeder-diagnostic must be an object with a cells array')
  let bugs = 0
  let cells = 0
  for (const c of parsed.cells) {
    const n = isObject(c) ? count(c.bugs) : null
    if (!isObject(c) || n === null || (c.status !== 'refused' && c.status !== 'seeded'))
      return fail(
        "--seeder-diagnostic cells need status 'refused'|'seeded' and an integer bugs count",
      )
    if (c.status === 'refused') {
      bugs += n
      cells += 1
    }
  }
  return { bugs, cells }
}

/** The earliest broken hop for a cell's lost bugs, plus its dominant registered reject code for stages 4/5. */
function stageOf(cell: Cell): { stage: LostStage; code: string | null } {
  if (!cell.reached) return { stage: 'unreachable', code: null }
  if (!cell.requested) return { stage: 'never_requested', code: null }
  if (cell.sealed) {
    return (cell.kernelInputSnapshots ?? 0) > 0
      ? { stage: 'sealed_oracle_withheld', code: null }
      : { stage: 'requested_never_proved', code: null }
  }
  const judged = cell.verifyRejects
    .map(r => ({ ...r, cls: classifyKernelRejectCode(r.code) }))
    .filter(r => !UNJUDGED_CLASSES.has(r.cls))
    .sort((a, b) => b.count - a.count || byText(a.code, b.code))
  const top = judged[0]
  if (!top) return { stage: 'requested_never_proved', code: null }
  const stage = top.cls === 'taxonomy_unclassified' ? 'wrong_oracle' : 'right_oracle_rejected'
  return { stage, code: blindCode(top.code) }
}

function topCodes(cells: readonly Cell[]): RejectCount[] {
  const byCode = new Map<string, number>()
  for (const c of cells)
    for (const r of c.verifyRejects) {
      const code = blindCode(r.code)
      byCode.set(code, (byCode.get(code) ?? 0) + r.count)
    }
  return [...byCode.entries()]
    .sort((a, b) => b[1] - a[1] || byText(a[0], b[0]))
    .slice(0, TOP_CODES)
    .map(([code, n]) => ({ code, count: n }))
}

type Tally = { bugs: number; sealedBugs: number; cells: Cell[] }

function buildFunnel(dm: DeathMapCells, seeder: { bugs: number; cells: number }) {
  const tally = new Map<StageKey, Tally>(
    STAGE_ORDER.map(s => [s, { bugs: 0, sealedBugs: 0, cells: [] }]),
  )
  const modes = new Map<string, { stage: LostStage; bugs: number }>()
  const bump = (stage: StageKey, cell: Cell | null, bugs: number) => {
    const t = tally.get(stage) ?? fail(`unknown stage ${stage}`)
    t.bugs += bugs
    if (cell?.sealed) t.sealedBugs += bugs
    if (cell) t.cells.push(cell)
  }
  tally.set('seeder_refused', { bugs: seeder.bugs, sealedBugs: 0, cells: [] })
  if (seeder.bugs > 0) modes.set('seeder_refused', { stage: 'seeder_refused', bugs: seeder.bugs })
  for (const cell of dm.cells) {
    const found = Math.min(cell.confirmed, cell.bugs)
    if (found > 0) bump('confirmed', cell, found)
    const lost = cell.bugs - found
    if (lost === 0) continue
    const { stage, code } = stageOf(cell)
    bump(stage, cell, lost)
    if (cell.sealed) continue
    const mode = code === null ? stage : `${stage}:${code}`
    const m = modes.get(mode) ?? { stage, bugs: 0 }
    m.bugs += lost
    modes.set(mode, m)
  }
  return { tally, modes, seederCells: seeder.cells }
}

/** Fold the death map (+ seeder) into the snapshot body; enqueue / council status are resolved by the caller. */
function summarize(
  dm: DeathMapCells,
  seeder: { bugs: number; cells: number },
  threshold: number,
): Omit<RecallFunnelSnapshot, 'generatedAt' | 'runKey' | 'council' | 'enqueueLedger'> & {
  councilModes: [mode: string, bugsLost: number][]
} {
  const { tally, modes, seederCells } = buildFunnel(dm, seeder)
  const confirmed = tally.get('confirmed')?.bugs ?? 0
  const missed = [...tally.entries()].reduce((n, [s, t]) => (s === 'confirmed' ? n : n + t.bugs), 0)
  const share = (bugs: number) => (missed > 0 ? round4(bugs / missed) : 0)
  const funnel: StageRow[] = STAGE_ORDER.map(stage => {
    const t = tally.get(stage) ?? fail(`unknown stage ${stage}`)
    const judged = stage === 'wrong_oracle' || stage === 'right_oracle_rejected'
    return {
      stage,
      bugs: t.bugs,
      sealedBugs: t.sealedBugs,
      cells: stage === 'seeder_refused' ? seederCells : t.cells.length,
      share: stage === 'confirmed' ? null : share(t.bugs),
      topRejectCodes: judged ? topCodes(t.cells.filter(c => !c.sealed)) : [],
    }
  }).filter(r => r.stage !== 'sealed_oracle_withheld' || r.bugs > 0)
  const ranked: Cliff[] = [...modes.entries()]
    .map(([mode, m]) => ({
      mode,
      stage: m.stage,
      bugsLost: m.bugs,
      share: share(m.bugs),
      councilCandidate: missed > 0 && m.bugs / missed >= threshold,
    }))
    .sort((a, b) => b.bugsLost - a.bugsLost || byText(a.mode, b.mode))
  const cliffs = ranked.slice(0, TOP_CLIFFS)
  return {
    schema: SNAPSHOT_SCHEMA,
    inputTruncated: dm.truncated,
    scoredCells: dm.cells.length,
    sealedCells: dm.cells.filter(c => c.sealed).length,
    unscoredCells: dm.unscoredCells,
    controlCells: dm.controlCells,
    totalBugs: confirmed + missed,
    missedBugs: missed,
    funnel,
    cliffs,
    cliffFingerprint: sha16(JSON.stringify(cliffs.map(c => [c.mode, c.bugsLost]))),
    councilModes: ranked.filter(c => c.councilCandidate).map(c => [c.mode, c.bugsLost]),
  }
}

/** Live-status reader for `scripts/sync-priorities.mjs`: absent is clean, unreadable is reported, never thrown. */
export type SnapshotRead =
  | { kind: 'absent' }
  | { kind: 'invalid'; reason: string }
  | { kind: 'ok'; snapshot: RecallFunnelSnapshot }

export function readRecallFunnelSnapshot(path: string): SnapshotRead {
  try {
    const r = readBounded(path, SNAPSHOT_BYTES)
    if (r.kind === 'absent') return { kind: 'absent' }
    if (r.kind === 'oversized')
      return { kind: 'invalid', reason: `exceeds ${SNAPSHOT_BYTES} bytes` }
    return { kind: 'ok', snapshot: decodeSnapshot(parseJson(r.text, 'snapshot')) }
  } catch (err) {
    // Surfaced as a rendered note (sync-priorities never fails its caller), never swallowed.
    return { kind: 'invalid', reason: err instanceof Error ? err.message : String(err) }
  }
}

const obj = (v: unknown, k: string) => (isObject(v) ? v : fail(`snapshot ${k} must be an object`))
const list = (v: unknown, k: string) =>
  Array.isArray(v) ? v : fail(`snapshot ${k} must be an array`)
const str = (v: unknown, k: string) =>
  typeof v === 'string' ? v : fail(`snapshot ${k} must be a string`)
const nullableText = (v: unknown, k: string) => (v === null ? null : str(v, k))
const num = (v: unknown, k: string) =>
  typeof v === 'number' && Number.isFinite(v) ? v : fail(`snapshot ${k} must be a number`)
const member = <T extends string>(v: unknown, k: string, all: readonly T[]): T =>
  all.find(x => x === v) ?? fail(`snapshot ${k} must be one of ${all.join('|')}`)
const codes = (v: unknown) =>
  list(v, 'topRejectCodes').map(c => ({
    code: str(obj(c, 'code').code, 'code'),
    count: num(obj(c, 'code').count, 'count'),
  }))
const LOST_STAGES = STAGE_ORDER.filter((x): x is LostStage => x !== 'confirmed')

/** Structural decode of a persisted snapshot (no casts): every field the renderer and the dedup ledger read. */
function decodeSnapshot(v: unknown): RecallFunnelSnapshot {
  const o = obj(v, 'root')
  if (o.schema === HOOK_WRAPPER_SCHEMA)
    fail(`not a ${SNAPSHOT_SCHEMA} snapshot (overwritten by a ${HOOK_WRAPPER_SCHEMA} hook wrapper)`)
  if (o.schema !== SNAPSHOT_SCHEMA) fail(`not a ${SNAPSHOT_SCHEMA} snapshot`)
  const n = (k: string) => num(o[k], k)
  const c = obj(o.council, 'council')
  const ledger = o.enqueueLedger
  const l = ledger === null ? null : obj(ledger, 'enqueueLedger')
  return {
    schema: SNAPSHOT_SCHEMA,
    generatedAt: str(o.generatedAt, 'generatedAt'),
    runKey: nullableText(o.runKey, 'runKey'),
    inputTruncated: o.inputTruncated === true,
    scoredCells: n('scoredCells'),
    sealedCells: n('sealedCells'),
    unscoredCells: n('unscoredCells'),
    controlCells: n('controlCells'),
    totalBugs: n('totalBugs'),
    missedBugs: n('missedBugs'),
    funnel: list(o.funnel, 'funnel').map(raw => {
      const r = obj(raw, 'funnel[]')
      return {
        stage: member(r.stage, 'funnel[].stage', STAGE_ORDER),
        bugs: num(r.bugs, 'funnel[].bugs'),
        sealedBugs: num(r.sealedBugs, 'funnel[].sealedBugs'),
        cells: num(r.cells, 'funnel[].cells'),
        share: r.share === null ? null : num(r.share, 'funnel[].share'),
        topRejectCodes: codes(r.topRejectCodes),
      }
    }),
    cliffs: list(o.cliffs, 'cliffs').map(raw => {
      const r = obj(raw, 'cliffs[]')
      return {
        mode: str(r.mode, 'cliffs[].mode'),
        stage: member(r.stage, 'cliffs[].stage', LOST_STAGES),
        bugsLost: num(r.bugsLost, 'cliffs[].bugsLost'),
        share: num(r.share, 'cliffs[].share'),
        councilCandidate: r.councilCandidate === true,
      }
    }),
    cliffFingerprint: str(o.cliffFingerprint, 'cliffFingerprint'),
    council: {
      threshold: num(c.threshold, 'council.threshold'),
      status: member(c.status, 'council.status', COUNCIL_STATUSES),
      fingerprint: nullableText(c.fingerprint, 'council.fingerprint'),
      modes: list(c.modes, 'council.modes').map(m => str(m, 'council.modes[]')),
    },
    enqueueLedger: l && {
      runKey: str(l.runKey, 'enqueueLedger.runKey'),
      cliffFingerprint: str(l.cliffFingerprint, 'enqueueLedger.cliffFingerprint'),
    },
  }
}

const renderSection = (s: RecallFunnelSnapshot) =>
  [SECTION_HEADING, '', ...bodyLines(s), ''].join('\n')
/** Idempotent upsert of the `## Top 3 Recall Cliffs ($0)` section (heading through the next `## `), mode 0600. */
function upsertSection(path: string, section: string): void {
  const r = readBounded(path, INPUT_BYTES)
  if (r.kind === 'oversized') fail(`--append target exceeds ${INPUT_BYTES} bytes`)
  const text = r.kind === 'ok' ? r.text : ''
  const start = text.split('\n').findIndex(l => l.trimEnd() === SECTION_HEADING)
  let next: string
  if (start < 0) next = `${text.trimEnd()}${text.trim() ? '\n\n' : ''}${section}`
  else {
    const lines = text.split('\n')
    const rel = lines.slice(start + 1).findIndex(l => l.startsWith('## '))
    const end = rel < 0 ? lines.length : start + 1 + rel
    const tail = lines.slice(end).join('\n')
    next = [...lines.slice(0, start), section.trimEnd(), ...(tail ? ['', tail] : [])].join('\n')
    if (!next.endsWith('\n')) next += '\n'
  }
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  writeFileAtomic(path, next, 0o600)
}

function enqueueCliffs(
  s: Omit<RecallFunnelSnapshot, 'enqueueLedger'>,
  ledger: RecallFunnelSnapshot['enqueueLedger'],
  env: NodeJS.ProcessEnv,
): EnqueueOutcome {
  if (ledger?.runKey === s.runKey) return { kind: 'skipped', reason: 'unchanged_run' }
  if (ledger?.cliffFingerprint === s.cliffFingerprint)
    return { kind: 'skipped', reason: 'unchanged_cliffs' }
  if (!s.cliffs.length) return { kind: 'skipped', reason: 'no_cliffs' }
  const file = defaultBacklogPath(env)
  const rows: { id: string; action: string; priority: string }[] = []
  for (const [i, c] of s.cliffs.entries()) {
    if (c.stage === 'sealed_oracle_withheld') continue
    const input = validateInput(
      {
        source: 'recall-cliff-detector',
        track: 'recall',
        priority: c.councilCandidate ? 'p0' : 'p1',
        urgency: 'pull',
        files: [STAGE_OWNER[c.stage]],
        summary:
          `Recall cliff #${i + 1} ${STAGE_LABEL[c.stage]} (\`${c.mode}\`): ${c.bugsLost} bug(s) lost, ` +
          `${pct(c.share)} of missed; strengthen the owning universal primitive (no app-specific patch).`,
        ref: `recall-cliff:${c.mode}`,
      },
      process.cwd(),
    )
    const r = mutateBacklog(file, items => {
      const out = addItem(items, input, s.generatedAt)
      return { items: out.items, result: out }
    })
    rows.push({ id: r.item.id, action: r.action, priority: r.item.priority })
  }
  return { kind: 'enqueued', rows }
}

const USAGE = `usage: node scripts/recall-cliff-detector.mts --death-map <report.json|report.md>
  [--corpus-manifest <path>] [--seeder-diagnostic <json>] [--run-id <id>] [--append <md>]... [--write-snapshot <path>]
  [--council-threshold <0..1>] [--enqueue-cliffs] [--json]
       node scripts/recall-cliff-detector.mts [--write-snapshot <path>] [--json]   (read the snapshot only)`
const FOLD_ONLY_FLAGS = [
  'seeder-diagnostic',
  'run-id',
  'append',
  'council-threshold',
  'enqueue-cliffs',
] as const

type Parsed = ReturnType<typeof parseOptions>
type Options = Extract<Parsed, { mode: 'fold' }>

function parseOptions(argv: readonly string[], env: NodeJS.ProcessEnv) {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      'death-map': { type: 'string' },
      'corpus-manifest': { type: 'string' },
      'seeder-diagnostic': { type: 'string' },
      'run-id': { type: 'string' },
      append: { type: 'string', multiple: true },
      'write-snapshot': { type: 'string' },
      'council-threshold': { type: 'string' },
      'enqueue-cliffs': { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean' },
    },
  })
  if (values.help) return { mode: 'help' } as const
  const stateDir = resolveLocalPath('state', { node: null, env })
  const snapshot = resolve(values['write-snapshot'] ?? join(stateDir, RECALL_FUNNEL_SNAPSHOT))
  const deathMap = values['death-map']
  if (deathMap === undefined) {
    const extra = FOLD_ONLY_FLAGS.find(f => values[f] !== undefined)
    if (extra) fail(`--${extra} requires --death-map <path>`)
    return { mode: 'read', snapshot, json: values.json === true } as const
  }
  const threshold = Number(values['council-threshold'] ?? COUNCIL_SHARE_THRESHOLD)
  if (!Number.isFinite(threshold) || threshold <= 0 || threshold > 1)
    fail('--council-threshold must be a number in (0, 1]')
  const runId = values['run-id'] ?? null
  if (runId !== null && !RUN_ID_RE.test(runId)) fail(`--run-id must match ${RUN_ID_RE}`)
  if (values['enqueue-cliffs'] && runId === null) fail('--enqueue-cliffs requires --run-id')
  return {
    mode: 'fold' as const,
    deathMap: resolve(deathMap),
    manifest: resolve(values['corpus-manifest'] ?? corpus.DEFAULT_MANIFEST),
    seeder: values['seeder-diagnostic'] ? resolve(values['seeder-diagnostic']) : null,
    runId,
    append: (values.append ?? []).map(p => resolve(p)),
    snapshot,
    threshold,
    enqueue: values['enqueue-cliffs'] === true,
    json: values.json === true,
  }
}

function loadSealedOf(path: string): SealedOf {
  try {
    return sealedBy(corpus.loadManifest(path, { required: true }))
  } catch {
    // Loader diagnostics can carry repo slugs; the blind message names only the flag.
    return fail('cannot read a valid OSS corpus manifest (pass --corpus-manifest <path>)')
  }
}

function run(o: Options, env: NodeJS.ProcessEnv, now: Date) {
  const dm = parseDeathMap(readInput(o.deathMap, '--death-map'), loadSealedOf(o.manifest))
  const seeder = o.seeder
    ? seederRefusedBugs(readInput(o.seeder, '--seeder-diagnostic'))
    : { bugs: 0, cells: 0 }
  const prevRead = readRecallFunnelSnapshot(o.snapshot)
  if (prevRead.kind === 'invalid')
    process.stderr.write(`recall-cliff-detector: previous snapshot ignored (${prevRead.reason})\n`)
  const prev = prevRead.kind === 'ok' ? prevRead.snapshot : null
  const { councilModes, ...body } = summarize(dm, seeder, o.threshold)
  // Every >= threshold mode (not only the Top 3) with its loss: an unchanged wave keeps the same fingerprint.
  const fingerprint = councilModes.length ? sha16(JSON.stringify(councilModes)) : null
  let status: CouncilStatus = 'new'
  if (fingerprint === null) status = 'none'
  else if (prev?.council.fingerprint === fingerprint) status = 'unchanged'
  const modes = councilModes.map(([m]) => m)
  const council = { threshold: o.threshold, status, fingerprint, modes }
  const runKey = o.runId === null ? null : sha16(o.runId)
  const base = { ...body, generatedAt: now.toISOString(), runKey, council }
  const ledger = prev?.enqueueLedger ?? null
  const enqueue: EnqueueOutcome = o.enqueue
    ? enqueueCliffs(base, ledger, env)
    : { kind: 'not_requested' }
  const enqueueLedger =
    enqueue.kind === 'enqueued' && base.runKey !== null
      ? { runKey: base.runKey, cliffFingerprint: base.cliffFingerprint }
      : ledger
  return { snapshot: { ...base, enqueueLedger } satisfies RecallFunnelSnapshot, enqueue }
}

/** Read-only mode: the persisted snapshot as data (an unreadable one is reported, never rewritten or guessed). */
function printSnapshot(path: string, json: boolean): number {
  const read = readRecallFunnelSnapshot(path)
  if (read.kind === 'invalid')
    process.stderr.write(`recall-cliff-detector: snapshot unreadable (${read.reason})\n`)
  const doc = read.kind === 'ok' ? { kind: read.kind, ...read.snapshot } : read
  const text =
    read.kind === 'absent' ? ['_No recall-funnel snapshot yet._'] : renderRecallFunnelLines(read)
  process.stdout.write(json ? `${JSON.stringify(doc, null, 2)}\n` : `${text.join('\n').trim()}\n`)
  return 0
}

export function main(
  argv: readonly string[] = process.argv.slice(2),
  { env = process.env, now = new Date() }: { env?: NodeJS.ProcessEnv; now?: Date } = {},
): number {
  try {
    const o = parseOptions(argv, env)
    if (o.mode === 'help') {
      process.stdout.write(`${USAGE}\n`)
      return 0
    }
    if (o.mode === 'read') return printSnapshot(o.snapshot, o.json)
    const { snapshot, enqueue } = run(o, env, now)
    mkdirSync(dirname(o.snapshot), { recursive: true, mode: 0o700 })
    writeFileAtomic(o.snapshot, `${JSON.stringify(snapshot, null, 2)}\n`, 0o600)
    const section = renderSection(snapshot)
    for (const path of o.append) upsertSection(path, section)
    process.stdout.write(
      o.json ? `${JSON.stringify({ ...snapshot, enqueue }, null, 2)}\n` : section,
    )
    return 0
  } catch (err) {
    const usage =
      err instanceof RecallCliffInputError ||
      err instanceof BacklogInputError ||
      (isObject(err) && typeof err.code === 'string' && err.code.startsWith('ERR_PARSE_ARGS'))
    if (!usage) throw err
    process.stderr.write(
      `recall-cliff-detector: ${err instanceof Error ? err.message : err}\n${USAGE}\n`,
    )
    return EXIT_USAGE
  }
}

if (import.meta.main) process.exitCode = main()
