/**
 * `exchanges/p<N>.json` reader of `scripts/bench-trajectory-digest.mts` (`$0`, deterministic, read-only).
 *
 * Every `kovo-run --prove` execution that reached the prove host is staged by the worker scratch
 * (`run-artifacts.ts` `stageProveRun`) as `exchanges/p<N>.{js,out,json}`; the JSON is the structured outcome
 * (`ProveRunRecord` v1: oracle, mode, opKey, verdict, disposition, reason code, witness kind). The digest reads those
 * records from the run's scratch custody root (`<parent>/<runId>`, `run-scratch-root.ts`; the parent is
 * `<dataDir>/scratch`, or `<KOVO_CONTAINER_SCRATCH_DIR>/runs` under DooD, see {@link proveRunScratchParents}) instead
 * of scraping rendered hint prose, and projects them into `proveTransitions`: every consecutive pair of proves of one worker on the
 * same `(oracle, mode, opKey)` (no fixed attempt number), with the outcome class each step landed in. A record that
 * does not parse as v1 is `unparsed` (the digest tallies it as `prove_result_unparsed`, never a guessed verdict).
 * Only sanitized codes leave this module: the `opKey` (a path) and the facts payload are grouping input only.
 */
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import {
  RUN_SCRATCH_DIRNAME,
  runScratchRootIn,
} from '../../src/server/core/scratch/run-scratch-root.ts'

type Code = (v: unknown) => string | null

/** `KOVO_CONTAINER_SCRATCH_DIR`'s run-keyed parent under DooD (`worker-backend-mounts.ts` `DOOD_RUN_SCRATCH_DIRNAME`). */
const DOOD_RUN_SCRATCH_DIRNAME = 'runs'

/** The worker scratch's prove archive dir (`run-artifacts.ts` `EXCHANGES_DIR`). */
const EXCHANGES_DIR = 'exchanges'
/** Scratch walk depth ceiling (`<runRoot>/<scratchRoot>/<worker>/exchanges` is 3); a hit reports `truncated`. */
export const PROVE_RUNS_WALK_DEPTH = 6

/** The closed `p<N>.json` disposition (`run-artifacts.ts` `ProveRunDisposition`). */
const PROVE_RUN_DISPOSITIONS = [
  'confirmed',
  'rejected',
  'preflight_refused',
  'errored',
  'dry_run',
] as const
type ProveRunDisposition = (typeof PROVE_RUN_DISPOSITIONS)[number]
const isDisposition = (v: unknown): v is ProveRunDisposition =>
  PROVE_RUN_DISPOSITIONS.some(d => d === v)

/** One parsed `p<N>.json` (v1) of one worker scratch. */
export interface ProveRunRecord {
  readonly id: string
  readonly seq: number
  /** The worker scratch dir that staged it (the worker id). */
  readonly actor: string
  readonly oracle: string
  readonly mode: string | null
  readonly opKey: string | null
  readonly confirmed: boolean
  readonly disposition: ProveRunDisposition
  readonly reasonCode: string | null
  readonly witnessKind: string | null
}

export type ProveRunFile =
  | { readonly kind: 'record'; readonly record: ProveRunRecord }
  | { readonly kind: 'unparsed'; readonly id: string; readonly actor: string }

export type ProveRunsRead =
  | { readonly status: 'ok'; readonly files: readonly ProveRunFile[]; readonly truncated: boolean }
  | { readonly status: 'missing' }

/** `N` of a staged prove file name `p<N>.json` (canonical decimal, N >= 1), else `null`. */
function proveSeqOf(name: string): number | null {
  if (!name.startsWith('p') || !name.endsWith('.json')) return null
  const id = name.slice(0, -'.json'.length)
  const n = Number(id.slice(1))
  return Number.isSafeInteger(n) && n >= 1 && `p${n}` === id ? n : null
}

const nullableString = (v: unknown): v is string | null => v === null || typeof v === 'string'

/** One `p<N>.json` body as a v1 record; `null` for anything outside the v1 shape (fail closed). */
export function parseProveRunRecord(
  text: string,
  seq: number,
  actor: string,
): ProveRunRecord | null {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null
  const r = v as Record<string, unknown>
  const id = `p${seq}`
  if (r.version !== 1 || r.id !== id || typeof r.oracle !== 'string') return null
  if (typeof r.confirmed !== 'boolean' || !isDisposition(r.disposition)) return null
  if (![r.mode, r.opKey, r.reasonCode, r.witnessKind].every(nullableString)) return null
  return {
    id,
    seq,
    actor,
    oracle: r.oracle,
    mode: r.mode as string | null,
    opKey: r.opKey as string | null,
    confirmed: r.confirmed,
    disposition: r.disposition,
    reasonCode: r.reasonCode as string | null,
    witnessKind: r.witnessKind as string | null,
  }
}

/** The staged prove files of one `exchanges` dir (`actor` = the worker scratch dir name), in `N` order. */
function readExchangesDir(dir: string, actor: string): ProveRunFile[] {
  const files: ProveRunFile[] = []
  for (const name of readdirSync(dir)) {
    const seq = proveSeqOf(name)
    const path = join(dir, name)
    if (seq === null || !lstatSync(path).isFile()) continue
    const record = parseProveRunRecord(readFileSync(path, 'utf8'), seq, actor)
    files.push(record ? { kind: 'record', record } : { kind: 'unparsed', id: `p${seq}`, actor })
  }
  const seqOf = (f: ProveRunFile): string => (f.kind === 'record' ? f.record.id : f.id)
  return files.sort((a, b) => Number(seqOf(a).slice(1)) - Number(seqOf(b).slice(1)))
}

/**
 * Every parent a run's scratch custody root can sit under (`resolveRunScratchParent`), deduplicated in probe order:
 * `<dataDir>/scratch` (host mode), `<runDir>/scratch/runs` (`arena-run-dir.ts` pins `KOVO_CONTAINER_SCRATCH_DIR` to
 * `<runDir>/scratch`, so DooD roots land in its `runs`), and `<KOVO_CONTAINER_SCRATCH_DIR>/runs` from `env` when set.
 */
export function proveRunScratchParents(
  dataDir: string,
  runDir: string,
  env: NodeJS.ProcessEnv,
): readonly string[] {
  const container = env.KOVO_CONTAINER_SCRATCH_DIR?.trim() ?? ''
  const parents = [
    join(dataDir, RUN_SCRATCH_DIRNAME),
    join(runDir, RUN_SCRATCH_DIRNAME, DOOD_RUN_SCRATCH_DIRNAME),
    ...(isAbsolute(container) ? [join(container, DOOD_RUN_SCRATCH_DIRNAME)] : []),
  ].map(p => resolve(p))
  return [...new Set(parents)]
}

/**
 * Every staged `p<N>.json` under each existing `<parent>/<runId>` scratch custody root (symlinks never followed; the
 * walk is bounded by {@link PROVE_RUNS_WALK_DEPTH} and a hit is `truncated`). `missing` = no run id or no root.
 */
export function readProveRuns(
  scratchParents: readonly string[],
  runId: string | null,
): ProveRunsRead {
  const roots =
    runId === null
      ? []
      : scratchParents.flatMap(parent => {
          const root = runScratchRootIn(parent, runId)
          return root !== null && isDir(root) ? [root] : []
        })
  if (roots.length === 0) return { status: 'missing' }
  const files: ProveRunFile[] = []
  let truncated = false
  const walk = (dir: string, name: string, depth: number): void => {
    if (name === EXCHANGES_DIR)
      return void files.push(...readExchangesDir(dir, basename(dirname(dir))))
    if (depth >= PROVE_RUNS_WALK_DEPTH) return void (truncated = true)
    for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : 1,
    ))
      if (e.isDirectory()) walk(join(dir, e.name), e.name, depth + 1)
  }
  for (const root of roots) walk(root, '', 0)
  return { status: 'ok', files, truncated }
}

function isDir(path: string): boolean {
  try {
    return lstatSync(path).isDirectory()
  } catch (err) {
    if ((err as NodeJS.ErrnoException | null)?.code === 'ENOENT') return false
    throw err
  }
}

// ---------------------------------------------------------------------------------------------
// Transitions
// ---------------------------------------------------------------------------------------------

/** One step of a transition (sanitized codes only). */
export interface ProveStepDigest {
  readonly id: string
  readonly confirmed: boolean
  readonly disposition: string
  readonly reasonCode: string | null
  readonly witnessKind: string | null
}

/** Two consecutive proves of one worker on the same `(oracle, mode, opKey)`. */
export interface ProveTransition {
  readonly actor: string
  readonly oracle: string | null
  readonly mode: string | null
  readonly from: ProveStepDigest
  readonly to: ProveStepDigest
  /** `to` left `from`'s outcome class (confirmed, or another disposition / reason / witness kind). */
  readonly fixed: boolean
}

export type ProveTransitionsDigest =
  | {
      readonly status: 'ok'
      /** Staged `p<N>.json` files read (parsed + unparsed). */
      readonly records: number
      readonly unparsed: number
      readonly truncated: boolean
      readonly transitions: readonly ProveTransition[]
    }
  | { readonly status: 'missing' }

/** A step's outcome class: one confirmation class, else disposition x reason code x witness kind. */
const outcomeClassOf = (r: ProveRunRecord): string =>
  r.confirmed ? 'confirmed' : JSON.stringify([r.disposition, r.reasonCode, r.witnessKind])

function stepOf(r: ProveRunRecord, code: Code): ProveStepDigest {
  return {
    id: r.id,
    confirmed: r.confirmed,
    disposition: r.disposition,
    reasonCode: code(r.reasonCode),
    witnessKind: code(r.witnessKind),
  }
}

/**
 * Every consecutive same-`(oracle, mode, opKey)` prove pair per worker, in `p<N>` order. A `--dry-run` (static
 * preflight, never a settlement) is no attempt and never a transition end.
 */
export function proveTransitionsOf(read: ProveRunsRead, code: Code): ProveTransitionsDigest {
  if (read.status === 'missing') return read
  const records = read.files.flatMap(f => (f.kind === 'record' ? [f.record] : []))
  const last = new Map<string, ProveRunRecord>()
  const transitions: ProveTransition[] = []
  for (const r of records) {
    if (r.disposition === 'dry_run') continue
    const key = JSON.stringify([r.actor, r.oracle, r.mode, r.opKey])
    const prev = last.get(key)
    last.set(key, r)
    if (prev === undefined) continue
    transitions.push({
      actor: code(r.actor) ?? 'unknown',
      oracle: code(r.oracle),
      mode: code(r.mode),
      from: stepOf(prev, code),
      to: stepOf(r, code),
      fixed: outcomeClassOf(prev) !== outcomeClassOf(r),
    })
  }
  return {
    status: 'ok',
    records: read.files.length,
    unparsed: read.files.length - records.length,
    truncated: read.truncated,
    transitions,
  }
}

/** One Markdown bullet for a run section. */
export function renderProveTransitionsLine(d: ProveTransitionsDigest): string {
  if (d.status === 'missing') return '- proveTransitions: - (no staged exchanges/p<N>.json)'
  const fixed = d.transitions.filter(t => t.fixed).length
  const confirmed = d.transitions.filter(t => t.to.confirmed).length
  return (
    `- proveTransitions=${d.transitions.length} (fixed ${fixed}, confirmed ${confirmed}) ` +
    `records=${d.records} unparsed=${d.unparsed}${d.truncated ? ' truncated' : ''}`
  )
}
