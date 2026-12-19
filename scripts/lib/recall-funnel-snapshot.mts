/**
 * Pure reader for the `kovo.recall-funnel/v1` snapshot that `scripts/recall-cliff-detector.mts` writes
 * (`<state>/recall-funnel-latest.json`): bounded read + structural decode, plus the snapshot schema/types.
 * Split out of the detector so live-status readers (`scripts/sync-priorities.mjs`) never load the detector's
 * reject-lattice / coord-backlog graph (and through it `src/server/kernel/**`): node builtins + the renderer only.
 */
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs'
import { STAGE_LABEL } from './recall-funnel-render.mts'

export class RecallCliffInputError extends Error {}
const fail = (msg: string): never => {
  throw new RecallCliffInputError(msg)
}

export const SNAPSHOT_SCHEMA = 'kovo.recall-funnel/v1'
/** Foundry recall-cliff-hook's own wrapper: a foreign writer of the snapshot path, named in the decode error. */
const HOOK_WRAPPER_SCHEMA = 'kovo-recall-funnel-latest/v1'

export const RECALL_FUNNEL_SNAPSHOT = 'recall-funnel-latest.json'

/** Physical read ceiling: a larger snapshot reads as invalid, never partially. */
const SNAPSHOT_BYTES = 4 * 1024 * 1024

export type StageKey = keyof typeof STAGE_LABEL
export type LostStage = Exclude<StageKey, 'confirmed'>
export const STAGE_ORDER = Object.keys(STAGE_LABEL) as StageKey[]
const COUNCIL_STATUSES: readonly CouncilStatus[] = ['none', 'new', 'unchanged']

export type RejectCount = { code: string; count: number }

export interface StageRow {
  stage: StageKey
  bugs: number
  sealedBugs: number
  cells: number
  share: number | null
  topRejectCodes: RejectCount[]
}
export interface Cliff {
  mode: string
  stage: LostStage
  bugsLost: number
  share: number
  councilCandidate: boolean
}
export type CouncilStatus = 'none' | 'new' | 'unchanged'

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

export const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

type ReadResult = { kind: 'ok'; text: string } | { kind: 'absent' } | { kind: 'oversized' }
export function readBounded(path: string, maxBytes: number): ReadResult {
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

export function parseJson(text: string, flag: string): unknown {
  try {
    return JSON.parse(text)
  } catch (err) {
    return fail(`${flag} JSON does not parse: ${err instanceof Error ? err.message : err}`)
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
