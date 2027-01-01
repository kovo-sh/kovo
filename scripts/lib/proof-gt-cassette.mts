/**
 * Proof-GT cassette schema + loader + replay (SHIFT-LEFT-PROOF-GT-V2).
 *
 * A cassette is one recorded real-OSS Proof-GT case (a ground-truth finding or its clean-twin decoy) carrying the
 * Kernel-Input Snapshot the live settlement persisted. `replayCassette` re-judges that snapshot through `evaluateRow`
 * (`kis-capsule-evaluation.mts`) — the same read-only replay `scripts/check-kis-flips.mts` streams run DBs through — so
 * there is zero duplicate settlement logic and zero I/O inside the kernel. Loading fails closed: malformed JSON, an
 * unsupported schema, a missing field, a duplicate `caseId`, or a snapshot the single reader `readKernelInputSnapshot`
 * refuses (self-contained: a cassette cites no `kis_exchanges` body) all throw.
 */
import {
  cassetteFiles,
  isJsonl,
  ProofGtCassetteError,
  type ProofGtCassetteRecord,
  readCassetteText,
} from './proof-gt-cassette-stream.mts'
import {
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../../src/server/verify/replay/kis-v3-store-codec.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { evaluateRow, type KisCapsuleEvaluation } from './kis-capsule-evaluation.mts'
import { autopsySnapshot, type SubbucketAutopsy } from './proof-gt-autopsy.mts'
import {
  legacyV1FamilyOf,
  upcastLegacyV1SnapshotForOfflineReplay,
} from './proof-gt-legacy-v1-upcast.mts'

export const PROOF_GT_CASSETTE_SCHEMA = 'proof_gt_cassette_v1'

export interface ProofGtCassetteV1 {
  readonly schema: typeof PROOF_GT_CASSETTE_SCHEMA
  readonly caseId: string
  readonly app: string
  readonly findingId: string
  readonly isDecoy: boolean
  readonly vulnClass: string
  readonly oracleId: string
  readonly baselineVerdict?: string
  readonly baselineRejectReason?: string | null
  /** Foundry `paired_finding_ids` (ingest accepts either spelling): ground-truth findings this decoy is the twin of. */
  readonly pairedFindingIds?: readonly string[]
  /** Bundle provenance stamps (absent on legacy bundles; see `proof-gt-bundle-provenance.mts`). */
  readonly guardianSha?: string
  readonly foundrySha?: string
  readonly cohort?: string
  /** ISO-8601 recording time. */
  readonly recordedAt?: string
  /** The persisted `KernelInputSnapshotV1` (validated by the single reader `readKernelInputSnapshot` on replay). */
  readonly snapshot: unknown
}

/** Replay verdict: the kernel confirmed, the kernel rejected (typed reason), or the oracle has no offline hydrator. */
export type ProofGtReplayVerdict =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'rejected'; readonly rejectReason: string }
  | { readonly kind: 'unreplayable'; readonly oracle: string }

export interface ProofGtReplayResult {
  readonly cassette: ProofGtCassetteV1
  readonly snapshot: KernelInputSnapshotV1
  readonly verdict: ProofGtReplayVerdict
  /** The kernel's own reject text (`null`: confirmed or unreplayable). */
  readonly kernelReason: string | null
}

export { ProofGtCassetteError }

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function requireString(o: Record<string, unknown>, key: string, where: string): string {
  const v = o[key]
  if (typeof v !== 'string' || v.trim() === '') {
    throw new ProofGtCassetteError(`${where}: field "${key}" must be a non-empty string`)
  }
  return v
}

function optionalString(
  o: Record<string, unknown>,
  key: string,
  where: string,
): string | undefined {
  return o[key] === undefined ? undefined : requireString(o, key, where)
}

function parsePairedIds(v: unknown, key: string, where: string): string[] | undefined {
  if (v === undefined) return undefined
  if (!Array.isArray(v) || v.some(id => typeof id !== 'string' || id.trim() === '')) {
    throw new ProofGtCassetteError(`${where}: field "${key}" must be an array of non-empty strings`)
  }
  return v as string[]
}

/** `pairedFindingIds` / `paired_finding_ids` -> one normalized list; both present and different fails closed. */
function pairedFindingIdsOf(o: Record<string, unknown>, where: string): string[] | undefined {
  const camel = parsePairedIds(o.pairedFindingIds, 'pairedFindingIds', where)
  const snake = parsePairedIds(o.paired_finding_ids, 'paired_finding_ids', where)
  if (camel !== undefined && snake !== undefined && camel.join('\0') !== snake.join('\0')) {
    throw new ProofGtCassetteError(`${where}: "pairedFindingIds" and "paired_finding_ids" disagree`)
  }
  return camel ?? snake
}

function recordedAtOf(o: Record<string, unknown>, where: string): string | undefined {
  const v = optionalString(o, 'recordedAt', where)
  if (v !== undefined && Number.isNaN(Date.parse(v))) {
    throw new ProofGtCassetteError(`${where}: field "recordedAt" is not a parseable timestamp`)
  }
  return v
}

/** Validate one decoded JSON value as a `ProofGtCassetteV1` (fail closed on any schema drift). */
export function parseProofGtCassette(value: unknown, where: string): ProofGtCassetteV1 {
  if (!isRec(value)) throw new ProofGtCassetteError(`${where}: cassette is not a JSON object`)
  if (value.schema !== PROOF_GT_CASSETTE_SCHEMA) {
    throw new ProofGtCassetteError(
      `${where}: unsupported cassette schema ${JSON.stringify(value.schema)} (expected ${PROOF_GT_CASSETTE_SCHEMA})`,
    )
  }
  if (typeof value.isDecoy !== 'boolean') {
    throw new ProofGtCassetteError(`${where}: field "isDecoy" must be a boolean`)
  }
  if (!isRec(value.snapshot)) {
    throw new ProofGtCassetteError(`${where}: field "snapshot" must be an object`)
  }
  const bv = value.baselineVerdict
  if (bv !== undefined && typeof bv !== 'string') {
    throw new ProofGtCassetteError(
      `${where}: field "baselineVerdict" must be a string when present`,
    )
  }
  const br = value.baselineRejectReason
  if (br !== undefined && br !== null && typeof br !== 'string') {
    throw new ProofGtCassetteError(
      `${where}: field "baselineRejectReason" must be a string or null`,
    )
  }
  return {
    schema: PROOF_GT_CASSETTE_SCHEMA,
    caseId: requireString(value, 'caseId', where),
    app: requireString(value, 'app', where),
    findingId: requireString(value, 'findingId', where),
    isDecoy: value.isDecoy,
    vulnClass: requireString(value, 'vulnClass', where),
    oracleId: requireString(value, 'oracleId', where),
    ...(bv !== undefined ? { baselineVerdict: bv } : {}),
    ...(br !== undefined ? { baselineRejectReason: br } : {}),
    ...defined({
      pairedFindingIds: pairedFindingIdsOf(value, where),
      guardianSha: optionalString(value, 'guardianSha', where),
      foundrySha: optionalString(value, 'foundrySha', where),
      cohort: optionalString(value, 'cohort', where),
      recordedAt: recordedAtOf(value, where),
    }),
    snapshot: value.snapshot,
  }
}

function defined<T extends Record<string, unknown>>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>
}

function decodeJson(text: string, where: string): unknown {
  try {
    return JSON.parse(text)
  } catch (err) {
    throw new ProofGtCassetteError(`${where}: malformed JSON (${(err as Error).message})`)
  }
}

function readJsonlFile(path: string): ProofGtCassetteV1[] {
  const out: ProofGtCassetteV1[] = []
  readCassetteText(path)
    .split('\n')
    .forEach((line, i) => {
      if (line.trim() === '') return
      const where = `${path}:${i + 1}`
      out.push(parseProofGtCassette(decodeJson(line, where), where))
    })
  return out
}

/**
 * Load every cassette from a `.jsonl` / `.jsonl.gz` file, a single `.json` / `.json.gz` cassette, or a directory of
 * them (non-recursive, sorted by name). Throws `ProofGtCassetteError` on any malformed record or duplicate `caseId`.
 */
export function readProofGtCassettes(path: string): ProofGtCassetteV1[] {
  const out: ProofGtCassetteV1[] = []
  for (const file of cassetteFiles(path)) {
    if (isJsonl(file)) out.push(...readJsonlFile(file))
    else out.push(parseProofGtCassette(decodeJson(readCassetteText(file), file), file))
  }
  const seen = new Set<string>()
  for (const c of out) {
    if (seen.has(c.caseId)) throw new ProofGtCassetteError(`duplicate cassette caseId ${c.caseId}`)
    seen.add(c.caseId)
  }
  return out
}

/**
 * The single reader, plus ONE offline-only bridge: a recorded `schemaVersion: 1` `browserExec` / `oobCustody` capsule the
 * reader refuses (`invalid_capsule`, the retired legacy families) is re-read as its `schemaVersion: 3` causal upcast
 * (`proof-gt-legacy-v1-upcast.mts`). Every other refusal, and a legacy record that does not upcast, stays refused.
 */
export function readCassetteSnapshot(raw: unknown): ReturnType<typeof readKernelInputSnapshot> {
  const read = readKernelInputSnapshot(JSON.stringify(raw), KIS_INLINE_ONLY)
  if (read.ok || read.reason !== 'invalid_capsule' || legacyV1FamilyOf(raw) === null) return read
  const upcast = upcastLegacyV1SnapshotForOfflineReplay(raw)
  return upcast === null ? read : readKernelInputSnapshot(JSON.stringify(upcast), KIS_INLINE_ONLY)
}

/** The verdict a cassette's evaluation states; a round with no replayable kernel input is `unreplayable`, never a veto. */
function verdictOf(
  e: Exclude<KisCapsuleEvaluation, { kind: 'integrity_rejected' }>,
): Pick<ProofGtReplayResult, 'verdict' | 'kernelReason'> {
  switch (e.kind) {
    case 'evaluated':
      return e.after.kind === 'confirmed'
        ? { verdict: e.after, kernelReason: null }
        : {
            verdict: { kind: 'rejected', rejectReason: e.after.rejectCode },
            kernelReason: e.after.reason,
          }
    case 'non_kernel_custody':
    case 'capsule_lost':
    case 'unsupported_oracle':
      return {
        verdict: { kind: 'unreplayable', oracle: e.snapshot.oracle },
        kernelReason: null,
      }
    default:
      return assertNever(e, 'KisCapsuleEvaluation')
  }
}

/** Re-evaluate one cassette's snapshot against THIS worktree's untouched kernel (pure, synchronous, `$0`). */
export function replayCassette(cassette: ProofGtCassetteV1): ProofGtReplayResult {
  const evaluation = evaluateRow(
    { source: 'cassette', runId: null, id: cassette.caseId },
    readCassetteSnapshot(cassette.snapshot),
    { kind: 'none' },
  )
  if (evaluation.kind === 'integrity_rejected') {
    throw new ProofGtCassetteError(
      `${cassette.caseId}: snapshot is not a valid kernel-input snapshot (${evaluation.reason})`,
    )
  }
  return { cassette, snapshot: evaluation.snapshot, ...verdictOf(evaluation) }
}

/** `--apps` / `--bucket` selection, applied where a record is decoded (structured-clone safe for replay-process hand-off). */
export interface ProofGtReplaySelection {
  readonly apps: readonly string[] | null
  readonly bucket: string | null
  /** `--target`: one app name OR one baseline reject bucket (a case matching either is selected). */
  readonly target: string | null
  /** `--autopsy-subbuckets`: also census each selected finding's recorded proof ingredients. */
  readonly autopsy: boolean
}

/** Compact per-case replay outcome: the cassette identity + verdict, never the (multi-MB) snapshot. */
export interface ProofGtReplayRow {
  readonly caseId: string
  readonly app: string
  readonly findingId: string
  readonly isDecoy: boolean
  readonly vulnClass: string
  readonly oracleId: string
  /** The snapshot's kernel oracle (twin provenance: `proof-gt-pair-accounting.mts`). */
  readonly kernelOracle: string
  /** Normalized `pairedFindingIds` (empty for findings and legacy decoys). */
  readonly pairedFindingIds: readonly string[]
  readonly provenance: ProofGtRowProvenance
  readonly verdict: ProofGtReplayVerdict
  /** `null`: a decoy, or `--autopsy-subbuckets` was not asked for. */
  readonly autopsy: SubbucketAutopsy | null
}

/** When a cassette was recorded: its own stamp, else its snapshot's HTTP `Date` headers, else unknown. */
export type ProofGtRecordedStamp =
  | { readonly kind: 'stamped'; readonly atMs: number }
  | { readonly kind: 'http_date'; readonly oldestMs: number; readonly newestMs: number }
  | { readonly kind: 'unknown' }

export interface ProofGtRowProvenance {
  readonly guardianSha: string | null
  readonly foundrySha: string | null
  readonly cohort: string | null
  readonly recorded: ProofGtRecordedStamp
}

/** Min/max parseable `Date` response header over the snapshot's facts (the legacy-bundle age fallback). */
function httpDateStamp(snapshot: KernelInputSnapshotV1): ProofGtRecordedStamp {
  let oldestMs = Infinity
  let newestMs = -Infinity
  for (const f of snapshot.facts) {
    for (const [name, value] of Object.entries(f.responseHeaders ?? {})) {
      if (name.toLowerCase() !== 'date') continue
      const ms = Date.parse(value)
      if (Number.isNaN(ms)) continue
      oldestMs = Math.min(oldestMs, ms)
      newestMs = Math.max(newestMs, ms)
    }
  }
  return oldestMs === Infinity ? { kind: 'unknown' } : { kind: 'http_date', oldestMs, newestMs }
}

function rowProvenance(
  c: ProofGtCassetteV1,
  snapshot: KernelInputSnapshotV1,
): ProofGtRowProvenance {
  return {
    guardianSha: c.guardianSha ?? null,
    foundrySha: c.foundrySha ?? null,
    cohort: c.cohort ?? null,
    recorded:
      c.recordedAt !== undefined
        ? { kind: 'stamped', atMs: Date.parse(c.recordedAt) }
        : httpDateStamp(snapshot),
  }
}

/** Decode and validate one raw streamed record (`streamProofGtCassetteRecords`); fails closed. */
export function decodeCassetteRecord(record: ProofGtCassetteRecord): ProofGtCassetteV1 {
  const text = Buffer.from(record.bytes.buffer, record.bytes.byteOffset, record.bytes.byteLength)
  return parseProofGtCassette(decodeJson(text.toString('utf8'), record.where), record.where)
}

/** Whether a decoded cassette passes the `--apps` / `--bucket` / `--target` selection. */
export function cassetteSelected(c: ProofGtCassetteV1, select: ProofGtReplaySelection): boolean {
  return (
    (select.apps === null || select.apps.includes(c.app)) &&
    (select.bucket === null || c.baselineRejectReason === select.bucket) &&
    (select.target === null || c.app === select.target || c.baselineRejectReason === select.target)
  )
}

/** A decoded record's `caseId` (for load-order duplicate refusal) and its row, or `null` when not selected. */
export interface ProofGtRecordOutcome {
  readonly caseId: string
  readonly row: ProofGtReplayRow | null
}

/** Decode, validate, select, and replay one raw streamed record (`streamProofGtCassetteRecords`); fails closed. */
export function replayCassetteRecord(
  record: ProofGtCassetteRecord,
  select: ProofGtReplaySelection,
): ProofGtRecordOutcome {
  const c = decodeCassetteRecord(record)
  if (!cassetteSelected(c, select)) return { caseId: c.caseId, row: null }
  const { verdict, snapshot, kernelReason } = replayCassette(c)
  const { caseId, app, findingId, isDecoy, vulnClass, oracleId } = c
  const row: ProofGtReplayRow = {
    caseId,
    app,
    findingId,
    isDecoy,
    vulnClass,
    oracleId,
    kernelOracle: snapshot.oracle,
    pairedFindingIds: [...(c.pairedFindingIds ?? [])],
    provenance: rowProvenance(c, snapshot),
    verdict,
    autopsy: select.autopsy && !isDecoy ? autopsySnapshot(snapshot, kernelReason) : null,
  }
  return { caseId, row }
}
