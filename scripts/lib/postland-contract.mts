/**
 * Post-land contract (COORD-AUTOMATION-PRIMITIVES: a + c producer): the declarative `PostLandSpec` a coordinator
 * registers for a stream BEFORE it lands, plus the typed Foundry verify-queue producer. The zero-LLM consumer is
 * `scripts/coord-postland-hook.mts`, which reads landings from the main-landing bus (`main-landings.jsonl`).
 *
 * Files (all under `cacheDir`, default `os.homedir()/.cache/kovo`, mode 0600, whole-file atomic renames under a lock):
 *   postland-specs.jsonl   one `postland_spec_v1` row per stream (re-registering a stream replaces its row)
 *   verify-queue.jsonl     one `kovo_verify_job_v2` row per (sha, apps, caseId) key (enqueue is idempotent);
 *                          each row carries Foundry `verify-queue-consumer.mjs`'s
 *                          `{ id, sha, apps, foundrySha?, caseId?, requesterRoom, createdAt }` (id: from the key)
 *
 * Every reader is closed-schema and fails closed: a malformed row throws instead of being skipped or rewritten.
 */
import { createHash } from 'node:crypto'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { writeFileAtomic } from './coord-backlog.mts'
import { withFileLockSync } from './file-lock.mts'
import { readFileSync } from 'node:fs'

export const POSTLAND_SPECS_FILENAME = 'postland-specs.jsonl'
export const VERIFY_QUEUE_FILENAME = 'verify-queue.jsonl'
export const ROOM_NOTE_KINDS = ['fyi', 'action'] as const
export type RoomNoteKind = (typeof ROOM_NOTE_KINDS)[number]

export interface VerifySliceSpec {
  readonly apps: readonly string[]
  readonly foundrySha?: string
  readonly caseId?: string
  /** The room Foundry reports the verification back to. */
  readonly requesterRoom?: string
  readonly note?: string
}

export interface RoomNote {
  readonly to: string
  readonly kind: RoomNoteKind
  readonly summary: string
}

/** Wire shape (what `--register <json>` accepts). */
export interface PostLandSpec {
  readonly stream: string
  readonly handoffGroup?: string
  readonly handoffGroupTotal?: number
  readonly backlogIds?: readonly string[]
  readonly replayCassettes?: boolean
  readonly verifySlice?: VerifySliceSpec
  readonly notifyRoom?: RoomNote
}

/** Normalized plan: every action is present as a value or an explicit `null`, never an absent optional. */
export interface PostLandPlan {
  readonly stream: string
  readonly handoff: { readonly group: string; readonly total: number } | null
  readonly backlogIds: readonly string[]
  readonly replayCassettes: boolean
  readonly verifySlice: {
    readonly apps: readonly string[]
    readonly foundrySha: string | null
    readonly caseId: string | null
    readonly requesterRoom: string | null
    readonly note: string | null
  } | null
  readonly notifyRoom: RoomNote | null
}

export class PostLandSpecError extends Error {}

const SPEC_KEYS = [
  'stream',
  'handoffGroup',
  'handoffGroupTotal',
  'backlogIds',
  'replayCassettes',
  'verifySlice',
  'notifyRoom',
] as const
const SLICE_KEYS = ['apps', 'foundrySha', 'caseId', 'requesterRoom', 'note'] as const
const NOTE_KEYS = ['to', 'kind', 'summary'] as const
const SHA_RE = /^[0-9a-f]{7,40}$/

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isText = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
const fail = (msg: string): never => {
  throw new PostLandSpecError(msg)
}

function closedKeys(o: Readonly<Record<string, unknown>>, allowed: readonly string[], at: string) {
  const extra = Object.keys(o).filter(k => !allowed.includes(k))
  if (extra.length > 0) fail(`${at}: unknown key(s) ${extra.join(', ')}`)
}

function optText(v: unknown, at: string): string | null {
  if (v === undefined) return null
  return isText(v) ? v : fail(`${at} must be a non-empty string when present`)
}

/** Non-empty list of distinct non-empty strings. */
function textList(v: unknown, at: string): readonly string[] {
  if (!Array.isArray(v) || v.length === 0 || !v.every(isText)) {
    return fail(`${at} must be a non-empty array of non-empty strings`)
  }
  if (new Set(v).size !== v.length) fail(`${at} has duplicate entries`)
  return v
}

/** Closed-schema decode of a wire spec into a plan. Throws `PostLandSpecError` on any malformed field. */
export function parsePostLandSpec(raw: unknown): PostLandPlan {
  if (!isRecord(raw)) return fail('spec must be a JSON object')
  closedKeys(raw, SPEC_KEYS, 'spec')
  if (!isText(raw.stream)) fail('stream must be a non-empty string')
  const stream = raw.stream as string
  const group = optText(raw.handoffGroup, 'handoffGroup')
  const total = raw.handoffGroupTotal
  if ((group === null) !== (total === undefined)) {
    fail('handoffGroup and handoffGroupTotal must be given together')
  }
  if (total !== undefined && !(Number.isSafeInteger(total) && (total as number) >= 1)) {
    fail('handoffGroupTotal must be an integer >= 1')
  }
  const backlogIds = raw.backlogIds === undefined ? [] : textList(raw.backlogIds, 'backlogIds')
  if (raw.replayCassettes !== undefined && typeof raw.replayCassettes !== 'boolean') {
    fail('replayCassettes must be a boolean when present')
  }
  let verifySlice: PostLandPlan['verifySlice'] = null
  if (raw.verifySlice !== undefined) {
    const s = raw.verifySlice
    if (!isRecord(s)) return fail('verifySlice must be an object')
    closedKeys(s, SLICE_KEYS, 'verifySlice')
    const foundrySha = optText(s.foundrySha, 'verifySlice.foundrySha')
    if (foundrySha !== null && !SHA_RE.test(foundrySha))
      fail('verifySlice.foundrySha must be a hex sha')
    verifySlice = {
      apps: [...textList(s.apps, 'verifySlice.apps')].sort(),
      foundrySha,
      caseId: optText(s.caseId, 'verifySlice.caseId'),
      requesterRoom: optText(s.requesterRoom, 'verifySlice.requesterRoom'),
      note: optText(s.note, 'verifySlice.note'),
    }
  }
  let notifyRoom: RoomNote | null = null
  if (raw.notifyRoom !== undefined) {
    const n = raw.notifyRoom
    if (!isRecord(n)) return fail('notifyRoom must be an object')
    closedKeys(n, NOTE_KEYS, 'notifyRoom')
    if (!isText(n.to)) fail('notifyRoom.to must be a non-empty string')
    if (!ROOM_NOTE_KINDS.includes(n.kind as RoomNoteKind))
      fail(`notifyRoom.kind must be ${ROOM_NOTE_KINDS.join('|')}`)
    if (!isText(n.summary)) fail('notifyRoom.summary must be a non-empty string')
    notifyRoom = { to: n.to as string, kind: n.kind as RoomNoteKind, summary: n.summary as string }
  }
  const plan: PostLandPlan = {
    stream,
    handoff: group === null ? null : { group, total: total as number },
    backlogIds,
    replayCassettes: raw.replayCassettes === true,
    verifySlice,
    notifyRoom,
  }
  if (
    plan.handoff === null &&
    plan.backlogIds.length === 0 &&
    !plan.replayCassettes &&
    plan.verifySlice === null &&
    plan.notifyRoom === null
  ) {
    fail(`spec for ${stream} declares no action (hollow spec)`)
  }
  return plan
}

/** Plan -> canonical wire spec (absent actions omitted), the exact row body persisted on disk. */
export function planToSpec(plan: PostLandPlan): PostLandSpec {
  const slice = plan.verifySlice
  return {
    stream: plan.stream,
    ...(plan.handoff
      ? { handoffGroup: plan.handoff.group, handoffGroupTotal: plan.handoff.total }
      : {}),
    ...(plan.backlogIds.length > 0 ? { backlogIds: plan.backlogIds } : {}),
    ...(plan.replayCassettes ? { replayCassettes: true } : {}),
    ...(slice
      ? {
          verifySlice: {
            apps: slice.apps,
            ...(slice.foundrySha === null ? {} : { foundrySha: slice.foundrySha }),
            ...(slice.caseId === null ? {} : { caseId: slice.caseId }),
            ...(slice.requesterRoom === null ? {} : { requesterRoom: slice.requesterRoom }),
            ...(slice.note === null ? {} : { note: slice.note }),
          },
        }
      : {}),
    ...(plan.notifyRoom ? { notifyRoom: plan.notifyRoom } : {}),
  }
}

/** `$HOME/.cache/kovo` (via `os.homedir()`), the shared coordinator/Foundry cache root. */
export const defaultPostLandCacheDir = (): string => join(homedir(), '.cache', 'kovo')

const LOCK_OPTS = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'postland',
  busyCode: 'POSTLAND_BUSY',
}

/** Strict JSONL read: missing file = no rows; any malformed row throws with its line number. */
function readJsonl<T>(file: string, decode: (raw: unknown) => T): T[] {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  const rows: T[] = []
  text.split('\n').forEach((line, i) => {
    if (line.trim() === '') return
    try {
      rows.push(decode(JSON.parse(line)))
    } catch (err) {
      throw new Error(`${file}:${i + 1}: ${err instanceof Error ? err.message : String(err)}`)
    }
  })
  return rows
}

const writeJsonl = (file: string, rows: readonly unknown[]): void =>
  writeFileAtomic(file, rows.map(r => `${JSON.stringify(r)}\n`).join(''))

export interface StoredPostLandSpec {
  readonly schema: 'postland_spec_v1'
  readonly registeredAt: string
  readonly spec: PostLandSpec
}

function decodeStoredSpec(raw: unknown): StoredPostLandSpec & { readonly plan: PostLandPlan } {
  if (!isRecord(raw) || raw.schema !== 'postland_spec_v1' || !isText(raw.registeredAt)) {
    throw new PostLandSpecError('row is not a postland_spec_v1 record')
  }
  closedKeys(raw, ['schema', 'registeredAt', 'spec'], 'row')
  const plan = parsePostLandSpec(raw.spec)
  return {
    schema: 'postland_spec_v1',
    registeredAt: raw.registeredAt,
    spec: planToSpec(plan),
    plan,
  }
}

export const postLandSpecsPath = (cacheDir: string): string =>
  join(cacheDir, POSTLAND_SPECS_FILENAME)

export function readPostLandSpecs(
  cacheDir: string,
): (StoredPostLandSpec & { plan: PostLandPlan })[] {
  return readJsonl(postLandSpecsPath(cacheDir), decodeStoredSpec)
}

export type RegisterOutcome = 'registered' | 'replaced' | 'unchanged'

/** Validate + upsert the spec for its stream (one row per stream). Throws `PostLandSpecError` on a bad spec. */
export function registerPostLandSpec(
  spec: unknown,
  cacheDir: string,
  now: () => Date = () => new Date(),
): { readonly outcome: RegisterOutcome; readonly spec: PostLandSpec } {
  const plan = parsePostLandSpec(spec)
  const canonical = planToSpec(plan)
  const file = postLandSpecsPath(cacheDir)
  return withFileLockSync(
    file,
    () => {
      const rows = readPostLandSpecs(cacheDir).map(({ plan: _, ...row }) => row)
      const at = rows.findIndex(r => r.spec.stream === plan.stream)
      if (at >= 0 && JSON.stringify(rows[at]?.spec) === JSON.stringify(canonical)) {
        return { outcome: 'unchanged' as const, spec: canonical }
      }
      const row: StoredPostLandSpec = {
        schema: 'postland_spec_v1',
        registeredAt: now().toISOString(),
        spec: canonical,
      }
      const next = at >= 0 ? rows.map((r, i) => (i === at ? row : r)) : [...rows, row]
      writeJsonl(file, next)
      return { outcome: at >= 0 ? ('replaced' as const) : ('registered' as const), spec: canonical }
    },
    LOCK_OPTS,
  )
}

/** One typed Foundry verify job (consumed by Foundry's headless `$0` verifier, `verify-queue-consumer.mjs`). */
export interface VerifyJob {
  readonly schema: 'kovo_verify_job_v2'
  /** The consumer's job id (`[a-zA-Z0-9._-]`): a digest of `key`, so a re-enqueue keeps it. */
  readonly id: string
  readonly key: string
  readonly sha: string
  readonly stream: string
  readonly apps: readonly string[]
  readonly foundrySha: string | null
  readonly caseId: string | null
  readonly requesterRoom: string | null
  readonly note: string | null
  readonly createdAt: string
}

export type VerifyJobInput = Omit<VerifyJob, 'schema' | 'id' | 'key' | 'createdAt'>

/** Dedup identity: landed sha + sorted app set + case id. */
export const verifyJobKey = (job: Pick<VerifyJobInput, 'sha' | 'apps' | 'caseId'>): string =>
  JSON.stringify([job.sha, [...job.apps].sort(), job.caseId])
const verifyJobId = (key: string): string =>
  `kovo-${createHash('sha256').update(key).digest('hex').slice(0, 24)}`

function decodeVerifyJob(raw: unknown): VerifyJob {
  const fields = [
    'schema',
    'id',
    'key',
    'sha',
    'stream',
    'apps',
    'foundrySha',
    'caseId',
    'requesterRoom',
    'note',
    'createdAt',
  ]
  if (!isRecord(raw) || raw.schema !== 'kovo_verify_job_v2')
    throw new Error('row is not a kovo_verify_job_v2 record')
  closedKeys(raw, fields, 'verify job')
  const nullableText = (v: unknown, at: string): string | null =>
    v === null ? null : isText(v) ? v : fail(`${at} must be a non-empty string or null`)
  if (!isText(raw.sha) || !SHA_RE.test(raw.sha)) fail('verify job sha must be a hex sha')
  if (!isText(raw.stream) || !isText(raw.createdAt) || !isText(raw.key) || !isText(raw.id))
    fail('verify job id/stream/createdAt/key must be non-empty strings')
  const job: VerifyJob = {
    schema: 'kovo_verify_job_v2',
    id: raw.id as string,
    key: raw.key as string,
    sha: raw.sha as string,
    stream: raw.stream as string,
    apps: textList(raw.apps, 'verify job apps'),
    foundrySha: nullableText(raw.foundrySha, 'foundrySha'),
    caseId: nullableText(raw.caseId, 'caseId'),
    requesterRoom: nullableText(raw.requesterRoom, 'requesterRoom'),
    note: nullableText(raw.note, 'note'),
    createdAt: raw.createdAt as string,
  }
  if (job.key !== verifyJobKey(job)) fail(`verify job key ${job.key} does not match its fields`)
  if (job.id !== verifyJobId(job.key)) fail(`verify job id ${job.id} does not match its key`)
  return job
}

export const verifyQueuePath = (cacheDir: string): string => join(cacheDir, VERIFY_QUEUE_FILENAME)

export function readVerifyQueue(cacheDir: string): VerifyJob[] {
  return readVerifyQueueFile(verifyQueuePath(cacheDir))
}

export function readVerifyQueueFile(file: string): VerifyJob[] {
  return readJsonl(file, decodeVerifyJob)
}

export type EnqueueOutcome =
  | { readonly kind: 'enqueued'; readonly key: string }
  | { readonly kind: 'duplicate'; readonly key: string }

/** Idempotent enqueue: a job whose (sha, apps, caseId) key is already queued is not written again. */
export function enqueueVerifyJob(
  input: VerifyJobInput,
  cacheDir: string,
  now: () => Date = () => new Date(),
): EnqueueOutcome {
  return enqueueVerifyJobFile(input, verifyQueuePath(cacheDir), now)
}

/** `enqueueVerifyJob` against an explicit queue file (the post-land orchestrator's `KOVO_VERIFY_QUEUE_PATH`). */
export function enqueueVerifyJobFile(
  input: VerifyJobInput,
  file: string,
  now: () => Date = () => new Date(),
): EnqueueOutcome {
  if (!SHA_RE.test(input.sha)) throw new PostLandSpecError(`sha ${input.sha} is not a hex sha`)
  const apps = [...textList(input.apps, 'apps')].sort()
  const key = verifyJobKey({ ...input, apps })
  const job: VerifyJob = {
    schema: 'kovo_verify_job_v2',
    id: verifyJobId(key),
    key,
    sha: input.sha,
    stream: input.stream,
    apps,
    foundrySha: input.foundrySha,
    caseId: input.caseId,
    requesterRoom: input.requesterRoom,
    note: input.note,
    createdAt: now().toISOString(),
  }
  return withFileLockSync(
    file,
    () => {
      const rows = readVerifyQueueFile(file)
      if (rows.some(r => r.key === job.key)) return { kind: 'duplicate' as const, key: job.key }
      writeJsonl(file, [...rows, job])
      return { kind: 'enqueued' as const, key: job.key }
    },
    LOCK_OPTS,
  )
}
