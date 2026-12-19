/**
 * Warm-farm sniper queue (PROOF-GT-10X-RESET lever b): the Guardian side of the auto-polled pre-merge live branch
 * check. Coordinators / kovo-dispatch append one `WarmFarmSniperRequestV1` line to the shared JSONL queue; the
 * Foundry warm-farm poller runs the requested cases against the branch head and writes one
 * `WarmFarmSniperVerdictV1` JSON file at the request's `resultPath`.
 *
 *   queue     `$KOVO_WARM_FARM_QUEUE` ?? `~/.config/kovo/warm-farm-queue.jsonl`
 *   verdicts  `~/.config/kovo/warm-farm-verdicts/<id>.json` (writers MUST rename into place: a verdict file is read
 *             whole and a torn / off-contract file fails closed, never retried as "not yet written")
 *
 * Every read is strict: an off-contract queue line or verdict is a typed failure, never skipped or defaulted.
 */
import { randomBytes } from 'node:crypto'
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

export const WARM_FARM_SNIPER_REQUEST_SCHEMA = 'warm_farm_sniper_request_v1'
export const WARM_FARM_SNIPER_VERDICT_SCHEMA = 'warm_farm_sniper_verdict_v1'
/** The `caseResults[].outcome` a requested case must carry to count as confirmed. */
export const SNIPER_CASE_CONFIRMED = 'confirmed'
export const WARM_FARM_QUEUE_ENV = 'KOVO_WARM_FARM_QUEUE'

export type WarmFarmSniperPriority = 'high' | 'normal'
export const WARM_FARM_SNIPER_PRIORITIES: readonly WarmFarmSniperPriority[] = ['high', 'normal']

export interface WarmFarmSniperRequestV1 {
  readonly schema: typeof WARM_FARM_SNIPER_REQUEST_SCHEMA
  readonly id: string
  readonly branch: string
  readonly sha: string
  readonly app: string
  readonly caseIds: readonly string[]
  readonly withDecoys: boolean
  readonly priority: WarmFarmSniperPriority
  readonly requestedAt: string
  readonly requestedBy: string
  readonly resultPath: string
}

export interface WarmFarmSniperCaseResult {
  readonly caseId: string
  readonly outcome: string
  readonly rejectReason: string | null
}

export type WarmFarmSniperStatus = 'pass' | 'fail' | 'error'
const VERDICT_STATUSES: readonly WarmFarmSniperStatus[] = ['pass', 'fail', 'error']

export interface WarmFarmSniperVerdictV1 {
  readonly schema: typeof WARM_FARM_SNIPER_VERDICT_SCHEMA
  readonly id: string
  readonly branch: string
  readonly sha: string
  readonly app: string
  readonly status: WarmFarmSniperStatus
  readonly fpCount: number
  readonly caseResults: readonly WarmFarmSniperCaseResult[]
  readonly wallMs: number
  readonly completedAt: string
  readonly error?: string
}

export type Parsed<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly reason: string }

export const SHA_RE = /^[0-9a-f]{40}$/
/** App ids never hold `:` (the `--sniper-verify <app>:<ids>` grammar splits on the first one). */
export const SNIPER_APP_RE = /^[A-Za-z0-9._-]{1,64}$/
/** Case ids never hold `,` (the comma-separated id list grammar). */
export const SNIPER_CASE_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/
const ID_RE = /^[A-Za-z0-9._-]{1,128}$/

type Json = Record<string, unknown>
const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v)
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
const isIso = (v: unknown): v is string => nonEmpty(v) && !Number.isNaN(Date.parse(v))
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0

const REQUEST_KEYS = [
  'schema',
  'id',
  'branch',
  'sha',
  'app',
  'caseIds',
  'withDecoys',
  'priority',
  'requestedAt',
  'requestedBy',
  'resultPath',
] as const
const VERDICT_KEYS = [
  'schema',
  'id',
  'branch',
  'sha',
  'app',
  'status',
  'fpCount',
  'caseResults',
  'wallMs',
  'completedAt',
  'error',
] as const

function unknownKeys(raw: Json, allowed: readonly string[]): string | null {
  const extra = Object.keys(raw).filter(k => !allowed.includes(k))
  return extra.length ? `unknown key(s): ${extra.join(', ')}` : null
}

function caseIdsProblem(v: unknown): string | null {
  if (!Array.isArray(v) || v.length === 0) return 'caseIds must be a non-empty array'
  const bad = v.find(c => typeof c !== 'string' || !SNIPER_CASE_ID_RE.test(c))
  if (bad !== undefined) return `caseIds entry ${JSON.stringify(bad)} is not a case id`
  return new Set(v).size === v.length ? null : 'caseIds has duplicates'
}

/** Strict `WarmFarmSniperRequestV1` parse (unknown keys, missing fields and malformed values all reject). */
export function parseWarmFarmSniperRequestV1(raw: unknown): Parsed<WarmFarmSniperRequestV1> {
  if (!isObject(raw)) return { ok: false, reason: 'request is not an object' }
  const extra = unknownKeys(raw, REQUEST_KEYS)
  if (extra) return { ok: false, reason: extra }
  if (raw.schema !== WARM_FARM_SNIPER_REQUEST_SCHEMA)
    return { ok: false, reason: `schema must be ${WARM_FARM_SNIPER_REQUEST_SCHEMA}` }
  if (typeof raw.id !== 'string' || !ID_RE.test(raw.id))
    return { ok: false, reason: 'id is not a request id' }
  if (!nonEmpty(raw.branch)) return { ok: false, reason: 'branch must be a non-empty string' }
  if (typeof raw.sha !== 'string' || !SHA_RE.test(raw.sha))
    return { ok: false, reason: 'sha must be a 40-hex commit' }
  if (typeof raw.app !== 'string' || !SNIPER_APP_RE.test(raw.app))
    return { ok: false, reason: 'app is not an app id' }
  const cases = caseIdsProblem(raw.caseIds)
  if (cases) return { ok: false, reason: cases }
  if (typeof raw.withDecoys !== 'boolean')
    return { ok: false, reason: 'withDecoys must be a boolean' }
  const priority = WARM_FARM_SNIPER_PRIORITIES.find(p => p === raw.priority)
  if (!priority) return { ok: false, reason: 'priority must be high|normal' }
  if (!isIso(raw.requestedAt)) return { ok: false, reason: 'requestedAt must be an ISO timestamp' }
  if (!nonEmpty(raw.requestedBy))
    return { ok: false, reason: 'requestedBy must be a non-empty string' }
  if (!nonEmpty(raw.resultPath)) return { ok: false, reason: 'resultPath must be a non-empty path' }
  return {
    ok: true,
    value: {
      schema: WARM_FARM_SNIPER_REQUEST_SCHEMA,
      id: raw.id,
      branch: raw.branch,
      sha: raw.sha,
      app: raw.app,
      caseIds: [...(raw.caseIds as string[])],
      withDecoys: raw.withDecoys,
      priority,
      requestedAt: raw.requestedAt,
      requestedBy: raw.requestedBy,
      resultPath: raw.resultPath,
    },
  }
}

function parseCaseResult(raw: unknown, i: number): Parsed<WarmFarmSniperCaseResult> {
  if (!isObject(raw)) return { ok: false, reason: `caseResults[${i}] is not an object` }
  const extra = unknownKeys(raw, ['caseId', 'outcome', 'rejectReason'])
  if (extra) return { ok: false, reason: `caseResults[${i}] ${extra}` }
  if (!nonEmpty(raw.caseId))
    return { ok: false, reason: `caseResults[${i}].caseId must be a non-empty string` }
  if (!nonEmpty(raw.outcome))
    return { ok: false, reason: `caseResults[${i}].outcome must be a non-empty string` }
  if (raw.rejectReason !== null && typeof raw.rejectReason !== 'string')
    return { ok: false, reason: `caseResults[${i}].rejectReason must be a string or null` }
  return {
    ok: true,
    value: { caseId: raw.caseId, outcome: raw.outcome, rejectReason: raw.rejectReason },
  }
}

/** Strict `WarmFarmSniperVerdictV1` parse. */
export function parseWarmFarmSniperVerdictV1(raw: unknown): Parsed<WarmFarmSniperVerdictV1> {
  if (!isObject(raw)) return { ok: false, reason: 'verdict is not an object' }
  const extra = unknownKeys(raw, VERDICT_KEYS)
  if (extra) return { ok: false, reason: extra }
  if (raw.schema !== WARM_FARM_SNIPER_VERDICT_SCHEMA)
    return { ok: false, reason: `schema must be ${WARM_FARM_SNIPER_VERDICT_SCHEMA}` }
  if (!nonEmpty(raw.id)) return { ok: false, reason: 'id must be a non-empty string' }
  if (!nonEmpty(raw.branch)) return { ok: false, reason: 'branch must be a non-empty string' }
  if (typeof raw.sha !== 'string' || !SHA_RE.test(raw.sha))
    return { ok: false, reason: 'sha must be a 40-hex commit' }
  if (!nonEmpty(raw.app)) return { ok: false, reason: 'app must be a non-empty string' }
  const status = VERDICT_STATUSES.find(s => s === raw.status)
  if (!status) return { ok: false, reason: 'status must be pass|fail|error' }
  if (!isCount(raw.fpCount)) return { ok: false, reason: 'fpCount must be a non-negative integer' }
  if (!Array.isArray(raw.caseResults)) return { ok: false, reason: 'caseResults must be an array' }
  const caseResults: WarmFarmSniperCaseResult[] = []
  for (const [i, c] of raw.caseResults.entries()) {
    const parsed = parseCaseResult(c, i)
    if (!parsed.ok) return parsed
    caseResults.push(parsed.value)
  }
  if (!isCount(raw.wallMs)) return { ok: false, reason: 'wallMs must be a non-negative integer' }
  if (!isIso(raw.completedAt)) return { ok: false, reason: 'completedAt must be an ISO timestamp' }
  if (raw.error !== undefined && typeof raw.error !== 'string')
    return { ok: false, reason: 'error must be a string' }
  return {
    ok: true,
    value: {
      schema: WARM_FARM_SNIPER_VERDICT_SCHEMA,
      id: raw.id,
      branch: raw.branch,
      sha: raw.sha,
      app: raw.app,
      status,
      fpCount: raw.fpCount,
      caseResults,
      wallMs: raw.wallMs,
      completedAt: raw.completedAt,
      ...(raw.error !== undefined ? { error: raw.error } : {}),
    },
  }
}

export class WarmFarmQueueError extends Error {}

/** `~/.config/kovo` (ignores KOVO_STATE_DIR: the Foundry poller shares this exact root). */
const canonicalKovoRoot = (env: Readonly<Record<string, string | undefined>>): string =>
  resolveKovoStateDir({ HOME: env.HOME })

/** The shared queue file: `$KOVO_WARM_FARM_QUEUE` or `~/.config/kovo/warm-farm-queue.jsonl`. */
export function warmFarmQueuePath(env: Readonly<Record<string, string | undefined>>): string {
  const own = env[WARM_FARM_QUEUE_ENV]
  return own && own.trim() ? own : join(canonicalKovoRoot(env), 'warm-farm-queue.jsonl')
}

/** The shared verdict directory: `~/.config/kovo/warm-farm-verdicts`. */
export function warmFarmVerdictDir(env: Readonly<Record<string, string | undefined>>): string {
  return join(canonicalKovoRoot(env), 'warm-farm-verdicts')
}

export interface WarmFarmSniperEnqueueInput {
  readonly branch: string
  readonly sha: string
  readonly app: string
  readonly caseIds: readonly string[]
  readonly withDecoys: boolean
  readonly priority: WarmFarmSniperPriority
  readonly requestedBy: string
}

export interface WarmFarmQueueLocation {
  readonly queuePath: string
  readonly verdictDir: string
  readonly now: () => Date
}

/**
 * Validate and append one request line. The line is written by a single O_APPEND `write` and fsynced, so
 * concurrent writers never interleave bytes and a returned request is durable. Throws `WarmFarmQueueError` on an
 * off-contract request (nothing is written).
 */
export function enqueueWarmFarmSniperRequest(
  input: WarmFarmSniperEnqueueInput,
  at: WarmFarmQueueLocation,
): WarmFarmSniperRequestV1 {
  const id = `wfs-${input.sha.slice(0, 12)}-${randomBytes(6).toString('hex')}`
  const parsed = parseWarmFarmSniperRequestV1({
    schema: WARM_FARM_SNIPER_REQUEST_SCHEMA,
    id,
    branch: input.branch,
    sha: input.sha,
    app: input.app,
    caseIds: [...input.caseIds],
    withDecoys: input.withDecoys,
    priority: input.priority,
    requestedAt: at.now().toISOString(),
    requestedBy: input.requestedBy,
    resultPath: join(at.verdictDir, `${id}.json`),
  })
  if (!parsed.ok) throw new WarmFarmQueueError(`warm-farm request rejected: ${parsed.reason}`)
  mkdirSync(dirname(at.queuePath), { recursive: true, mode: 0o700 })
  mkdirSync(at.verdictDir, { recursive: true, mode: 0o700 })
  const line = Buffer.from(`${JSON.stringify(parsed.value)}\n`, 'utf8')
  const fd = openSync(at.queuePath, 'a', 0o600)
  try {
    const written = writeSync(fd, line, 0, line.length)
    if (written !== line.length)
      throw new WarmFarmQueueError(`warm-farm queue short write (${written}/${line.length} bytes)`)
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
  return parsed.value
}

const isMissing = (err: unknown): boolean => isObject(err) && err.code === 'ENOENT'

/** Every request in the queue, in append order; an absent queue is empty, any off-contract line throws. */
export function readWarmFarmQueue(queuePath: string): readonly WarmFarmSniperRequestV1[] {
  let text: string
  try {
    text = readFileSync(queuePath, 'utf8')
  } catch (err) {
    if (isMissing(err)) return []
    throw err
  }
  if (text.length > 0 && !text.endsWith('\n'))
    throw new WarmFarmQueueError(`${queuePath}: torn trailing line (no newline)`)
  const out: WarmFarmSniperRequestV1[] = []
  for (const [i, line] of text.split('\n').entries()) {
    if (line === '') continue
    let raw: unknown
    try {
      raw = JSON.parse(line)
    } catch (err) {
      throw new WarmFarmQueueError(
        `${queuePath}:${i + 1}: invalid JSON (${(err as Error).message})`,
      )
    }
    const parsed = parseWarmFarmSniperRequestV1(raw)
    if (!parsed.ok) throw new WarmFarmQueueError(`${queuePath}:${i + 1}: ${parsed.reason}`)
    out.push(parsed.value)
  }
  return out
}

export type WarmFarmVerdictRead =
  | { readonly kind: 'missing' }
  | { readonly kind: 'invalid'; readonly reason: string }
  | { readonly kind: 'verdict'; readonly verdict: WarmFarmSniperVerdictV1 }

/** Read one verdict file: absent, off-contract (torn JSON included), or a parsed verdict. */
export function readWarmFarmVerdict(resultPath: string): WarmFarmVerdictRead {
  let text: string
  try {
    text = readFileSync(resultPath, 'utf8')
  } catch (err) {
    if (isMissing(err)) return { kind: 'missing' }
    return { kind: 'invalid', reason: `read failed: ${(err as Error).message}` }
  }
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (err) {
    return { kind: 'invalid', reason: `invalid JSON: ${(err as Error).message}` }
  }
  const parsed = parseWarmFarmSniperVerdictV1(raw)
  return parsed.ok
    ? { kind: 'verdict', verdict: parsed.value }
    : { kind: 'invalid', reason: parsed.reason }
}

export type WarmFarmVerdictWait =
  | {
      readonly kind: 'verdict'
      readonly verdict: WarmFarmSniperVerdictV1
      readonly waitedMs: number
    }
  | { readonly kind: 'invalid'; readonly reason: string; readonly waitedMs: number }
  | { readonly kind: 'timeout'; readonly waitedMs: number }

/** Poll `resultPath` until a verdict (or an off-contract file) appears, or `timeoutMs` elapses. */
export async function waitForWarmFarmVerdict(
  resultPath: string,
  timeoutMs: number,
  pollIntervalMs: number,
): Promise<WarmFarmVerdictWait> {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 0)
    throw new WarmFarmQueueError('timeoutMs must be an integer >= 0')
  if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 1)
    throw new WarmFarmQueueError('pollIntervalMs must be an integer >= 1')
  const started = Date.now()
  for (;;) {
    const read = readWarmFarmVerdict(resultPath)
    const waitedMs = Date.now() - started
    if (read.kind === 'verdict') return { kind: 'verdict', verdict: read.verdict, waitedMs }
    if (read.kind === 'invalid') return { kind: 'invalid', reason: read.reason, waitedMs }
    if (waitedMs >= timeoutMs) return { kind: 'timeout', waitedMs }
    await new Promise(r => setTimeout(r, Math.min(pollIntervalMs, timeoutMs - waitedMs)))
  }
}

export type SniperVerdictJudgement =
  | { readonly ok: true }
  | {
      readonly ok: false
      readonly code: 'SNIPER_VERIFY_MISMATCH' | 'SNIPER_VERIFY_FAIL'
      readonly reason: string
    }

/**
 * Fail-closed judgement of a verdict against the request it answers: the verdict must name the same
 * id/branch/sha/app, be `pass` with zero FPs, and confirm every requested case.
 */
export function judgeWarmFarmVerdict(
  request: WarmFarmSniperRequestV1,
  verdict: WarmFarmSniperVerdictV1,
): SniperVerdictJudgement {
  for (const key of ['id', 'branch', 'sha', 'app'] as const) {
    if (verdict[key] !== request[key])
      return {
        ok: false,
        code: 'SNIPER_VERIFY_MISMATCH',
        reason: `verdict ${key}=${verdict[key]} != request ${request[key]}`,
      }
  }
  if (verdict.status !== 'pass')
    return {
      ok: false,
      code: 'SNIPER_VERIFY_FAIL',
      reason: `status=${verdict.status}${verdict.error ? ` error=${verdict.error}` : ''}`,
    }
  if (verdict.fpCount > 0)
    return { ok: false, code: 'SNIPER_VERIFY_FAIL', reason: `fpCount=${verdict.fpCount}` }
  const unconfirmed = request.caseIds.filter(id => {
    const rows = verdict.caseResults.filter(c => c.caseId === id)
    return rows.length !== 1 || rows[0]?.outcome !== SNIPER_CASE_CONFIRMED
  })
  if (unconfirmed.length)
    return {
      ok: false,
      code: 'SNIPER_VERIFY_FAIL',
      reason: `unconfirmed case(s): ${unconfirmed.join(',')}`,
    }
  return { ok: true }
}

export type SniperCheckOutcome =
  | {
      readonly ok: true
      readonly request: WarmFarmSniperRequestV1
      readonly verdict: WarmFarmSniperVerdictV1
    }
  | {
      readonly ok: false
      readonly code:
        | 'SNIPER_VERIFY_TIMEOUT'
        | 'SNIPER_VERIFY_INVALID'
        | 'SNIPER_VERIFY_MISMATCH'
        | 'SNIPER_VERIFY_FAIL'
      readonly reason: string
      readonly request: WarmFarmSniperRequestV1
      readonly verdict: WarmFarmSniperVerdictV1 | null
    }

/** Enqueue + wait + judge: the one path both the CLI `--wait` and kovo-dispatch `sniperVerify` use. */
export async function runWarmFarmSniperCheck(
  input: WarmFarmSniperEnqueueInput,
  at: WarmFarmQueueLocation,
  wait: { readonly timeoutMs: number; readonly pollIntervalMs: number },
): Promise<SniperCheckOutcome> {
  const request = enqueueWarmFarmSniperRequest(input, at)
  const got = await waitForWarmFarmVerdict(request.resultPath, wait.timeoutMs, wait.pollIntervalMs)
  switch (got.kind) {
    case 'timeout':
      return {
        ok: false,
        code: 'SNIPER_VERIFY_TIMEOUT',
        reason: `no verdict at ${request.resultPath} after ${got.waitedMs}ms (warm-farm poller not active?)`,
        request,
        verdict: null,
      }
    case 'invalid':
      return {
        ok: false,
        code: 'SNIPER_VERIFY_INVALID',
        reason: got.reason,
        request,
        verdict: null,
      }
    case 'verdict': {
      const judged = judgeWarmFarmVerdict(request, got.verdict)
      return judged.ok
        ? { ok: true, request, verdict: got.verdict }
        : { ok: false, code: judged.code, reason: judged.reason, request, verdict: got.verdict }
    }
    default: {
      const never: never = got
      throw new WarmFarmQueueError(`unknown verdict wait ${JSON.stringify(never)}`)
    }
  }
}
