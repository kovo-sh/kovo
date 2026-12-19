/**
 * kovo-dispatch `sniperVerify` (PROOF-GT-10X-RESET lever b): an implement job may name warm-farm cases that must
 * confirm live on its branch head before the pre-merge lanes (R3-05 / pre-enqueue / MERGE_ENQUEUED) run.
 *
 *   CLI   --sniper-verify <app>:<case-id-1,case-id-2>        (single-job dispatch; default 600s wait)
 *   DAG   "sniperVerify": { "app": "...", "caseIds": ["..."], "timeoutSec": 600 }
 *
 * job-done enqueues one `WarmFarmSniperRequestV1` for agents/<stream> at its exact head and waits for the
 * `WarmFarmSniperVerdictV1`; anything but a matching `pass` verdict with zero FPs that confirms every requested
 * case fails the job closed (SNIPER_VERIFY_TIMEOUT when no poller answered in time — never a silent pass).
 */
import { branchHead } from './kovo-dispatch-kernel-overlap.mts'
import {
  SNIPER_APP_RE,
  SNIPER_CASE_ID_RE,
  runWarmFarmSniperCheck,
  warmFarmQueuePath,
  warmFarmVerdictDir,
} from './warm-farm-queue.mts'

export const SNIPER_VERIFY_FLAG = '--sniper-verify'
export const DEFAULT_SNIPER_TIMEOUT_MS = 600_000
/** Validation bound for "timeoutSec" (a wait longer than the 2h merge-train cycle it shortcuts is a typo). */
export const MAX_SNIPER_TIMEOUT_MS = 7_200_000
/** Production verdict poll cadence (job-done passes it; tests pass a fast one). */
export const SNIPER_POLL_INTERVAL_MS = 2000

type Git = Parameters<typeof branchHead>[0]

export interface SniperVerifySpec {
  readonly app: string
  readonly caseIds: readonly string[]
  readonly timeoutSec: number
}

type UsageErrorCtor = new (message: string) => Error

/** `<app>:<id1,id2>` -> the raw DAG-shaped object `normalizeSniperVerify` validates. */
export function parseSniperVerifyFlag(
  value: string,
  UsageError: UsageErrorCtor,
): { app: string; caseIds: string[] } {
  const at = value.indexOf(':')
  if (at <= 0 || at === value.length - 1)
    throw new UsageError(
      `${SNIPER_VERIFY_FLAG} must be <app>:<case-id-1,case-id-2> (got ${JSON.stringify(value)})`,
    )
  return { app: value.slice(0, at), caseIds: value.slice(at + 1).split(',') }
}

/** Validate a job's "sniperVerify" (unknown keys, bad ids, duplicate ids and out-of-range timeouts all reject). */
export function normalizeSniperVerify(
  raw: unknown,
  where: string,
  UsageError: UsageErrorCtor,
): SniperVerifySpec {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    throw new UsageError(`${where} sniperVerify must be an object { app, caseIds, timeoutSec? }`)
  const obj = raw as Record<string, unknown>
  const extra = Object.keys(obj).filter(k => !['app', 'caseIds', 'timeoutSec'].includes(k))
  if (extra.length)
    throw new UsageError(`${where} sniperVerify has unknown key(s): ${extra.join(', ')}`)
  if (typeof obj.app !== 'string' || !SNIPER_APP_RE.test(obj.app))
    throw new UsageError(`${where} sniperVerify.app must match ${SNIPER_APP_RE.source}`)
  const ids = obj.caseIds
  if (!Array.isArray(ids) || ids.length === 0)
    throw new UsageError(`${where} sniperVerify.caseIds must be a non-empty array`)
  const caseIds: string[] = []
  for (const id of ids) {
    if (typeof id !== 'string' || !SNIPER_CASE_ID_RE.test(id))
      throw new UsageError(
        `${where} sniperVerify.caseIds entry ${JSON.stringify(id)} must match ${SNIPER_CASE_ID_RE.source}`,
      )
    if (caseIds.includes(id))
      throw new UsageError(`${where} sniperVerify.caseIds has duplicate ${id}`)
    caseIds.push(id)
  }
  const t = obj.timeoutSec ?? DEFAULT_SNIPER_TIMEOUT_MS / 1000
  if (typeof t !== 'number' || !Number.isInteger(t) || t < 1 || t * 1000 > MAX_SNIPER_TIMEOUT_MS)
    throw new UsageError(
      `${where} sniperVerify.timeoutSec must be an integer 1..${MAX_SNIPER_TIMEOUT_MS / 1000}`,
    )
  return { app: obj.app, caseIds, timeoutSec: t }
}

export interface SniperGateJob {
  readonly stream: string
  readonly branch: string
  readonly sniperVerify: SniperVerifySpec
}

export interface SniperGateDeps {
  readonly repoRoot: string
  readonly git: Git
  readonly env: Readonly<Record<string, string | undefined>>
  readonly say: (line: string) => void
  readonly pollIntervalMs: number
}

export type SniperGateResult =
  | { readonly ok: true; readonly sha: string }
  | { readonly ok: false; readonly detail: string }

/** job-done gate: enqueue the branch head, wait, judge; every non-pass outcome is a typed failing detail. */
export async function runSniperVerifyGate(
  job: SniperGateJob,
  deps: SniperGateDeps,
): Promise<SniperGateResult> {
  const { say } = deps
  const sha = branchHead(deps.git, deps.repoRoot, job.branch)
  if (!sha) {
    say(
      `[kovo-dispatch] SNIPER_VERIFY_ERROR job=${job.stream} branch=${job.branch} reason=branch-head-unresolved`,
    )
    return { ok: false, detail: 'SNIPER_VERIFY_ERROR' }
  }
  const spec = job.sniperVerify
  say(
    `[kovo-dispatch] SNIPER_VERIFY_START job=${job.stream} branch=${job.branch} sha=${sha.slice(0, 12)} app=${spec.app} cases=${spec.caseIds.join(',')}`,
  )
  let outcome
  try {
    outcome = await runWarmFarmSniperCheck(
      {
        branch: job.branch,
        sha,
        app: spec.app,
        caseIds: spec.caseIds,
        withDecoys: false,
        priority: 'high',
        requestedBy: `kovo-dispatch:${job.stream}`,
      },
      {
        queuePath: warmFarmQueuePath(deps.env),
        verdictDir: warmFarmVerdictDir(deps.env),
        now: () => new Date(),
      },
      { timeoutMs: spec.timeoutSec * 1000, pollIntervalMs: deps.pollIntervalMs },
    )
  } catch (err) {
    say(
      `[kovo-dispatch] SNIPER_VERIFY_ERROR job=${job.stream} branch=${job.branch} reason=${(err as Error).message}`,
    )
    return { ok: false, detail: 'SNIPER_VERIFY_ERROR' }
  }
  const head = `job=${job.stream} branch=${job.branch} sha=${sha.slice(0, 12)} id=${outcome.request.id}`
  if (outcome.ok) {
    say(`[kovo-dispatch] SNIPER_VERIFY_PASS ${head} wall_ms=${outcome.verdict.wallMs}`)
    return { ok: true, sha }
  }
  say(`[kovo-dispatch] ${outcome.code} ${head} reason=${outcome.reason}`)
  return { ok: false, detail: outcome.code }
}
