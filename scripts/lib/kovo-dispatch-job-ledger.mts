/**
 * The per-stream dispatch job ledger (`<state>/dispatch-jobs/<stream>.json`, one file per stream) and the landing check
 * anchored on its `startedAt`. Written by the dispatcher's session tracker, read by its repair resume and by the
 * `--after-branch` producer watch (both in kovo-dispatch-resume.mts, whose header tells the whole story).
 */
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { type BootIdentity, parseBootIdentity } from './boot-safe-lock.mts'
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import type { WorkerSessionFacts } from './kovo-dispatch-worker-session.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import {
  type GitRun,
  type LandedOnMain,
  landedOnMain,
  readTrainLandingRecords,
} from './landed-on-main.mts'
import { queuePath } from './merge-train-queue-store.mts'

type Env = Readonly<Record<string, string | undefined>>

export const LEDGER_SCHEMA = 'kovo.dispatch-job/v1'

export type JobLedgerState =
  | { readonly kind: 'running' }
  | { readonly kind: 'landed' }
  | { readonly kind: 'failed'; readonly reason: string }
  | { readonly kind: 'cancelled'; readonly reason: string }

export interface DispatchJobRecord {
  readonly schema: typeof LEDGER_SCHEMA
  readonly stream: string
  readonly branch: string
  readonly pid: number
  /** bootIdentity(pid); null = a pre-boot-id record (PID probe only). */
  readonly owner: BootIdentity | null
  readonly worktreePath: string
  /** null: the last worker kept no session (a codex / agy backend, an older remote worker-exec, or it never spawned). */
  readonly session: WorkerSessionFacts | null
  readonly node: string | null
  readonly state: JobLedgerState
  /** ISO-8601 instant this dispatcher first armed the job: the landing freshness anchor. */
  readonly startedAt: string
  readonly updatedAt: string
}

export type LedgerRead =
  | { readonly kind: 'ok'; readonly record: DispatchJobRecord }
  | { readonly kind: 'missing' }
  | { readonly kind: 'unreadable'; readonly why: string }

export const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]

// ---------------------------------------------------------------------------------------------
// The per-stream dispatch job ledger
// ---------------------------------------------------------------------------------------------

const ledgerPath = (stream: string, env: Env) =>
  join(resolveKovoStateDir(env), 'dispatch-jobs', `${stream}.json`)

export function readJobRecord(stream: string, env: Env): LedgerRead {
  let text: string
  try {
    text = readFileSync(ledgerPath(stream, env), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return { kind: 'missing' }
    return { kind: 'unreadable', why: errText(err) }
  }
  try {
    const r = JSON.parse(text)
    const shaped =
      r?.schema === LEDGER_SCHEMA &&
      r.stream === stream &&
      Number.isInteger(r.pid) &&
      typeof r.startedAt === 'string' &&
      r.state?.kind
    return shaped
      ? { kind: 'ok', record: { ...r, owner: parseBootIdentity(r.owner) } as DispatchJobRecord }
      : { kind: 'unreadable', why: 'off-schema record' }
  } catch (err) {
    return { kind: 'unreadable', why: errText(err) }
  }
}

export function writeJobRecord(record: DispatchJobRecord, env: Env): void {
  const file = ledgerPath(record.stream, env)
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(record)}\n`, { mode: 0o600 })
  renameSync(tmp, file)
}

// ---------------------------------------------------------------------------------------------
// Landing: the ONE landed-on-main primitive
// ---------------------------------------------------------------------------------------------

/** Whether `branch` landed on a trusted main ref with a tip committed at/after `since` (throws on git / queue faults). */
export function branchLanding(branch: string, since: string, env: Env, git: GitRun): LandedOnMain {
  return landedOnMain(
    {
      branch,
      tipRefs: [`refs/heads/${branch}`, `refs/remotes/origin/${branch}`],
      mainRefs: TRUSTED_MAINLINE_REFS,
      landingRecords: readTrainLandingRecords(queuePath({ ...env })),
      witnessedTip: null,
      freshness: { kind: 'committed-since', since },
    },
    git,
  )
}
