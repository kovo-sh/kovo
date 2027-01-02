/**
 * Typed landing push incidents for scripts/merge-batch.mjs (`--push`).
 *
 * A landing push origin refuses for any reason other than "origin moved" (re-gated by merge-batch) halts the
 * merge train: the landing stays unlanded (local <base> untouched, it never moves ahead of origin), no further
 * landing is attempted in the run, `LANDING_PUSH_BLOCKED reason=<class>` is printed once, and the incident is
 * ledgered in `<stateDir>/landing-push-blocked.json` so `merge-queue-daemon.mjs --status` shows it. The next
 * push that reaches origin clears the ledger, whoever made it (public-push.mts; a landing says `LANDING_PUSH_UNBLOCKED`).
 *
 * Classes of a push that ran come from git's fixed per-ref status tokens, never from the remote's free text:
 *   - `push_protection`  ` ! [remote rejected] … (…)` — the remote refused the update (secret scanning push
 *                        protection, rulesets, pre-receive hooks); the remote's reason rides in `detail`.
 *   - `non_fast_forward` ` ! [rejected] … (…)` — git refused locally and origin's tip does not explain it.
 *   - `private_content`  our own guard refused before git ran: a commit of the landing holds private content
 *                        (public-push.mts); like push protection a verdict on the landing's members.
 *   - `push_guard_fault` that guard gave no verdict on the landing (private sources missing or broken, or the local base
 *                        itself holds private content): nothing is pushed unchecked, and no landing is to blame.
 *   - `transport`        no ref status at all — auth, offline, or the bounded push timed out.
 */
import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { PushRefusal } from './public-push.mts'

export const LANDING_PUSH_INCIDENT_FILE = 'landing-push-blocked.json'
const SCHEMA = 'kovo.landing-push-incident/v1'

type PushFailure = 'push_protection' | 'non_fast_forward' | 'transport'
export type PushBlockReason = PushFailure | PushRefusal
/** `ledger_unreadable`: the incident file exists but does not parse; still an open incident (fail closed). */
export type IncidentReason = PushBlockReason | 'ledger_unreadable'

export interface LandingPushIncident {
  readonly reason: IncidentReason
  readonly base: string
  /** The landing commit origin refused ('' when the catch-up push of <base> failed). */
  readonly sha: string
  readonly branches: readonly string[]
  readonly detail: string
  readonly at: string
}

/** Class of a failed `git push` from its output (git prints per-ref status lines to stderr). */
export function classifyPushFailure(output: string): PushFailure {
  if (/^\s*!\s+\[remote rejected\]/m.test(output)) return 'push_protection'
  if (/^\s*!\s+\[rejected\]/m.test(output)) return 'non_fast_forward'
  return 'transport'
}

export function formatLandingPushBlockedLine(i: LandingPushIncident) {
  const sha = i.sha || '-'
  return `LANDING_PUSH_BLOCKED reason=${i.reason} base=${i.base} sha=${sha} branches=${i.branches.join(',') || '-'}`
}

const fileOf = (stateDir: string) => join(stateDir, LANDING_PUSH_INCIDENT_FILE)

/** Atomic write (tmp + rename) of the open incident; throws on I/O failure (the caller warns, stays blocked). */
export function recordLandingPushIncident(stateDir: string, i: LandingPushIncident) {
  const file = fileOf(stateDir)
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify({ schema: SCHEMA, ...i })}\n`)
  renameSync(tmp, file)
}

/** Ledger a push our own guard refused outside a merge batch (the CI healer, `merge-stream.sh --push`). */
export function recordPushRefusal(
  stateDir: string,
  i: { readonly reason: PushRefusal; readonly base: string; readonly sha: string },
  detail: string,
) {
  const at = new Date().toISOString()
  recordLandingPushIncident(stateDir, { ...i, branches: [], detail, at })
}

export function clearLandingPushIncident(stateDir: string) {
  rmSync(fileOf(stateDir), { force: true })
}

/** The open incident, or null when none is ledgered. A malformed ledger is reported, never dropped. */
export function readLandingPushIncident(stateDir: string): LandingPushIncident | null {
  const file = fileOf(stateDir)
  if (!existsSync(file)) return null
  let raw = ''
  try {
    raw = readFileSync(file, 'utf8')
    const v = JSON.parse(raw)
    if (v?.schema === SCHEMA && typeof v.reason === 'string' && typeof v.base === 'string') {
      const branches = Array.isArray(v.branches) ? v.branches.map(String) : []
      return {
        reason: v.reason,
        base: v.base,
        sha: String(v.sha ?? ''),
        branches,
        detail: String(v.detail ?? ''),
        at: String(v.at ?? ''),
      }
    }
  } catch (err) {
    raw = `unparseable: ${err instanceof Error ? err.message : String(err)}`
  }
  return {
    reason: 'ledger_unreadable',
    base: '',
    sha: '',
    branches: [],
    detail: `${file}: ${raw.trim()}`,
    at: '',
  }
}

/** `merge-queue-daemon.mjs --status` line for an open incident (null when none). */
export function landingPushIncidentStatusLine(i: LandingPushIncident | null): string | null {
  if (!i) return null
  return `  ${formatLandingPushBlockedLine(i)} since=${i.at || '-'} detail=${JSON.stringify(i.detail)} (landings halted until a push reaches origin)`
}
