/**
 * Proof-GT cohort resolution for the value-stream DBR view and the drainer's Proof-GT buffer feed
 * (RECALL-GT-TURBO d). The current cohort is the rep12 replay (`~/runs/proof-gt-rep12-latest.json`, the
 * `proof-gt-latest.json` schema: Gate-0 summary counts plus the per-case report the cluster script reads); when it is
 * absent every reader falls back to the older 45-app snapshots. Every reader names the cohort it used, so a rep12
 * ceiling is never conflated with a stale 45-app ceiling.
 *
 *   rep12   `$KOVO_PROOF_GT_REP12_LATEST`, else `<home>/runs/proof-gt-rep12-latest.json`
 *   legacy  feed input `$KOVO_PROOF_GT_LATEST`, else `<home>/runs/proof-gt-latest.json`; ceiling = newest
 *           `proof-gt-latest.json` / `proof-gt-*` scorecard (north-star `readGate0Ceiling`)
 */
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { GATE0_LATEST, readGate0Ceiling, readGate0JsonFile } from './north-star-recall.mts'
import type { Gate0Ceiling } from './north-star-recall.mts'
import { readyDrumBuffer } from './value-stream-funnel.mts'
import type { FunnelBacklogItem } from './value-stream-funnel.mts'

export const PROOF_GT_REP12_LATEST = 'proof-gt-rep12-latest.json'

/** `explicit`: an operator `--input` that is neither cohort's file. */
export type ProofGtCohort = 'rep12' | 'legacy'
export type ProofGtInputCohort = ProofGtCohort | 'explicit'

const runsDir = (env: NodeJS.ProcessEnv): string => join(env.HOME?.trim() || homedir(), 'runs')

export const proofGtRep12Path = (env: NodeJS.ProcessEnv): string =>
  resolve(env.KOVO_PROOF_GT_REP12_LATEST?.trim() || join(runsDir(env), PROOF_GT_REP12_LATEST))

const proofGtLegacyPath = (env: NodeJS.ProcessEnv): string =>
  resolve(env.KOVO_PROOF_GT_LATEST?.trim() || join(runsDir(env), GATE0_LATEST))

/** The replay the cluster feed reads: rep12 when present, else the legacy 45-app `proof-gt-latest.json`. */
export function proofGtFeedInput(env: NodeJS.ProcessEnv): {
  readonly cohort: ProofGtCohort
  readonly path: string
} {
  const rep12 = proofGtRep12Path(env)
  return existsSync(rep12)
    ? { cohort: 'rep12', path: rep12 }
    : { cohort: 'legacy', path: proofGtLegacyPath(env) }
}

/** Which cohort an explicit cluster `--input` path names. */
export function cohortOfInput(path: string, env: NodeJS.ProcessEnv): ProofGtInputCohort {
  const p = resolve(path)
  if (p === proofGtRep12Path(env)) return 'rep12'
  return p === proofGtLegacyPath(env) ? 'legacy' : 'explicit'
}

export interface ProofGtCohortCeiling {
  readonly cohort: ProofGtCohort
  readonly gate0: Gate0Ceiling
}

/** The Gate-0 ceiling of the preferred cohort: rep12 when its file exists (even if malformed: fail closed). */
export function readProofGtCohortCeiling(env: NodeJS.ProcessEnv): ProofGtCohortCeiling {
  const rep12 = proofGtRep12Path(env)
  if (existsSync(rep12))
    return { cohort: 'rep12', gate0: readGate0JsonFile(rep12, `\`${basename(rep12)}\``) }
  return { cohort: 'legacy', gate0: readGate0Ceiling(runsDir(env)) }
}

/** A one-token-safe label (no `·`, the pino-facts separator): `rep12 20/110=18.2% 12 apps \`file\``. */
export function proofGtCohortLabel(c: ProofGtCohortCeiling): string {
  const g = c.gate0
  switch (g.kind) {
    case 'absent':
      return `${c.cohort} absent`
    case 'invalid':
      return `${c.cohort} invalid ${g.source}`
    case 'ok':
      return (
        `${c.cohort} ${g.provable0fp}/${g.totalFindings}=${g.ceilingPct.toFixed(1)}% ` +
        `${g.appCount} apps ${g.source}`
      )
  }
}

/** The value-stream Proof-GT drum buffer is empty: no ready, lease-disjoint `recall` / `kernel-refactor` row. */
export const proofGtBufferStarved = (items: readonly FunnelBacklogItem[]): boolean =>
  readyDrumBuffer(items, 'proof_gt_ceiling').length === 0
