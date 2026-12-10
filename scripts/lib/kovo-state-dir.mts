/**
 * kovo-state-dir: the ONE resolver for host merge/review/gate state (`$KOVO_STATE_DIR`, default `~/.config/kovo`).
 *
 * Every named location keeps its historical override env, and each one falls back to the single root
 * `KOVO_STATE_DIR` (via the kovo-paths layout contract, `envLayoutPath('state')`) before `$HOME/.config/kovo`:
 *
 *   location        override env                 fallback under the state root
 *   gate            KOVO_GATE_STATE_DIR          <state>                (main-red.lock, post-merge-reviews.jsonl)
 *   ciHeal          KOVO_CI_HEAL_STATE_DIR       <state>                (ci-heal-state.json, ci-heal.pid)
 *   reviewQueue     KOVO_REVIEW_QUEUE_FILE       <state>/review-queue.json
 *   recallQueue     KOVO_RECALL_QUEUE_PATH       <state>/recall-queue.json
 *   warmFarmState   KOVO_WARM_FARM_STATE_DIR     <state>/warm-farm-state
 *   labState        KOVO_LAB_STATE_DIR           <state>/lab-state
 *
 * `suiteStateEnv(dir)` points the root and every override above into one sandbox dir: the fast-test runner gives each
 * behavioral suite child a fresh one so a gate suite can never read the host's live merge/review state
 * (GATE-HOST-ISOLATION). `scripts/check-state-dir-reads.mts` ratchets direct state-root joins outside this module.
 * Dependency-light on purpose (node builtins + the layout table): the post-merge backstop imports it.
 */
import { join, resolve } from 'node:path'
import { LAYOUT_ENV, envLayoutPath } from './pool-registry.mts'

type Env = Record<string, string | undefined>

export type KovoStateLocation =
  | 'gate'
  | 'ciHeal'
  | 'reviewQueue'
  | 'recallQueue'
  | 'warmFarmState'
  | 'labState'

export interface KovoStateLocationSpec {
  /** Historical per-location override env. */
  env: string
  /** Path relative to the state root used when the override is unset (`.` = the root itself). */
  rel: string
}

export const KOVO_STATE_LOCATIONS: Readonly<Record<KovoStateLocation, KovoStateLocationSpec>> =
  Object.freeze({
    gate: { env: 'KOVO_GATE_STATE_DIR', rel: '.' },
    ciHeal: { env: 'KOVO_CI_HEAL_STATE_DIR', rel: '.' },
    reviewQueue: { env: 'KOVO_REVIEW_QUEUE_FILE', rel: 'review-queue.json' },
    recallQueue: { env: 'KOVO_RECALL_QUEUE_PATH', rel: 'recall-queue.json' },
    warmFarmState: { env: 'KOVO_WARM_FARM_STATE_DIR', rel: 'warm-farm-state' },
    labState: { env: 'KOVO_LAB_STATE_DIR', rel: 'lab-state' },
  })

const nonEmpty = (v: string | undefined): string | null => (v?.trim() ? v.trim() : null)

/** The state root: `$KOVO_STATE_DIR`, else `$HOME/.config/kovo` (absolute). */
export function resolveKovoStateDir(env: Env = process.env): string {
  return envLayoutPath('state', env)
}

/** One named state location: its override env, else its fixed path under the state root (absolute). */
export function resolveKovoStatePath(location: KovoStateLocation, env: Env = process.env): string {
  const spec = KOVO_STATE_LOCATIONS[location]
  const override = nonEmpty(env[spec.env])
  return override ? resolve(override) : join(resolveKovoStateDir(env), spec.rel)
}

/** Env that points the state root and every location override into `dir` (each at its fallback path). */
export function suiteStateEnv(dir: string): Record<string, string> {
  const root = resolve(dir)
  const out: Record<string, string> = { [LAYOUT_ENV.state]: root }
  for (const spec of Object.values(KOVO_STATE_LOCATIONS)) out[spec.env] = join(root, spec.rel)
  return out
}
