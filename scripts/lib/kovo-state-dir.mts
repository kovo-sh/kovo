/**
 * kovo-state-dir: the ONE resolver for host merge/review/gate state (`$KOVO_STATE_DIR`, default `~/.config/kovo`).
 *
 * Every named location keeps its historical override env, and each one falls back to the single root
 * `KOVO_STATE_DIR` (via the kovo-paths layout contract, `envLayoutPath('state')`) before `$HOME/.config/kovo` --
 * except `gate` (`followsStateRoot: false`), which never follows `KOVO_STATE_DIR`: its writers (merge-batch,
 * merge-stream.sh, merge-queue-daemon) use `KOVO_GATE_STATE_DIR || ~/.config/kovo`, so a reader that followed the
 * root would read a ledger/lock nobody writes and the post-merge backstop would pass open on an empty file.
 *
 *   location        override env                 fallback under the state root
 *   gate            KOVO_GATE_STATE_DIR          ~/.config/kovo         (main-red.lock, post-merge-reviews.jsonl)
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
import { KOVO_STATE_LOCATIONS, envLayoutPath, type KovoStateLocation } from './pool-registry.mts'

// The location table + suiteStateEnv live on the dependency-free layout leaf (shipped by every run-fast-tests fixture).
export { KOVO_STATE_LOCATIONS, suiteStateEnv } from './pool-registry.mts'
export type { KovoStateLocation, KovoStateLocationSpec } from './pool-registry.mts'

type Env = Record<string, string | undefined>

const nonEmpty = (v: string | undefined): string | null => (v?.trim() ? v.trim() : null)

/** The state root: `$KOVO_STATE_DIR`, else `$HOME/.config/kovo` (absolute). */
export function resolveKovoStateDir(env: Env = process.env): string {
  return envLayoutPath('state', env)
}

/**
 * One named state location: its override env, else its fixed path under the state root (absolute). A location with
 * `followsStateRoot: false` resolves under the canonical root and ignores `KOVO_STATE_DIR`.
 */
export function resolveKovoStatePath(location: KovoStateLocation, env: Env = process.env): string {
  const spec = KOVO_STATE_LOCATIONS[location]
  const override = nonEmpty(env[spec.env])
  if (override) return resolve(override)
  const root = spec.followsStateRoot
    ? resolveKovoStateDir(env)
    : resolveKovoStateDir({ HOME: env.HOME })
  return join(root, spec.rel)
}
