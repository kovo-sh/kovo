/**
 * kovo-state-dir: the ONE resolver for host merge/review/gate state (`$KOVO_STATE_DIR`, default `~/.config/kovo`).
 *
 * Every named location keeps its historical override env, and each one falls back to the single root
 * `KOVO_STATE_DIR` (via the kovo-paths layout contract, `envLayoutPath('state')`) before `$HOME/.config/kovo` --
 * except `gate` (`followsStateRoot: false`), which never follows `KOVO_STATE_DIR`: main-red.lock, merge-logs, the
 * post-merge review ledger and `flaky-tests.jsonl` live at `KOVO_GATE_STATE_DIR || ~/.config/kovo` for every writer
 * (merge-batch, merge-stream.sh, merge-queue-daemon) and reader, so a reader under a sandboxed root still sees the
 * host's red lock and the post-merge backstop never passes open on an empty ledger.
 * `resolveMergeTrainQueueDir` is the merge-train queue dir (queue, the `main-landings.jsonl`
 * landing bus, the run-fast-tests `flake-ledger.jsonl`): the state root when `KOVO_STATE_DIR` is set, else the `gate`
 * location. Shell scripts resolve both
 * through the print entry point below; an explicit `--state-dir` replaces them and is passed on, never re-derived.
 * This module is the only reader of the gate override env.
 *
 *   location        override env                 fallback under the state root
 *   gate            KOVO_GATE_STATE_DIR          ~/.config/kovo         (main-red.lock, merge-logs, ledgers)
 *   ciHeal          KOVO_CI_HEAL_STATE_DIR       <state>                (ci-heal-state.json, ci-heal.pid)
 *   reviewQueue     KOVO_REVIEW_QUEUE_FILE       <state>/review-queue.json
 *   warmFarmState   KOVO_WARM_FARM_STATE_DIR     <state>/warm-farm-state
 *   labState        KOVO_LAB_STATE_DIR           <state>/lab-state
 *   privateSources  KOVO_PRIVATE_SOURCES         ~/.config/kovo/private-sources.json   (private-sources.mts)
 *
 * `suiteStateEnv(dir)` points the root and every override above into one sandbox dir: the fast-test runner gives each
 * behavioral suite child a fresh one so a gate suite can never read the host's live merge/review state
 * (GATE-HOST-ISOLATION). `scripts/check-state-dir-reads.mts` ratchets direct state-root joins outside this module.
 * Dependency-light on purpose (node builtins + the layout table): the post-merge backstop imports it.
 *
 *   node scripts/lib/kovo-state-dir.mts <root|queue|location>   prints the resolved absolute path (shell callers)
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

/**
 * The merge-train queue dir (merge-train-queue.json, its train-host / standing-consumer records, the pre-enqueue tree
 * attestations, the `main-landings.jsonl` landing bus and its hooks, the flake ledger): the state root when `KOVO_STATE_DIR` is set,
 * else the `gate` location. Producers sandbox a child by setting only the root, so the root outranks an inherited gate
 * override here (merge-train-queue-store.mts `queueStateDir`, main-landing-bus.mts, run-fast-tests.mjs `flakeLedgerPath`).
 */
export function resolveMergeTrainQueueDir(env: Env = process.env): string {
  return nonEmpty(env.KOVO_STATE_DIR) ? resolveKovoStateDir(env) : resolveKovoStatePath('gate', env)
}

const isLocation = (v: string): v is KovoStateLocation => Object.hasOwn(KOVO_STATE_LOCATIONS, v)

/** Print entry point: `root` / `queue` / a location name -> that resolved dir; anything else exits 2. */
function main(argv: readonly string[]): number {
  const [what, ...rest] = argv
  if (rest.length === 0 && (what === 'root' || what === 'queue')) {
    process.stdout.write(
      `${what === 'root' ? resolveKovoStateDir() : resolveMergeTrainQueueDir()}\n`,
    )
    return 0
  }
  if (rest.length === 0 && what !== undefined && isLocation(what)) {
    process.stdout.write(`${resolveKovoStatePath(what)}\n`)
    return 0
  }
  const names = ['root', 'queue', ...Object.keys(KOVO_STATE_LOCATIONS)].join('|')
  process.stderr.write(`usage: node scripts/lib/kovo-state-dir.mts <${names}>\n`)
  return 2
}

// import.meta.main, not an argv[1] path match: `node -e 'await import(mod)' <mod>` puts the module path in argv[1].
if (import.meta.main) {
  process.exitCode = main(process.argv.slice(2))
}
