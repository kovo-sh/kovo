/**
 * The reviewed generated-JSON registry (operator decisions MERGE-TRAIN-AUTO-REGEN-JSON and ENCODE-SPRINT-PRACTICES c):
 * every row names how merge-train-manifest-conflict.mts resolves a conflict in its file, the check that re-proves the
 * merged tree, and (regen rows) the generator the train runs on the composed tip. The train regenerates
 * the derived ratchet baselines (kernel manifest, unwired baseline): workers never lease or
 * hand-edit them (dispatch-lease-rules.mts `AUTOFIX_OWNED_LEASE_PATHS`). Data only: no git, no spawn.
 */
import { TIMINGS_SEED_REL } from './fast-test-timings-refresh.mts'
import type { NodeCapability } from './pool-capabilities.mts'
import type { JobCost } from './pool-job-cost.mts'
import { ZERO_CONTENTION_KINDS, type ZeroContentionKind } from './zero-contention-kinds.mts'

export const KERNEL_MANIFEST_PATH = 'scripts/kernel-manifest.json'
/** check-kernel-obligation-ir.ts PENDING_FILE (not imported: that module loads the TypeScript compiler). */
const OBLIGATION_IR_PENDING_PATH = 'scripts/obligation-ir-pending.json'
const UNWIRED_BASELINE_PATH = 'scripts/unwired-baseline.json'
const TP_INVARIANCE_BASELINE_PATH = 'scripts/tp-invariance-baseline.json'

export type ToolSpec = { readonly envKey: string; readonly argv: readonly string[] }
/**
 * Where a row tool runs: ALWAYS post-job-remote-offload.mts (a pool remote when `local` is disabled for heavy
 * compute, else serialized under this host's `label` lock), `writes` copied back. No row runs inline on the merge
 * host, nor does the kernel review after them (`reviewMerge`).
 */
export type ToolHost = {
  readonly label: string
  /** pool-profiles job kind the remote pick is billed as. */
  readonly jobKind: string
  /** What the picked node must have beyond that job kind's own needs; null: nothing. */
  readonly requiredCap: NodeCapability | null
  /** What one run costs; null: the job kind's profile. */
  readonly cost: JobCost | null
  readonly writes: readonly string[]
}
export type RowTool = ToolSpec & { readonly host: ToolHost }
/**
 * The merge train's final normalization of a composed batch tip (merge-train-generated-reset.mts): a row the batch
 * edited is reset to the base copy, then
 *   - `derived`: rebuilt from the merged tree (a regen row's generator);
 *   - `shrink-only-ratchet`: seeded per key with the tightest committed value across base and the members' committed
 *     changes (never looser than a member's copy), then the regen row's generator prunes it (it refuses growth: the
 *     seeded copy stays and the merged-tree gate attributes the regression);
 *   - `none`: never reset (hand-reviewed or conflict-only rows).
 */
export type BaseReset = 'derived' | 'shrink-only-ratchet' | 'none'
/**
 * A regenerated row's generator facts.
 *   - `inputs`: tree paths (a file, or a directory and everything under it) the generator reads: a change from main
 *     makes the row's file stale on a branch that never touched the file itself (a source moved or a shrink-only
 *     list's entry migrated): the train regenerates on either.
 *   - `fence`: `shrink-only` = a ratchet baseline whose regen ratchet-regen-fence.mts compares per key with the
 *     pre-regen and the base copy (any new key or raised count rejects it); `none` = generator output, no ceiling.
 *   - `cleanMerge`: `probe` = a clean merge whose two sides both changed `inputs` re-checks the merged tree and
 *     regenerates a stale row (`regenStaleMergeDetached`); `skip` = never probed there: the row's check fails only on
 *     growth, which a shrink-only regen refuses to repair, so the merged-tree gate reports it instead.
 */
type RegenSpec = {
  readonly baseReset: BaseReset
  readonly regen: RowTool
  readonly inputs: readonly string[]
  readonly trainScope: TrainScope
  readonly fence: 'shrink-only' | 'none'
  readonly cleanMerge: 'probe' | 'skip'
}
/**
 * What selects a regen row in the merge train (merge-train-regen-scope.mts: the composed tip's final normalization and
 * the clean-merge probe). `inputs` = the row's generator read set. `kernel-manifest-members` = `roots` plus every file
 * the rev's own manifest lists: a source outside both cannot change membership without the branch's own preflight
 * (`gen-kernel-manifest.ts --check`) making it rewrite the manifest, which selects the row by its own path; the
 * merged-tree gate re-checks freshness either way.
 */
export type TrainScope =
  | { readonly kind: 'inputs' }
  | { readonly kind: 'kernel-manifest-members'; readonly roots: readonly string[] }
/**
 * `regen`: take ours, run the merged tree's generator. `union-regen`: the structural append-only three-way merge
 * (both sides' entries kept, a divergent scalar stays a conflict), then the generator prunes the union.
 * `three-way`: the structural merge alone. `timings-union`: the timing seed's per-key merge (a conflict only). The
 * seed is never reset or re-synced per batch (`baseReset: 'none'`, operator decision SPEEDUP-TRACKS a): its measured
 * refresh (fast-test-timings-refresh.mts) is its one writer, and a test it lacks is scheduled at the unseeded estimate.
 */
export type Resolution =
  | ({ readonly kind: 'regen' } & RegenSpec)
  | ({ readonly kind: 'union-regen' } & RegenSpec)
  | { readonly kind: 'three-way'; readonly baseReset: 'none' }
  | { readonly kind: 'timings-union'; readonly baseReset: 'none' }
export type RegistryRow = {
  readonly path: string
  readonly resolution: Resolution
  readonly check: RowTool
}

/**
 * Reviewed registry. Rows run in this order, so the manifest is
 * regenerated before the evidence-view pending list (whose check reads the manifest). Generators and checks run
 * the merged tree's own copy (cwd = worktree).
 */
const NODE = [process.execPath, '--experimental-strip-types']
const NODE_TEST = [process.execPath, '--experimental-strip-types', '--test']
/** Row tools (generators, firewalls, guard tests) are billed as `merge-train-check` (typecheck-sized, gate class). */
const rowHost = (label: string, writes: readonly string[] = []): ToolHost =>
  Object.freeze({ label, jobKind: 'merge-train-check', requiredCap: null, cost: null, writes })
const envTag = (id: string): string => id.toUpperCase().replaceAll('-', '_')
/**
 * One `regen` row per generated output of a zero-contention kind (zero-contention-kinds.mts): two lanes that each add
 * an item conflict only on generated bytes, so the train takes ours and reruns the merged tree's generator (which
 * rewrites every output of the kind); a clean merge whose sides both touched the kind's `inputs` is probed and
 * regenerated when stale. Never reset to base (`baseReset: 'none'`): the outputs are a pure function of the tree.
 */
const zeroContentionKindRows = (kind: ZeroContentionKind): RegistryRow[] =>
  kind.outputs.map(path => ({
    path,
    resolution: {
      kind: 'regen',
      baseReset: 'none',
      regen: {
        envKey: `KOVO_ZERO_CONTENTION_${envTag(kind.id)}_REGEN_CMD`,
        argv: [...NODE, kind.generator, '--write'],
        host: rowHost(kind.id, kind.outputs),
      },
      inputs: kind.inputs,
      trainScope: { kind: 'inputs' },
      fence: 'none',
      cleanMerge: 'probe',
    },
    check: {
      envKey: `KOVO_ZERO_CONTENTION_${envTag(kind.id)}_CHECK_CMD`,
      argv: [...NODE, kind.generator, '--check'],
      host: rowHost(kind.id),
    },
  }))
export const GENERATED_JSON_REGISTRY: readonly RegistryRow[] = Object.freeze([
  {
    path: KERNEL_MANIFEST_PATH,
    resolution: {
      kind: 'regen',
      baseReset: 'derived',
      regen: {
        envKey: 'KOVO_MANIFEST_REGEN_CMD',
        argv: [...NODE, 'scripts/gen-kernel-manifest.ts', '--write'],
        host: rowHost('gen-kernel-manifest', [KERNEL_MANIFEST_PATH]),
      },
      // What the generator reads (pinned against it by tests/merge-train-manifest-conflict.test.ts; not imported:
      // gen-kernel-manifest.ts loads the TypeScript compiler): listServerFiles walks src/server, and
      // loadRepoMoveLedger reads the path-move ledger plus its drop-in directory.
      inputs: ['src/server', 'scripts/path-moves.json', 'scripts/path-moves.d'],
      trainScope: {
        kind: 'kernel-manifest-members',
        roots: [
          'src/server/kernel',
          'src/server/proof-kernel',
          'scripts/gen-kernel-manifest.ts',
          'scripts/kernel-manifest-membership.ts',
          'scripts/lib/kernel-manifest-callgraph.ts',
          'scripts/lib/path-aliases.ts',
          'scripts/path-moves.json',
          'scripts/path-moves.d',
        ],
      },
      fence: 'none',
      cleanMerge: 'probe',
    },
    check: {
      envKey: 'KOVO_MANIFEST_CHECK_CMD',
      argv: [...NODE, 'scripts/gen-kernel-manifest.ts', '--check'],
      host: rowHost('gen-kernel-manifest'),
    },
  },
  {
    // Shrink-only list: --write-pending only prunes entries, so ours + prune drops what theirs migrated.
    path: 'scripts/evidence-view-pending.json',
    resolution: {
      kind: 'regen',
      baseReset: 'none',
      regen: {
        envKey: 'KOVO_MANIFEST_PENDING_REGEN_CMD',
        argv: [...NODE, 'scripts/check-kernel-evidence-firewall.ts', '--write-pending'],
        host: rowHost('evidence-view-pending', ['scripts/evidence-view-pending.json']),
      },
      inputs: [],
      trainScope: { kind: 'inputs' },
      fence: 'none',
      cleanMerge: 'probe',
    },
    check: {
      envKey: 'KOVO_MANIFEST_PENDING_CHECK_CMD',
      argv: [...NODE, 'scripts/check-kernel-evidence-firewall.ts'],
      host: rowHost('evidence-view-pending'),
    },
  },
  {
    // Shrink-only count map: --write-pending only lowers / removes counts, so ours + prune drops what theirs fixed.
    path: 'scripts/lossless-binding-pending.json',
    resolution: {
      kind: 'regen',
      baseReset: 'none',
      regen: {
        envKey: 'KOVO_MANIFEST_LOSSLESS_REGEN_CMD',
        argv: [...NODE, 'scripts/check-lossless-binding-firewall.ts', '--write-pending'],
        host: rowHost('lossless-binding-pending', ['scripts/lossless-binding-pending.json']),
      },
      inputs: [],
      trainScope: { kind: 'inputs' },
      fence: 'none',
      cleanMerge: 'probe',
    },
    check: {
      envKey: 'KOVO_MANIFEST_LOSSLESS_CHECK_CMD',
      argv: [...NODE, 'scripts/check-lossless-binding-firewall.ts'],
      host: rowHost('lossless-binding-pending'),
    },
  },
  {
    // Shrink-only membership list: --write-pending only removes migrated / deleted entries, then re-checks. Its
    // inputs are the guard's SCAN_DIRS: a branch that migrates a kernel file but never edits the list (main's copy
    // still names it) is pruned at enqueue too, not bounced by the gate.
    path: OBLIGATION_IR_PENDING_PATH,
    resolution: {
      kind: 'regen',
      baseReset: 'none',
      regen: {
        envKey: 'KOVO_MANIFEST_OBLIGATION_IR_REGEN_CMD',
        argv: [...NODE, 'scripts/check-kernel-obligation-ir.ts', '--write-pending'],
        host: rowHost('obligation-ir-pending', [OBLIGATION_IR_PENDING_PATH]),
      },
      inputs: ['src/server/kernel/oracles', 'src/server/kernel/invariants'],
      trainScope: { kind: 'inputs' },
      fence: 'none',
      cleanMerge: 'probe',
    },
    check: {
      envKey: 'KOVO_MANIFEST_OBLIGATION_IR_CHECK_CMD',
      argv: [...NODE, 'scripts/check-kernel-obligation-ir.ts'],
      host: rowHost('obligation-ir-pending'),
    },
  },
  {
    // Hand-written reasons, no generator: structural merge; a divergent scalar stays a conflict.
    path: 'scripts/evidence-binding-baseline.json',
    resolution: { kind: 'three-way', baseReset: 'none' },
    check: {
      envKey: 'KOVO_MANIFEST_BINDING_CHECK_CMD',
      argv: [...NODE_TEST, 'tests/kernel-evidence-binding-coverage.test.ts'],
      host: rowHost('evidence-binding-coverage'),
    },
  },
  {
    path: 'scripts/kernel-seq-window-baseline.json',
    resolution: { kind: 'three-way', baseReset: 'none' },
    check: {
      envKey: 'KOVO_MANIFEST_SEQ_WINDOW_CHECK_CMD',
      argv: [...NODE_TEST, 'tests/kernel-seq-window-guard.test.ts'],
      host: rowHost('kernel-seq-window'),
    },
  },
  {
    // Append-only ratchet with a removal-only generator: a conflict keeps the union of both sides' entries (a
    // sibling's ticketed add is never dropped, a pruned entry stays pruned), then `--write-baseline` (never
    // `--allow-add-with-ticket`) prunes what the merged tree resolved. Its inputs are check-unwired.ts's scan dirs.
    path: UNWIRED_BASELINE_PATH,
    resolution: {
      kind: 'union-regen',
      baseReset: 'shrink-only-ratchet',
      regen: {
        envKey: 'KOVO_MANIFEST_UNWIRED_REGEN_CMD',
        argv: [...NODE, 'scripts/check-unwired.ts', '--write-baseline'],
        host: rowHost('unwired-baseline', [UNWIRED_BASELINE_PATH]),
      },
      inputs: ['src', 'scripts', 'worker', 'tests'],
      trainScope: { kind: 'inputs' },
      fence: 'shrink-only',
      cleanMerge: 'skip',
    },
    check: {
      envKey: 'KOVO_MANIFEST_UNWIRED_CHECK_CMD',
      argv: [...NODE, 'scripts/check-unwired.ts'],
      host: rowHost('unwired-baseline'),
    },
  },
  {
    // Advisory shard weights, never reviewed facts (fast-test-timings-refresh.mts is their one writer): a per-key
    // merge that never conflicts (`mergeTimingsSides`); never rebuilt per batch, so a test-adding batch leaves it
    // untouched; the seed's own schema test is the check.
    path: TIMINGS_SEED_REL,
    resolution: { kind: 'timings-union', baseReset: 'none' },
    check: {
      envKey: 'KOVO_MANIFEST_TIMINGS_CHECK_CMD',
      argv: [...NODE_TEST, 'tests/fast-test-timings-coverage.test.ts'],
      host: rowHost('fast-test-timings'),
    },
  },
  {
    // Every branch that adds a true-positive fixture records its dropped cells here, so two of them always conflict.
    // Main's copy plus `--update-baseline` records the merged tree's new fixtures; it refuses to record a cell main
    // has as surviving that now drops, so a kernel regression stays a conflict. A conflict only: a clean merge with
    // unrecorded cells passes the fuzzer's own check.
    path: TP_INVARIANCE_BASELINE_PATH,
    resolution: {
      kind: 'regen',
      baseReset: 'none',
      regen: {
        envKey: 'KOVO_MANIFEST_TP_INVARIANCE_REGEN_CMD',
        argv: [...NODE, 'scripts/kernel-tp-invariance-fuzzer.mts', '--update-baseline'],
        host: rowHost('tp-invariance-baseline', [TP_INVARIANCE_BASELINE_PATH]),
      },
      inputs: [],
      trainScope: { kind: 'inputs' },
      fence: 'none',
      cleanMerge: 'skip',
    },
    check: {
      envKey: 'KOVO_MANIFEST_TP_INVARIANCE_CHECK_CMD',
      argv: [...NODE, 'scripts/kernel-tp-invariance-fuzzer.mts'],
      host: rowHost('tp-invariance-baseline'),
    },
  },
  ...ZERO_CONTENTION_KINDS.flatMap(zeroContentionKindRows),
])

/**
 * Generated files that nothing reads or writes any more, but that open branches may still edit. A conflict on one takes
 * main's side (merge-train-retired-paths.mts): its copy while main still has the file, else the deletion. Drop an entry
 * once the file is deleted and no open branch predates its deletion.
 *   - `scripts/bl-heuristic-baseline.json`: check-bl-heuristic-ratchet.mts scans its base tree instead. The file is
 *     deleted; the entry stays for open branches that forked before the deletion.
 */
export const RETIRED_GENERATED_PATHS: ReadonlySet<string> = new Set([
  'scripts/bl-heuristic-baseline.json',
])
