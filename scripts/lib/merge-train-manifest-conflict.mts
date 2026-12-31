#!/usr/bin/env node
/**
 * Generated-JSON merge conflicts: the ONE resolution path shared by merge-batch.mjs (preflight worktree merge +
 * buildTip merge-tree tips) and merge-stream.sh (train build_train_tip + single-branch merge).
 *
 * Concurrent kernel streams each rewrite the same generated ratchet / manifest JSONs, so they conflict there even
 * when their sources merge cleanly. When EVERY conflicted path is in GENERATED_JSON_REGISTRY, each conflicted file
 * is resolved by its row (merge-train-regen-registry.mts; regen rows: take ours, run the merged tree's generator;
 * three-way rows: structural `mergeJsonByStrategy` from merge-driver-generated-json.mts, where a divergent scalar
 * stays a conflict; union-regen rows: that structural merge, then the generator prunes the union; the fast-test
 * timing seed: per-key union, a divergent weight takes the max), staged, and the merge commit completes on top of
 * `base` (reviewed history is never rebased). Then every conflicted file's own freshness check AND the trusted
 * `check-kernel-review.ts --root <wt> --base <base>` must exit 0. Any path outside the registry, tool exit, merge
 * conflict, spawn error or timeout fails closed (a `plans/*.md` ledger resolves when every hunk is append-only on both
 * sides: merge-train-plans-append.mts; a retired generated file takes main's side: merge-train-retired-paths.mts): the
 * worktree is reset to `base` and the caller keeps its conflict
 * status (CONFLICT_DEFERRED / TRAIN_CONFLICT / CONFLICT). The failure is typed (merge-infra-verdict `FaultOutcome`):
 * a tool that ran and exited non-zero or a refused merge is a `violation`; an unplaced offload, spawn error,
 * timeout, kill or worktree setup failure is an `infra_fault` the caller retries (never a conflict verdict). The
 * normal R3-05 range review still runs afterwards in the callers. Every resolution prints `MANIFEST_AUTO_REGEN
 * <branch> <sha> resolved=<files>` on stderr (merge log / train summary). A shrink-only ratchet row's regen output
 * that adds a key or raises a count over the pre-regen copy or `base`'s copy (ratchet-regen-fence.mts) rejects the merge and
 * appends a `ratchet-growth` record to the `--status` ledger.
 *
 * Clean merges (`regenStaleMergeDetached`, merge-batch buildTip's compose step): two sides that each kept a regen
 * row fresh can still merge into a stale row (both changed its sources since the merge-base). For every such tracked
 * `cleanMerge: 'probe'` regen row the merged tree's check runs; failing rows are regenerated through the SAME
 * completion steps (regen, stage, commit, re-check, review) into the merge commit and logged `MANIFEST_AUTO_REGEN`.
 * A row regen cannot fix is `unrepaired`: the caller keeps the plain merge, so the gate fails on the real error.
 *
 * Tool commands are argv arrays; tests inject stubs via the registry's KOVO_MANIFEST_*_CMD variables (JSON string
 * arrays; a malformed value fails closed). The review command gets `--root <wt> --base <base>`.
 * Every row's generator and check (each loads the TypeScript compiler) runs through post-job-remote-offload.mts: on
 * a pool remote when this host's `local` node is disabled for heavy compute (the regenerated file copied back into
 * the merge worktree; a `pool_saturated` pick waits (post-job-capacity-wait.mts); no remote = fail closed), else
 * serialized under the row's host-wide post-job lock. Only the trusted kernel review runs inline here. Both block this
 * process: the consumer runs its preflight and compose steps in a child (merge-train-compose-child.mts).
 *
 * CLI (merge-stream.sh; a merge of <branch> onto <base> is in progress and conflicted in <wt>):
 *   node scripts/lib/merge-train-manifest-conflict.mts --worktree <wt> --base <sha> --branch <name> --deps-source <repo>
 *   exit 0 + merge sha on stdout when resolved; exit 1 (worktree reset to <base>) otherwise.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { identityEnv } from './merge-batch-landing.mts'
import { withTempWorktree } from './merge-infra-temp-worktree.mts'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { blobAt, gitOut, gitStepFault, trainGit } from './merge-infra-git.mts'
import { mergeJsonByStrategy } from './merge-driver-generated-json.mts'
import {
  type ChildExit,
  closeExit,
  exitStatus,
  type FaultOutcome,
  faultOutcome,
  foldInfraVerdict,
  gateExits,
  gateVerdict,
  INFRA_FAULT_EXIT,
  shellExit,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import {
  GENERATED_JSON_REGISTRY,
  RETIRED_GENERATED_PATHS,
  type RegistryRow,
  type Resolution,
  type RowTool,
  type ToolHost,
  type ToolSpec,
} from './merge-train-regen-registry.mts'
import { attestRowTool, rowToolBasePins } from './merge-train-row-tool-exit.mts'
import { isPlansLedgerPath, resolvePlansAppend } from './merge-train-plans-append.mts'
import { resolveRetiredPaths } from './merge-train-retired-paths.mts'
import {
  beyondRegistryReason,
  regenRejectedLine,
  resolveStepName,
} from './merge-conflict-message.mts'
import { thrownMergeFail } from './merge-train-thrown-fail.mts'
import { resolveTimingsSeed, stageText } from './merge-train-conflict-stages.mts'
import { ratchetRegenVerdict, recordRatchetGrowth } from './ratchet-regen-fence.mts'
import { trainTriggerRows } from './merge-train-regen-scope.mts'
import { offloadWithCapacityWait } from './post-job-capacity-wait.mts'
import { wallClock } from './post-job-placement.mts'
import {
  runOffloadedPostJobCommand,
  type SchedulerSpawn,
  spawnPoolScheduler,
  type UnplacedCause,
} from './post-job-remote-offload.mts'
import {
  CHECK_KERNEL_REVIEW_SCRIPT,
  KERNEL_REVIEW_CHILD_TIMEOUT_MS,
} from './merge-train-kernel-review.mts'

export { KERNEL_MANIFEST_PATH } from './merge-train-regen-registry.mts'

type Env = Record<string, string | undefined>
const REGISTRY_PATHS = new Set(GENERATED_JSON_REGISTRY.map(r => r.path))

/**
 * Why a resolution step stopped (merge-infra-verdict FaultOutcome): `violation` = a step ran and named a verdict (a tool
 * exited non-zero, a structural merge refused, git refused the merge); `infra_fault` = a tool never named one (unplaced
 * offload, spawn error, timeout, kill, INFRA_FAULT_EXIT; `gateVerdict`) or the worktree could not be set up. Callers
 * retry an infra fault and only settle a `violation` as the conflict verdict.
 */
type MergeFail = FaultOutcome

/** `reason`: the failure text; `outcome`: whether it is the conflict verdict or an infra fault to retry. */
export type ManifestRegenOutcome =
  | { readonly ok: true; readonly sha: string }
  | { readonly ok: false; readonly reason: string; readonly outcome: MergeFail }

/** A step's failure text ('' = pass) as a `violation` (null = pass). */
const rejected = (note: string): MergeFail | null => (note ? { kind: 'violation', note } : null)

const failText = (f: MergeFail): string => (f.kind === 'violation' ? f.note : f.detail)

/** `f` with its text prefixed by the step `name` (kind and fault kept). */
const prefixed = (f: MergeFail, name: string): MergeFail =>
  f.kind === 'violation'
    ? { kind: 'violation', note: `${name}: ${f.note}` }
    : faultOutcome(f.fault, `${name}: ${f.detail}`)

function toolCmd(env: Env, spec: ToolSpec): readonly string[] {
  const raw = env[spec.envKey]
  if (raw === undefined || raw === '') return spec.argv
  const v: unknown = JSON.parse(raw)
  if (!Array.isArray(v) || v.length === 0 || !v.every(x => typeof x === 'string')) {
    throw new Error(`${spec.envKey} must be a non-empty JSON array of strings`)
  }
  return v as string[]
}

/** The review runs this checkout's trusted copy, never the merged tree's. */
function reviewCmd(env: Env): readonly string[] {
  return toolCmd(env, {
    envKey: 'KOVO_MANIFEST_REVIEW_CMD',
    argv: [process.execPath, '--experimental-strip-types', CHECK_KERNEL_REVIEW_SCRIPT],
  })
}

export type GeneratedJsonRegen = {
  readonly path: string
  readonly argv: readonly string[]
  /** Where the generator runs (`runGeneratedJsonRegen`): kept so no caller can run it inline on this host. */
  readonly host: ToolHost
  /** Directories whose change from main also triggers the regen (the row's own path always does). */
  readonly inputs: readonly string[]
  /** `shrink-only`: the caller judges the output with ratchet-regen-fence.mts `ratchetRegenVerdict` before using it. */
  readonly fence: 'shrink-only' | 'none'
  /** The row's own check (argv, env override applied): judges a fenced shrink-only subset before the reset keeps it. */
  readonly check: { readonly argv: readonly string[]; readonly host: ToolHost }
}

type RegenResolution = Extract<Resolution, { readonly kind: 'regen' | 'union-regen' }>
const regenOf = (r: RegistryRow): RegenResolution | null =>
  r.resolution.kind === 'regen' || r.resolution.kind === 'union-regen' ? r.resolution : null

/** The registry's regen rows (generator argv, env overrides applied): the train rebuilds them on the composed tip. */
export function generatedJsonRegenCommands(env: Env): readonly GeneratedJsonRegen[] {
  return GENERATED_JSON_REGISTRY.flatMap(r => {
    const res = regenOf(r)
    if (res === null) return []
    const { regen, inputs, fence } = res
    const check = { argv: toolCmd(env, r.check), host: r.check.host }
    return [{ path: r.path, argv: toolCmd(env, regen), host: regen.host, inputs, fence, check }]
  })
}

/** True when a changed path makes `row` stale: the row's own file, an input file, or a file under an input dir. */
export function regenTriggeredBy(
  row: Pick<GeneratedJsonRegen, 'path' | 'inputs'>,
  changed: string,
): boolean {
  return (
    changed === row.path ||
    row.inputs.some(input => changed === input || changed.startsWith(`${input}/`))
  )
}

/**
 * The regen rows whose file `rev` tracks as a blob. A row the tree never tracks (a fixture whose `scripts/` is a
 * symlink to another checkout) has nothing to refresh: its generator would only write an untracked file, or write
 * through the symlink into the other checkout. Throws (callers fail closed) when git cannot list the tree.
 */
export function trackedRegenRows<R extends { readonly path: string }>(
  repo: string,
  rev: string,
  rows: readonly R[],
  env: Env = process.env,
): readonly R[] {
  const args = ['ls-tree', '-r', '-z', '--name-only', rev, '--', ...rows.map(x => x.path)]
  const tracked = new Set(gitOut(repo, args, env).split('\0'))
  return rows.filter(x => tracked.has(x.path))
}

/**
 * Non-empty and every path is a registry row, a retired generated file (main's side wins) or a `plans/*.md` ledger (its
 * hunks must be append-only to resolve).
 */
export function isGeneratedJsonOnlyConflict(paths: readonly string[]): boolean {
  const resolvable = (p: string) =>
    REGISTRY_PATHS.has(p) || RETIRED_GENERATED_PATHS.has(p) || isPlansLedgerPath(p)
  return paths.length > 0 && paths.every(resolvable)
}

const lines = (s: string) => s.split('\n').filter(Boolean)

/** Conflicted paths of an in-progress worktree merge. */
export function worktreeConflictPaths(worktree: string): readonly string[] {
  return lines(gitOut(worktree, ['diff', '--name-only', '--diff-filter=U'], process.env))
}

/** One tool run: how it ended (merge-infra-verdict ChildExit), its failure text ('' = pass) and all it printed. */
function spawnTool(cmd: readonly string[], extra: readonly string[], cwd: string, env: Env) {
  const r = spawnSync(cmd[0]!, [...cmd.slice(1), ...extra], {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(env),
    timeout: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    maxBuffer: 64 << 20,
  })
  const output = `${r.stderr ?? ''}${r.stdout ?? ''}`
  if (r.error) {
    const message = r.error.message
    const timedOut = (r.error as NodeJS.ErrnoException).code === 'ETIMEDOUT' ? message : ''
    const exit: ChildExit = timedOut
      ? closeExit(r.status, r.signal, timedOut)
      : { kind: 'spawn_error', message }
    return { exit, output, detail: `${cmd.join(' ')}: ${message}` }
  }
  const exit = closeExit(r.status, r.signal, '')
  const detail = exitText(cmd, r.status ?? r.signal, r.stdout || '', r.stderr || '')
  return { exit, output, detail }
}

/** A local tool run (the trusted kernel review) as a MergeFail (null = passed). */
function runTool(
  cmd: readonly string[],
  extra: readonly string[],
  cwd: string,
  env: Env,
): MergeFail | null {
  const r = spawnTool(cmd, extra, cwd, env)
  return toolFail(r.detail ? { kind: 'failed', ...r, node: null } : { kind: 'passed', node: null })
}

/** The last lines of `text`, one line (` | `-joined) so a ledger line keeps them. */
const tailOf = (text: string) =>
  text
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
    .slice(-3)
    .join(' | ')

/** A failed tool's one-line text: its stderr tail (the cause a check reports), and its stdout tail when it has one. */
function exitText(cmd: readonly string[], code: unknown, stdout: string, stderr: string): string {
  if (code === 0) return ''
  const err = tailOf(stderr)
  const out = tailOf(stdout)
  const tail = [err && `stderr: ${err}`, out && `stdout: ${out}`].filter(Boolean).join('; ')
  return `${cmd.join(' ')} exited ${code ?? 'signal'}: ${tail || '(no output)'}`
}

/**
 * A row tool's outcome: `unplaced` (local disabled and no remote took it; nothing ran on this host) stays distinct
 * from a tool that ran and `failed`, so a caller can retry placement instead of reading it as a verdict. `exit` is
 * how the failed run ended (offloaded: the tool's attested rc, never remote-exec's transport status; see
 * merge-train-row-tool-exit.mts): callers classify it with merge-infra-verdict
 * `childVerdict`, so a spawn error, timeout or kill is never read as the tool's verdict.
 */
export type RowToolOutcome =
  /** `node`: the pool node it ran on; null: this host. */
  | { readonly kind: 'passed'; readonly node: string | null }
  | {
      readonly kind: 'failed'
      readonly detail: string
      readonly exit: ChildExit
      readonly node: string | null
      /** All it printed, of which `detail` holds the last lines. */
      readonly output: string
    }
  | {
      readonly kind: 'unplaced'
      readonly detail: string
      readonly cause: UnplacedCause
      /** The pool node that took it and became unreachable; null: none ever took it. */
      readonly lostNode: string | null
    }

/**
 * When the wait for a row tool ends (epoch seconds), in the tool's environment. A tool that must leave nothing running
 * ends itself before it: the end of the wait stops the transport, not what runs on the node.
 */
export const ROW_TOOL_DEADLINE_ENV = 'KOVO_ROW_TOOL_DEADLINE_EPOCH_SEC'
const rowToolDeadline = () =>
  String(Math.floor((Date.now() + KERNEL_REVIEW_CHILD_TIMEOUT_MS) / 1000))

/**
 * The pool transport whose pick skips `node` as well: `pick` keeps its last `--exclude-node`, and the `local` it drops is
 * not in the registry whenever a tool goes to the pool at all (`isLocalNodeDisabled`).
 */
const schedulerAvoiding =
  (node: string): SchedulerSpawn =>
  (args, opts) =>
    spawnPoolScheduler(args[0] === 'pick' ? [...args, '--exclude-node', node] : args, opts)

/**
 * Run `argv` (env override applied) via post-job-remote-offload.mts on `host`'s terms; a capacity miss waits. `avoid`: a
 * pool node an earlier run of the same tool ended on. `jobId`: the job the tool is part of, when its caller has an id for it.
 */
function runOnRowHost(
  argv: readonly string[],
  host: ToolHost,
  wt: string,
  env: Env,
  say: (line: string) => void,
  avoid: string | null = null,
  jobId?: string,
): RowToolOutcome {
  // The remote route reads the caller's base (resolved here), never the snapshot the job script pins; a local run
  // reads `env` itself.
  const base = rowToolBasePins(wt, env)
  // Each attempt has a wait of its own, and so a deadline of its own.
  const attested = () => {
    const deadline = `${ROW_TOOL_DEADLINE_ENV}=${rowToolDeadline()}`
    return attestRowTool(
      argv,
      base.kind === 'pinned' ? { ...base, prefix: [...base.prefix, deadline] } : base,
    )
  }
  let tool = attested()
  const { label, jobKind } = host
  const run = { label, jobKind, cwd: wt, env, timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS, say }
  const out = offloadWithCapacityWait({ ...run, clock: wallClock }, wait => {
    tool = attested()
    return runOffloadedPostJobCommand({
      ...run,
      wait,
      ...(jobId === undefined ? {} : { jobId }),
      argv: tool.argv,
      writes: host.writes,
      requiredCap: host.requiredCap,
      ...(host.cost === null ? {} : { cost: host.cost }),
      runLocal: (_attested, cwd) => {
        // the raw tool: spawnSync observes its exit directly
        const r = spawnTool(argv, [], cwd, { ...env, [ROW_TOOL_DEADLINE_ENV]: rowToolDeadline() })
        return { status: r.detail ? exitStatus(r.exit) : 0, stdout: r.output, stderr: r.detail }
      },
      scheduler: avoid === null ? spawnPoolScheduler : schedulerAvoiding(avoid),
    })
  })
  const failed = (
    detail: string,
    exit: () => ChildExit,
    output: string,
    node: string | null = null,
  ): RowToolOutcome =>
    detail ? { kind: 'failed', detail, exit: exit(), node, output } : { kind: 'passed', node }
  switch (out.where) {
    case 'unplaced':
      return {
        kind: 'unplaced',
        detail: `${argv.join(' ')}: not offloaded (${out.reason})`,
        cause: out.cause,
        lostNode: out.lostNode,
      }
    case 'local':
      // spawnTool's own failure text ('' = pass) and output; status = exitStatus of its observed ChildExit
      return failed(
        out.result.stderr,
        () =>
          out.result.status === null ? closeExit(null, null, '') : shellExit(out.result.status),
        out.result.stdout,
      )
    case 'remote': {
      // remote-exec --json: the job's stdout + stderr arrive on stderr; its stdout is the transport's result JSON.
      const { status, stderr } = out.result
      const output = tool.toolStderr(stderr)
      const text = exitText(argv, status, '', output)
      const exit = () => {
        const end = tool.remoteExit(stderr)
        // No status: the wait here ended the transport (its time ran out, a kill), so the node gave no exit 75.
        return status === null && exitStatus(end) === INFRA_FAULT_EXIT
          ? closeExit(null, null, '')
          : end
      }
      return failed(text, exit, output, out.node)
    }
    default: {
      const never: never = out
      return {
        kind: 'failed',
        detail: `unknown offload outcome ${JSON.stringify(never)}`,
        exit: { kind: 'spawn_error', message: 'unknown offload outcome' },
        node: null,
        output: '',
      }
    }
  }
}

/** One regen row's generator on `wt` (merge-train-generated-reset.mts): the post-job routing, never inline. */
export function runGeneratedJsonRegen(
  row: GeneratedJsonRegen,
  wt: string,
  env: Env,
  say: (line: string) => void,
): RowToolOutcome {
  return runOnRowHost(row.argv, row.host, wt, env, say)
}

/** One regen row's own check on `wt` (merge-train-generated-reset.mts subset fence): the same routing as the regen. */
export function runGeneratedJsonCheck(
  row: GeneratedJsonRegen,
  wt: string,
  env: Env,
  say: (line: string) => void,
): RowToolOutcome {
  return runOnRowHost(row.check.argv, row.check.host, wt, env, say)
}

const stderrSay = (line: string) => void process.stderr.write(`${line}\n`)

/**
 * A registry row's regen / check tool on its post-job host: the typed outcome, never flattened to text. `avoid`: the pool
 * node a first run of it ended on; `say` gets the routing lines; `jobId`: `runOnRowHost`.
 */
export function runRowTool(
  tool: RowTool,
  wt: string,
  env: Env,
  avoid: string | null = null,
  say: (line: string) => void = stderrSay,
  jobId?: string,
): RowToolOutcome {
  return runOnRowHost(toolCmd(env, tool), tool.host, wt, env, say, avoid, jobId)
}

/**
 * A tool outcome -> MergeFail (null = passed). Only a run that exited by itself with a non-fault status is the tool's
 * verdict (`violation`); unplaced, spawn error, timeout, kill and INFRA_FAULT_EXIT are `infra_fault` (gateVerdict).
 */
export function toolFail(out: RowToolOutcome): MergeFail | null {
  switch (out.kind) {
    case 'passed':
      return null
    case 'unplaced':
      return faultOutcome('setup', out.detail)
    case 'failed':
      return foldInfraVerdict(
        // A row tool (generator / check / `node --test`) names a failure only with exit 1; 2 (usage / setup) names none.
        gateVerdict(
          exitStatus(out.exit),
          'row tool',
          verdictExitsReading([1], () => out.detail),
        ),
        {
          conclusive: (note): MergeFail => ({ kind: 'violation', note }),
          inconclusive: (fault, detail) => faultOutcome(fault, `${detail}: ${out.detail}`),
        },
      )
    default: {
      const never: never = out
      return faultOutcome('no_verdict', `unknown ${JSON.stringify(never)}`)
    }
  }
}

/**
 * Run a regen row's generator on the copy in `c.wt`; a `shrink-only` row's output must not exceed (per key) the copy
 * the generator started from nor `c.base`'s copy (ratchet-regen-fence.mts `ratchetRegenVerdict`), else the regen is
 * rejected and ledgered.
 */
function runFencedRegen(row: RegistryRow, res: RegenResolution, c: MergeCtx): MergeFail | null {
  const file = join(c.wt, row.path)
  const pre = res.fence === 'shrink-only' ? readFileSync(file, 'utf8') : ''
  const err = toolFail(runRowTool(res.regen, c.wt, c.env))
  if (err || res.fence === 'none') return err
  const v = ratchetRegenVerdict(
    readFileSync(file, 'utf8'),
    pre,
    blobAt(c.wt, c.base, row.path, c.env),
  )
  if (v.kind === 'shrink-only') return null
  const rec = { where: 'merge-train', branch: c.branch, file: row.path, growth: v.growth } as const
  return rejected(recordRatchetGrowth(c.env, rec, stderrSay))
}

const unmerged = (wt: string, path: string, env: Env) =>
  gitOut(wt, ['ls-files', '-u', '--', path], env) !== ''

function threeWay(row: RegistryRow, wt: string, env: Env): string {
  const [base, ours, theirs] = ([1, 2, 3] as const).map(n => stageText(wt, n, row.path, env))
  const m = mergeJsonByStrategy(base!, ours!, theirs!, 'append-only')
  if (!m.ok) return `${row.path}: ${m.reason}`
  writeFileSync(join(wt, row.path), m.text)
  return ''
}

/** Resolve one row in `c.wt`: a conflicted file by its resolution; a clean-merge stale regen row by its generator. */
function resolveRow(row: RegistryRow, c: MergeCtx): MergeFail | null {
  const { wt, env } = c
  const res = row.resolution
  switch (res.kind) {
    case 'regen': {
      const ours = trainGit(wt, ['checkout', '--ours', '--', row.path], env)
      return gitStepFault(ours, `${row.path}: checkout --ours`) ?? runFencedRegen(row, res, c)
    }
    case 'union-regen': {
      const err = unmerged(wt, row.path, env) ? threeWay(row, wt, env) : ''
      return rejected(err) ?? runFencedRegen(row, res, c)
    }
    case 'three-way':
      return rejected(threeWay(row, wt, env))
    case 'timings-union':
      return rejected(resolveTimingsSeed(row.path, wt, env))
    default: {
      const never: never = res
      return rejected(`unknown resolution ${JSON.stringify(never)}`)
    }
  }
}

type MergeCtx = {
  readonly wt: string
  readonly base: string
  readonly branch: string
  /** Did git conflict, or is this a clean merge's freshness regen (`regenStaleMergeDetached`)? */
  readonly merge: 'conflicted' | 'clean'
  readonly env: Env
}

type RegenFailed = Extract<ManifestRegenOutcome, { readonly ok: false }>

/** Abort the merge, reset the worktree to `base`, print the REJECTED line (an infra fault appends its fault kind). */
function rejectMerge(c: MergeCtx, fail: MergeFail | string): RegenFailed {
  const f: MergeFail = typeof fail === 'string' ? { kind: 'violation', note: fail } : fail
  trainGit(c.wt, ['merge', '--abort'], c.env) // best-effort cleanup: the verdict is already `fail`
  trainGit(c.wt, ['reset', '--hard', '-q', c.base], c.env)
  const reason = failText(f)
  const fault = f.kind === 'infra_fault' ? f.fault : null
  process.stderr.write(
    `${regenRejectedLine({ branch: c.branch, reason, merge: c.merge, fault })}\n`,
  )
  return { ok: false, reason, outcome: f }
}

/**
 * The ONE completion of an in-progress merge in `c.wt` (HEAD = `c.base`, deps linked): resolve `resolveRows`,
 * stage them, commit the merge, run each `checkRows` row's check and the trusted kernel review. Fail closed: any step
 * failure rejects (worktree reset to `c.base`); success prints `MANIFEST_AUTO_REGEN`.
 */
function completeMerge(
  c: MergeCtx,
  resolveRows: readonly RegistryRow[],
  checkRows: readonly RegistryRow[],
): ManifestRegenOutcome {
  const { wt, env } = c
  try {
    const review = reviewCmd(env)
    for (const r of checkRows) toolCmd(env, r.check) // a malformed override fails before any step runs
    const checks = checkRows.map(r => [r.path, r.check] as const)
    const steps: Array<readonly [string, () => MergeFail | null]> = [
      ...resolveRows.map(r => [resolveStepName(r.path), () => resolveRow(r, c)] as const),
      [
        'stage',
        () =>
          gitStepFault(
            trainGit(wt, ['add', '--', ...resolveRows.map(r => r.path)], env),
            'git add',
          ),
      ],
      [
        'unmerged',
        () =>
          rejected(
            worktreeConflictPaths(wt).length ? 'unmerged paths remain after resolution' : '',
          ),
      ],
      [
        'commit',
        () => gitStepFault(trainGit(wt, ['commit', '--no-edit', '-q'], env), 'git commit'),
      ],
      ...checks.map(
        ([path, tool]) => [`check ${path}`, () => toolFail(runRowTool(tool, wt, env))] as const,
      ),
      [
        'review',
        // Same R3-05 check as the merge gate (merge-train-kernel-review.mts).
        () => runTool(review, ['--root', wt, '--base', c.base], wt, env),
      ],
    ]
    for (const [name, step] of steps) {
      const err = step()
      if (err) return rejectMerge(c, prefixed(err, name))
    }
    const sha = gitOut(wt, ['rev-parse', 'HEAD'], env).trim()
    const resolved = resolveRows.map(r => r.path)
    process.stderr.write(`MANIFEST_AUTO_REGEN ${c.branch} ${sha} resolved=${resolved.join(',')}\n`)
    return { ok: true, sha }
  } catch (err) {
    return rejectMerge(c, thrownMergeFail(err)) // only a MergeContentConflict is a violation
  }
}

/**
 * Resolve the in-progress, conflicted merge in `worktree` (HEAD = `base`) when only registry files conflict.
 * Fail closed: any failure resets the worktree to `base`.
 */
export function resolveManifestConflict(opts: {
  readonly worktree: string
  readonly base: string
  readonly branch: string
  readonly depsSource: string
  readonly env: Env
}): ManifestRegenOutcome {
  const c: MergeCtx = {
    wt: opts.worktree,
    base: opts.base,
    branch: opts.branch,
    merge: 'conflicted',
    env: opts.env,
  }
  try {
    const conflicted = worktreeConflictPaths(c.wt)
    // A failed merge with nothing unmerged (e.g. a resolution auto-staged behind the resolver's back) is never
    // "resolved": reject with an explicit reason rather than an empty conflict list.
    if (conflicted.length === 0) return rejectMerge(c, 'merge failed without unmerged paths')
    if (!isGeneratedJsonOnlyConflict(conflicted))
      return rejectMerge(c, beyondRegistryReason(conflicted))
    const ledgers = resolvePlansAppend(c.wt, conflicted.filter(isPlansLedgerPath), c.env)
    if (ledgers) return rejectMerge(c, ledgers)
    const gone = conflicted.filter(p => RETIRED_GENERATED_PATHS.has(p))
    const retired = resolveRetiredPaths(c.wt, gone, c.env)
    if (retired) return rejectMerge(c, retired)
    const rows = GENERATED_JSON_REGISTRY.filter(r => conflicted.includes(r.path))
    linkWorktreeDeps(opts.depsSource, c.wt)
    return completeMerge(c, rows, rows)
  } catch (err) {
    return rejectMerge(c, thrownMergeFail(err)) // only a MergeContentConflict is a violation
  }
}

type DetachedMerge = {
  readonly repo: string
  readonly head: string
  readonly branch: { readonly name: string; readonly sha: string }
  readonly message: string
  readonly env: Env
}

/**
 * Run `run` in a self-cleaning temporary detached worktree of `rev` (merge-infra-temp-worktree.mts). Shared
 * by the merge resolvers here and merge-train-generated-reset.mts (the composed tip's final normalization).
 */
export function withDetachedWorktree<T>(
  repo: string,
  rev: string,
  env: Env,
  run: (wt: string) => T,
  addFailed: (err: string) => T,
): T {
  return withTempWorktree(repo, rev, { prefix: 'kovo-merge-manifest-', env }, run, addFailed)
}

/** Merge `branch` onto `head` (no commit) in a temporary detached worktree (`withDetachedWorktree`). */
function withDetachedMerge<T>(
  { repo, head, branch, message, env }: DetachedMerge,
  run: (wt: string, merged: boolean) => T,
  addFailed: (err: string) => T,
): T {
  return withDetachedWorktree(
    repo,
    head,
    env,
    wt => {
      // git merge: 0 merged, 1 conflicted (its documented verdicts); any other end is a fault, never a conflict
      const m = trainGit(
        wt,
        ['merge', '--no-commit', '--no-ff', '-q', '-m', message, branch.sha],
        env,
      )
      if (m.kind === 'fault' || m.code > 1)
        return addFailed(gitStepFault(m, `git merge ${branch.name}`)?.detail ?? '')
      return run(wt, m.code === 0)
    },
    addFailed,
  )
}

/**
 * Worktree-less callers (merge-batch buildTip): merge `branch` onto `head` in a temporary detached worktree, resolve,
 * and drop the worktree. Returns the merge commit sha.
 */
export function resolveManifestConflictDetached(opts: DetachedMerge): ManifestRegenOutcome {
  return withDetachedMerge(
    opts,
    (wt, merged) =>
      merged
        ? // merge-tree disagreed with the worktree merge: no verdict on the branch, fail closed as a fault
          noVerdict('no_verdict', 'merge unexpectedly clean in worktree')
        : resolveManifestConflict({
            worktree: wt,
            base: opts.head,
            branch: opts.branch.name,
            depsSource: opts.repo,
            env: opts.env,
          }),
    reason => noVerdict('setup', reason),
  )
}

/**
 * The generated-JSON resolution of a cherry-pick: `own` (a child of `base`) replayed onto `onto`. It runs `git merge`,
 * which picks its merge base from history, so `onto`'s tree is committed on (`onto`, `base`): exactly `base` is common
 * and nothing between `base` and `onto` reads as `own`'s change. Returns the resolved tree, never a commit to land.
 */
export type GeneratedReplay =
  | { readonly kind: 'resolved'; readonly tree: string }
  | { readonly kind: 'violation' | 'fault'; readonly why: string }

export function resolveGeneratedReplayDetached(o: {
  readonly repo: string
  readonly base: string
  readonly onto: string
  readonly own: string
  readonly branch: string
  readonly env: Env
}): GeneratedReplay {
  const { repo, base, onto, own, branch } = o
  const env = { ...o.env, ...identityEnv(repo, o.env) }
  try {
    const parents = ['-p', onto, '-p', base]
    const message = `replay base of ${branch}`
    const args = ['commit-tree', `${onto}^{tree}`, ...parents, '-m', message]
    const head = gitOut(repo, args, env).trim()
    const r = resolveManifestConflictDetached({
      ...{ repo, head, env, branch: { name: branch, sha: own } },
      message: `Merge ${branch} (replay)`,
    })
    if (!r.ok) {
      const kind = r.outcome.kind === 'violation' ? 'violation' : 'fault'
      return { kind, why: `generated-JSON resolution failed: ${r.reason}` }
    }
    const tree = gitOut(repo, ['rev-parse', '--verify', `${r.sha}^{tree}`], env).trim()
    return { kind: 'resolved', tree }
  } catch (err) {
    return { kind: 'fault', why: err instanceof Error ? err.message : String(err) }
  }
}

/** A detached resolution that never reached a verdict (worktree setup, merge-tree disagreement). */
const noVerdict = (fault: 'setup' | 'no_verdict', reason: string): ManifestRegenOutcome => ({
  ok: false,
  reason,
  outcome: faultOutcome(fault, reason),
})

/**
 * A clean merge's generated-JSON freshness: `fresh` = no tracked regen row had sources changed on both sides, or
 * every such row's check passed on the merged tree (the plain merge stands); `regenerated` = the failing rows were
 * regenerated into the merge commit `sha`; `unrepaired` = regen could not make them pass (or the probe itself
 * failed): the caller keeps the plain merge and the gate reports the real failure.
 */
export type CleanMergeRegen =
  | { readonly kind: 'fresh' }
  | { readonly kind: 'regenerated'; readonly sha: string }
  | { readonly kind: 'unrepaired'; readonly reason: string }

/** Paths changed between two revs under `specs`; throws when git fails. */
function changedPaths(repo: string, from: string, to: string, specs: readonly string[], env: Env) {
  return gitOut(repo, ['diff', '--name-only', '-z', from, to, '--', ...specs], env)
    .split('\0')
    .filter(Boolean)
}

/** Tracked regen rows whose file or train scope changed on BOTH sides of merging `theirs` into `head` (registry order). */
function rowsChangedOnBothSides(repo: string, head: string, theirs: string, env: Env) {
  const probed = (r: RegistryRow) => regenOf(r)?.cleanMerge === 'probe'
  const probePaths = new Set(GENERATED_JSON_REGISTRY.filter(probed).map(r => r.path))
  const candidates = generatedJsonRegenCommands(env).filter(r => probePaths.has(r.path))
  const rows = trackedRegenRows(repo, head, candidates, env)
  if (rows.length === 0) return []
  const mb = gitOut(repo, ['merge-base', head, theirs], env).trim()
  const scoped = trainTriggerRows(rows, p => blobAt(repo, mb, p, env)) // scope: merge-base manifest members
  const specs = [...new Set(scoped.flatMap(r => [r.path, ...r.inputs]))]
  const [ours, their] = [head, theirs].map(rev => changedPaths(repo, mb, rev, specs, env))
  const both = (r: GeneratedJsonRegen) =>
    ours!.some(p => regenTriggeredBy(r, p)) && their!.some(p => regenTriggeredBy(r, p))
  const paths = new Set(scoped.filter(both).map(r => r.path))
  return GENERATED_JSON_REGISTRY.filter(r => paths.has(r.path))
}

/**
 * Compose step for a CLEAN merge of `branch` onto `head` (merge-batch buildTip): check every tracked regen row whose
 * sources both sides changed on the merged tree; regenerate the failing ones into the merge commit through the same
 * completion steps as a conflict (re-check every probed row + kernel review), else report why not.
 */
export function regenStaleMergeDetached(opts: DetachedMerge): CleanMergeRegen {
  const { env } = opts
  const unrepaired = (reason: string): CleanMergeRegen => ({ kind: 'unrepaired', reason })
  /** A failure before any worktree merge (rejectMerge prints the line for the rest). */
  const probeFailed = (reason: string): CleanMergeRegen => {
    const { name: branch } = opts.branch
    process.stderr.write(`${regenRejectedLine({ branch, reason, merge: 'clean', fault: null })}\n`)
    return unrepaired(reason)
  }
  let rows: readonly RegistryRow[]
  try {
    rows = rowsChangedOnBothSides(opts.repo, opts.head, opts.branch.sha, env)
  } catch (err) {
    return probeFailed(String((err as Error)?.message ?? err).split('\n')[0]!)
  }
  if (rows.length === 0) return { kind: 'fresh' }
  return withDetachedMerge<CleanMergeRegen>(
    opts,
    (wt, merged) => {
      const c: MergeCtx = {
        wt,
        base: opts.head,
        branch: opts.branch.name,
        merge: 'clean',
        env,
      }
      if (!merged) return unrepaired(rejectMerge(c, 'merge conflicted in worktree').reason)
      try {
        linkWorktreeDeps(opts.repo, wt)
        const probes = rows.map(r => [r, toolFail(runRowTool(r.check, wt, env))] as const)
        // A probe that named no verdict says nothing about staleness: fail closed, never regenerate on it.
        const fault = probes.find(([, f]) => f?.kind === 'infra_fault')?.[1]
        if (fault) return unrepaired(rejectMerge(c, fault).reason)
        const stale = probes.filter(([, f]) => f !== null).map(([r]) => r)
        if (stale.length === 0) return { kind: 'fresh' }
        const done = completeMerge(c, stale, rows)
        return done.ok ? { kind: 'regenerated', sha: done.sha } : unrepaired(done.reason)
      } catch (err) {
        return unrepaired(rejectMerge(c, thrownMergeFail(err)).reason)
      }
    },
    probeFailed,
  )
}

/**
 * The CLI's exit vocabulary (merge-stream.sh manifest_conflict_regen reads it through rc_verdict): 0 resolved, 1 the
 * conflict is a verdict (a non-generated path, a refused merge). A thrown resolver is INFRA_FAULT_EXIT (75, the fixed
 * fault table): no verdict on the branch.
 */
export const MANIFEST_CONFLICT_EXITS = gateExits({
  verdicts: { 0: 'resolved', 1: 'conflict' },
  faults: {},
})

function main(argv: readonly string[]): number {
  const flags = new Map<string, string>()
  for (let i = 0; i < argv.length; i += 2) flags.set(argv[i]!, argv[i + 1] ?? '')
  const need = (k: string) => {
    const v = flags.get(k)
    if (!v)
      throw new Error(
        `usage: merge-train-manifest-conflict.mts --worktree <wt> --base <sha> --branch <name> --deps-source <repo> (missing ${k})`,
      )
    return v
  }
  const r = resolveManifestConflict({
    worktree: resolve(need('--worktree')),
    base: need('--base'),
    branch: need('--branch'),
    depsSource: resolve(need('--deps-source')),
    env: process.env,
  })
  if (r.ok) process.stdout.write(`${r.sha}\n`)
  return r.ok ? 0 : r.outcome.kind === 'violation' ? 1 : INFRA_FAULT_EXIT
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exit(main(process.argv.slice(2)))
  } catch (err) {
    process.stderr.write(`merge-train-manifest-conflict: ${(err as Error).message}\n`)
    process.exit(INFRA_FAULT_EXIT) // a thrown resolver named no verdict on the branch
  }
}
