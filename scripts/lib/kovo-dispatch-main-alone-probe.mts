/**
 * The main-alone whole-tree pre-enqueue probe. Its ONLY caller is the main-health primitive (main-health-verdict.mts:
 * single-flight per main sha, which every red-main path consumes); it always runs off the dispatcher's event loop
 * (`probeMainAloneOffLoop`: an async child whose entry runs the sync `probeMainPreEnqueueRed`).
 */
import type { ChildProcess } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { spawnCollect } from './kovo-dispatch-merge-spawn.mts'
import type { MainAloneVerdict } from './main-health-verdict.mts'
import { REPAIR_BASE_REF } from './kovo-dispatch-repair-brief.mts'
import type { PreEnqueueFailure, PreEnqueueResult, PreEnqueueStats } from './pre-enqueue-check.mts'
import { PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './gate-batch-dispatch.mts'
import { runPoolOp } from './pool-op.mts'
import { poolOpMain } from './pool-op-main.mts'
import { HOST_DEPS_REASON } from './pre-enqueue-host-deps.mts'
import { noCpuLimit } from './pre-enqueue-test-cpu.mts'
import { checkMergedTree } from './pre-enqueue-tree-check.mts'
import { conclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import { proofGtTreeReplayFailure } from './pre-enqueue-proof-gt-replay.mts'
import { recallRatchetTreeFailure } from './pre-enqueue-recall-ratchet.mts'
import { formatWorktreeAddFailure, withScratchWorktree } from './with-scratch-worktree.mts'

/** The scratch run's verdict: a tree result (cacheable green / red), or a recall-ratchet failure (never cached). */
type ProbeRun =
  | { readonly kind: 'tree'; readonly result: PreEnqueueResult }
  | { readonly kind: 'recall-ratchet'; readonly failure: PreEnqueueFailure }

type Git = (
  cwd: string,
  args: string[],
  timeout?: number,
) => { code: number; stdout: string; stderr?: string }

export interface MainAloneProbeInput {
  readonly repoRoot: string
  readonly env: NodeJS.ProcessEnv
  readonly git: Git
  /** The commit of main to probe. */
  readonly main: string
  readonly warmBuildInfo?: string
}

/** The `refs/heads/main` commit ('' = unresolved). `git(cwd, args)` -> `{ code, stdout }`. */
function mainHeadSha(repoRoot: string, git: Git): string {
  const rev = git(repoRoot, [
    'rev-parse',
    '--verify',
    '-q',
    `refs/heads/${REPAIR_BASE_REF}^{commit}`,
  ])
  return rev.code === 0 ? rev.stdout.trim() : ''
}

/**
 * Main ALONE on the whole-tree pre-enqueue checks: `checkMergedTree` on a scratch worktree of main (the same
 * typecheck + static ratchets, no branch, no suites) plus the ungated Proof-GT replay. `green` / `red` are verdicts on
 * the tree; an unknown base state (no scratch worktree, an inconclusive or throwing run) is a
 * `fault` (unknown = red for the caller, kovo-dispatch-red-main.mts, but never cached per sha); a `host-deps` failure
 * (pre-enqueue-host-deps.mts) is a host fault, neither red nor green. A recall-ratchet failure is also a `fault`, never
 * `red`: its graders (the loopback gauntlet smoke, the Tier 2 replay) exit 1 on a host fault too (a loopback, fd or
 * disk flake), so their failure is not a pure function of the tree and must not be cached per sha
 * (main-health-verdict.mts) nor drive an LLM repair; the next ask re-probes it (pmr-1349a18abe75).
 * Synchronous (spawnSync): only the off-loop child entry below runs it in production.
 */
export function probeMainPreEnqueueRed({
  repoRoot,
  env,
  git,
  main,
  warmBuildInfo,
}: MainAloneProbeInput): MainAloneVerdict {
  const stats = (selected: number, deferredBuild: number, selection: string): PreEnqueueStats => ({
    elapsedMs: 0,
    selected,
    deferredBuild,
    selection,
  })
  const deps = {
    git,
    tests: [],
    cpuLimitOf: noCpuLimit,
    shard: { kind: 'tsc-and-tests' as const, checksPassed: () => {} },
    ...(warmBuildInfo ? { warmBuildInfo } : {}),
  }
  let run: ReturnType<typeof withScratchWorktree<InfraVerdict<ProbeRun>>>
  try {
    const scratch = { repoRoot, sha: main, env, git, prefix: 'kovo-main-red-probe-' }
    run = withScratchWorktree(scratch, (wt, runEnv): InfraVerdict<ProbeRun> => {
      const tree = checkMergedTree(wt, { main, changedFiles: [] }, stats, { ...deps, env: runEnv })
      if (tree.kind !== 'conclusive') return tree
      const treeRun = conclusive<ProbeRun>({ kind: 'tree', result: tree.value })
      if (!tree.value.ok) return treeRun
      // No diff gates the replay here: main alone can fail it, and `whole-tree` means this probe decides.
      const replay = proofGtTreeReplayFailure(wt, main, { env: runEnv })
      if (replay.kind === 'inconclusive') return replay
      const fail = replay.value
      if (fail) {
        const result: PreEnqueueResult = { ok: false, ...fail, ...stats(0, 0, 'proof-gt-replay') }
        return conclusive<ProbeRun>({ kind: 'tree', result })
      }
      // Likewise the src-gated recall ratchet (pre-enqueue-recall-ratchet.mts): main alone can fail it.
      const recall = recallRatchetTreeFailure(wt, main, { env: runEnv })
      if (recall.kind === 'inconclusive') return recall
      return recall.value
        ? conclusive<ProbeRun>({ kind: 'recall-ratchet', failure: recall.value })
        : treeRun
    })
  } catch (err) {
    return {
      kind: 'fault',
      main,
      why: `probe failed: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
  if ('failed' in run)
    return {
      kind: 'fault',
      main,
      why: `no scratch worktree of ${main.slice(0, 12)}: ${formatWorktreeAddFailure(run)}`,
    }
  if (run.kind === 'inconclusive')
    return { kind: 'fault', main, why: `inconclusive ${run.fault}: ${run.detail}` }
  if (run.value.kind === 'recall-ratchet') {
    const f = run.value.failure
    return {
      kind: 'fault',
      main,
      why: `recall-ratchet (re-probed, never cached: a grader exit 1 may be a host fault): ${f.firstError}`,
    }
  }
  const v = run.value.result
  if (v.ok) return { kind: 'green', main }
  // A host-dependency gap fails main and branch alike: a host fault, never a red main.
  if (v.reason === HOST_DEPS_REASON) return { kind: 'host-deps', main, detail: v.detail }
  return { kind: 'red', main, why: `${v.reason}: ${v.firstError}` }
}

const PROBE_CHILD_FLAG = '--main-alone-probe-child'
const PROBE_SCRIPT = fileURLToPath(import.meta.url)
/** Physical ceiling of the probe child's stdout + stderr (one JSON verdict + its cleanup log lines). */
const PROBE_CHILD_OUTPUT_BYTES = 16 << 20

/** A child's stdout as a MainAloneVerdict; anything else is null (the caller reads it as a probe fault). */
function parseMainAloneVerdict(text: string): MainAloneVerdict | null {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    return null // unparseable: the caller's `fault` carries the raw output
  }
  if (v === null || typeof v !== 'object') return null
  const r = v as Record<string, unknown>
  const str = (k: string) => (typeof r[k] === 'string' ? (r[k] as string) : null)
  const main = str('main')
  if (main === null) return null
  const why = str('why')
  const detail = str('detail')
  if (r.kind === 'green') return { kind: 'green', main }
  if ((r.kind === 'red' || r.kind === 'fault') && why !== null) return { kind: r.kind, main, why }
  if (r.kind === 'host-deps' && detail !== null) return { kind: 'host-deps', main, detail }
  return null
}

/**
 * `probeMainPreEnqueueRed` (with `defaultGit`) in an async child process in its own process group, so the
 * dispatcher's event loop (pool-lease heartbeats, SIGTERM, sibling DAG nodes) keeps running for the whole-tree
 * typecheck. The child is in `abort.children` for its whole life (a DAG abort group-kills it). A spawn error, a
 * non-zero / signal exit, or an unparseable verdict is a `fault` (never cached, re-probed on the next poll).
 */
export async function probeMainAloneOffLoop(input: {
  readonly repoRoot: string
  readonly env: NodeJS.ProcessEnv
  readonly warmBuildInfo: string | undefined
  readonly say: (line: string) => void
  readonly abort: { readonly children: Set<ChildProcess> }
}): Promise<MainAloneVerdict> {
  const { repoRoot, env, warmBuildInfo, say, abort } = input
  const arg = JSON.stringify({ repoRoot, warmBuildInfo: warmBuildInfo ?? null })
  let child = null as ChildProcess | null
  const r = await spawnCollect(process.execPath, [PROBE_SCRIPT, PROBE_CHILD_FLAG, arg], {
    cwd: repoRoot,
    env,
    maxBuffer: PROBE_CHILD_OUTPUT_BYTES,
    detached: true,
    onChild: c => abort.children.add((child = c)),
  })
  if (child) abort.children.delete(child)
  for (const l of r.stderr.split('\n')) if (l.trim()) say(l)
  const tail = r.stderr.trim().split('\n').slice(-3).join(' | ')
  if (r.error) return { kind: 'fault', main: '', why: `main-alone probe child: ${r.error.message}` }
  if (r.status !== 0)
    return {
      kind: 'fault',
      main: '',
      why: `main-alone probe child exit=${r.status ?? r.signal}: ${tail || '(no stderr)'}`,
    }
  return (
    parseMainAloneVerdict(r.stdout) ?? {
      kind: 'fault',
      main: '',
      why: `main-alone probe child: unparseable verdict ${JSON.stringify(r.stdout.slice(0, 200))}`,
    }
  )
}

function runProbeChildMain(input: string): void {
  const { repoRoot, warmBuildInfo } = JSON.parse(input) as {
    repoRoot: string
    warmBuildInfo: string | null
  }
  const main = mainHeadSha(repoRoot, defaultGit)
  if (!main) {
    const why = `${REPAIR_BASE_REF} unresolved`
    process.stdout.write(
      JSON.stringify({ kind: 'fault', main: '', why } satisfies MainAloneVerdict),
    )
    return
  }
  const at = { env: process.env, git: defaultGit, main }
  // The whole-tree check needs the compiler: a host without packages has it run on a pool node. This child waits for it,
  // so an abort of its process group reaches the remote run.
  const r = runPoolOp<MainAloneVerdict>({
    label: 'main-alone-probe',
    script: 'scripts/lib/kovo-dispatch-main-alone-probe.mts',
    input: main,
    repo: repoRoot,
    tree: 'none',
    refs: [main],
    waitForCapacity: true,
    timeoutMs: PRE_ENQUEUE_REMOTE_TIMEOUT_MS,
    here: () =>
      probeMainPreEnqueueRed({ ...at, repoRoot, ...(warmBuildInfo ? { warmBuildInfo } : {}) }),
    decode: v => parseMainAloneVerdict(JSON.stringify(v)),
  })
  const v: MainAloneVerdict =
    r.kind === 'answered'
      ? r.value
      : { kind: 'fault', main, why: `no verdict (infrastructure): ${r.reason}` }
  process.stdout.write(JSON.stringify(v))
}

/** Entry-point check on real paths (a symlinked script path must still run the child entry). */
const isMain =
  process.argv[1] !== undefined &&
  existsSync(process.argv[1]) &&
  pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url
if (isMain && process.argv[2] === PROBE_CHILD_FLAG) {
  try {
    runProbeChildMain(process.argv[3] ?? '')
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`)
    process.exitCode = 1
  }
} else
  poolOpMain(import.meta.url, (repoRoot: string, main: string) =>
    probeMainPreEnqueueRed({ repoRoot, env: process.env, git: defaultGit, main }),
  )
