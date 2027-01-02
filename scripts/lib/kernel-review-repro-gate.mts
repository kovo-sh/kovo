/**
 * Host-executed base-vs-HEAD repro gate of a kernel review: the pre-landing chain runs it through
 * kernel-review-repro-gate-cli.mts. Only a P0 finding whose script this host
 * saw answer differently with and without the change may block; every other finding is a non-blocking note.
 *
 * A P0 claim (`blocking_fp_regression` / `new_oracle_fp` / `lost_real_catch` / unclassified) must carry an inline `reproScript` (the
 * verdict file is the only artifact that crosses a pool-placed reviewer session). The host materializes it as
 * `<logDir>/repro-r<round>-<n>.mjs` and runs `node --permission <script> <repo-root>` (read-only filesystem limited to
 * the tree, the script and the shared node_modules; no child processes, network, workers or writes; REPRO_TIMEOUT_MS
 * wall clock). The last stdout line must be JSON `{ "confirmed": boolean }` with exit 0.
 *   - no script / non-zero exit / malformed / `confirmed !== true` at HEAD -> `hardening_advisory` P1,
 *     `repro_unverified` with the host diagnostic (nothing is dropped); a non-zero exit in a worktree that lacks an
 *     installed package throws instead (`uninstalledPackages`: the import may have failed, not the claim);
 *   - a HEAD run with no exit of its own (timeout, spawn failure, signal: no answer from the repro) -> no host
 *     attestation, so `hardening_advisory` P1 with the distinct `repro_inconclusive` no-verdict diagnostic (a
 *     reviewer-authored repro that hangs or self-signals can never turn an unattested finding into a blocking P0);
 *   - HEAD confirms and the finding's file is absent at `base` (oracle new in the diff) -> `new_oracle_fp` P0 verified;
 *   - HEAD confirms and a detached `base` worktree also confirms -> `pre_existing_monotone` P1 (verified, $0 LLM);
 *   - HEAD confirms and base refutes, crashes, or cannot be checked out -> stays P0 verified (fail closed), with the
 *     repro path for the author.
 * `lost_real_catch` is the mirror image (its script replays a real violation): HEAD refutes and base confirms -> P0
 * verified; HEAD still confirms -> a note; base refutes too -> `pre_existing_monotone` (the base never had it); base fails,
 * faults or cannot be checked out -> stays P0 verified (fail closed).
 */
import { existsSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { closeTempWorktree, openTempWorktree } from './merge-infra-temp-worktree.mts'
import type { RunEnded } from './kernel-review-dispatch-process.mts'
import {
  childVerdict,
  foldInfraVerdict,
  shellExit,
  type ChildExit,
  type InfraFault,
} from './merge-infra-verdict.mts'
import {
  reclassify,
  sanitizeText,
  withFindings,
  type ParsedVerdict,
  type RedblueFinding,
} from './kernel-review-verdict.mts'

export const REPRO_TIMEOUT_MS = 5_000
export const MAX_REPRO_BYTES = 64 * 1024

export type GateRunResult = {
  /** Shell convention (kernel-review-dispatch-process.mts runProcess): a signal kill is 128 + n. */
  readonly code: number
  /** stdout and stderr joined: text for messages only. */
  readonly output: string
  /** stdout alone: the only place a repro can answer. */
  readonly stdout: string
  readonly timedOut?: boolean
  /** How the run ended (runProcess `ended`): `spawn_error` means the child never ran. */
  readonly ended?: RunEnded
}
export type GateRunner = (
  command: string,
  args: readonly string[],
  opts: { cwd: string; env: NodeJS.ProcessEnv; timeoutMs: number; processGroup?: boolean },
) => Promise<GateRunResult>
export type ReproRun =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'refuted' }
  /** The repro answered with no verdict of its own: a non-zero exit or a malformed last stdout line. */
  | { readonly kind: 'failed'; readonly detail: string }
  /** The run had no exit of its own (timeout / spawn failure / signal): an infrastructure fault, not an answer. */
  | { readonly kind: 'inconclusive'; readonly fault: InfraFault; readonly detail: string }
type BaseTree =
  | { readonly kind: 'ready'; readonly root: string }
  | { readonly kind: 'unavailable'; readonly detail: string }

export type ReproGateInput = {
  readonly run: GateRunner
  readonly worktree: string
  readonly base: string
  readonly logDir: string
  readonly round: number
  readonly env: NodeJS.ProcessEnv
  /** Bound of the host's own `git ls-tree` base probe (the caller's registered git step timeout). */
  readonly gitTimeoutMs: number
}
export type ReproGateResult = {
  readonly verdict: ParsedVerdict
  /** Repros executed (HEAD + base runs). */
  readonly runs: number
}

const tail = (s: string): string =>
  sanitizeText(
    String(s ?? '')
      .trim()
      .split('\n')
      .slice(-3)
      .join(' '),
    200,
  )

/** Run one materialized repro against one tree root in the read-only node permission sandbox. */
export async function runRepro(
  run: GateRunner,
  script: string,
  root: string,
  env: NodeJS.ProcessEnv,
): Promise<ReproRun> {
  const modules = join(root, 'node_modules')
  const reads = [root, script, ...(existsSync(modules) ? [realpathSync(modules)] : [])]
  const args = ['--permission', ...reads.map(r => `--allow-fs-read=${r}`), script, root]
  const res = await run(process.execPath, args, {
    cwd: root,
    env: { PATH: env.PATH ?? '' },
    timeoutMs: REPRO_TIMEOUT_MS,
    processGroup: true,
  })
  // The run's own exit vocabulary: only a process that exited by itself answered; a timeout, a signal kill (> 128) or
  // a spawn failure is an infrastructure fault with no answer from the repro.
  const exit: ChildExit =
    res.timedOut === true
      ? { kind: 'timed_out', detail: `timed out after ${REPRO_TIMEOUT_MS}ms` }
      : res.ended === 'spawn_error'
        ? { kind: 'spawn_error', message: tail(res.output) }
        : shellExit(res.code)
  return foldInfraVerdict(
    childVerdict(exit, 'repro', code => (code === 0 ? parseRepro(res.stdout) : null)),
    {
      conclusive: r => r,
      inconclusive: (fault, detail): ReproRun =>
        exit.kind === 'exited'
          ? { kind: 'failed', detail: `exited ${exit.code}: ${tail(res.output)}` }
          : { kind: 'inconclusive', fault, detail: `${detail}: ${tail(res.output)}` },
    },
  )
}

/** The repro's last stdout line must be `{"confirmed": boolean}`; anything else is a failed run. */
function parseRepro(stdout: string): ReproRun {
  const last = stdout.trim().split('\n').at(-1) ?? ''
  let doc: unknown
  try {
    doc = JSON.parse(last)
  } catch {
    doc = null
  }
  const confirmed =
    doc && typeof doc === 'object' ? (doc as Record<string, unknown>).confirmed : undefined
  if (confirmed === true) return { kind: 'confirmed' }
  if (confirmed === false) return { kind: 'refuted' }
  return { kind: 'failed', detail: `last stdout line is not {"confirmed": boolean}: ${tail(last)}` }
}

/**
 * The packages `root`'s lockfile requires that are not on disk. A script's own output cannot tell a failed import from a
 * failure of its own, this can: with none missing, a specifier that does not resolve is the script's mistake.
 */
function uninstalledPackages(root: string): readonly string[] {
  const lock = join(root, 'package-lock.json')
  if (!existsSync(lock)) return []
  const { packages = {} } = JSON.parse(readFileSync(lock, 'utf8')) as {
    packages?: Record<string, { optional?: boolean; devOptional?: boolean }>
  }
  return Object.entries(packages)
    .filter(([at, p]) => at.startsWith('node_modules/') && !p.optional && !p.devOptional)
    .map(([at]) => at)
    .filter(at => !existsSync(join(root, at)))
}

const reproText = (r: ReproRun): string =>
  r.kind === 'failed' || r.kind === 'inconclusive' ? `${r.kind} (${r.detail})` : r.kind

/** Gate every P0 finding of `verdict`; returns the re-derived verdict (kernel-review-verdict.mts `withFindings`). */
export async function gateRepros(
  verdict: ParsedVerdict,
  input: ReproGateInput,
): Promise<ReproGateResult> {
  const { run, worktree, base, logDir, round, env, gitTimeoutMs } = input
  let tree: BaseTree | null = null
  /**
   * The detached `base` tree, through the shared temp-worktree helper (merge-infra-temp-worktree.mts): a failed or
   * killed `worktree add` is removed there (it may be partly registered), and an owner-pid lock lets a later sweep reap
   * a tree this process never closed.
   */
  const baseTree = (): BaseTree => {
    if (tree) return tree
    const opened = openTempWorktree(worktree, base, `kovo-redblue-base-r${round}-`, env)
    tree = opened.ok
      ? { kind: 'ready', root: opened.wt }
      : { kind: 'unavailable', detail: `git worktree add ${base}: ${tail(opened.err)}` }
    const modules = join(worktree, 'node_modules')
    if (
      tree.kind === 'ready' &&
      existsSync(modules) &&
      !existsSync(join(tree.root, 'node_modules'))
    )
      symlinkSync(realpathSync(modules), join(tree.root, 'node_modules'))
    return tree
  }
  /** true = present at base, false = absent (new in the diff: a listing that exited 0), null = unknown (git fault). */
  const existsAtBase = (file: string): boolean | null => {
    const ls = trainGit(worktree, ['ls-tree', '--name-only', base, '--', file], env, gitTimeoutMs)
    const v = gitVerdict(ls, `git ls-tree ${base}`, [0])
    return v.kind === 'verdict' ? v.stdout.trim() !== '' : null
  }

  let runs = 0
  const gateOne = async (f: RedblueFinding): Promise<RedblueFinding> => {
    if (f.severity !== 'P0') return f
    const lostCatch = f.classification === 'lost_real_catch'
    const src = verdict.repros.get(f.index)
    const unverified = (detail: string) =>
      reclassify(f, 'hardening_advisory', { kind: 'repro_unverified', detail })
    if (src === undefined) return unverified('no reproScript in the verdict')
    if (Buffer.byteLength(src) > MAX_REPRO_BYTES)
      return unverified(`reproScript exceeds ${MAX_REPRO_BYTES} bytes`)
    const reproPath = join(logDir, `repro-r${round}-${f.index}.mjs`)
    writeFileSync(reproPath, src)
    runs++
    const head = await runRepro(run, reproPath, worktree, env)
    const uninstalled = head.kind === 'failed' ? uninstalledPackages(worktree) : []
    if (uninstalled.length > 0)
      throw new Error(
        `repro ${head.kind} where ${uninstalled.join(', ')} is not installed: no answer`,
      )
    // A fault is no answer from the repro: never a host attestation, so never a blocking P0 (G1). The finding stays
    // visible as a P1 with the fault surfaced as its own no-verdict diagnostic.
    if (head.kind === 'inconclusive')
      return reclassify(f, 'hardening_advisory', {
        kind: 'repro_inconclusive',
        reproPath,
        detail: `HEAD: ${reproText(head)}`,
      })
    // An FP repro must confirm at HEAD; a lost-catch repro must be refuted there (a failed run lost nothing provable).
    if (head.kind !== (lostCatch ? 'refuted' : 'confirmed'))
      return unverified(`HEAD: ${reproText(head)}`)
    const verified = (detail: string) =>
      reclassify(f, f.classification, {
        kind: 'repro_verified',
        reproPath,
        detail: `HEAD: ${head.kind}; ${detail}`,
      })
    if (!lostCatch && f.file !== null && existsAtBase(f.file) === false) {
      return reclassify(f, 'new_oracle_fp', {
        kind: 'repro_verified',
        reproPath,
        detail: `HEAD: confirmed; ${f.file} is new in ${base}..HEAD`,
      })
    }
    const bt = baseTree()
    if (bt.kind === 'unavailable') return verified(`base unavailable (${bt.detail})`)
    runs++
    const atBase = await runRepro(run, reproPath, bt.root, env)
    // HEAD answered `confirmed` or `refuted`. Only the same answer at base proves the change did not cause it: a base
    // run that failed or faulted answered nothing, so it never downgrades the P0 (either direction).
    if (atBase.kind === head.kind) {
      return reclassify(f, 'pre_existing_monotone', {
        kind: 'repro_pre_existing',
        reproPath,
        detail: `HEAD: ${head.kind}; base ${base}: ${reproText(atBase)}`,
      })
    }
    return verified(`base ${base}: ${reproText(atBase)}`)
  }

  const all = [...verdict.findings, ...verdict.advisories].sort((a, b) => a.index - b.index)
  const gated: RedblueFinding[] = []
  try {
    for (const f of all) gated.push(await gateOne(f))
  } finally {
    // A base tree that was added is removed (closeTempWorktree reports anything left behind on stderr).
    const used = tree as BaseTree | null
    if (used?.kind === 'ready') closeTempWorktree(worktree, used.root, env)
  }
  return { verdict: withFindings(verdict, gated), runs }
}
