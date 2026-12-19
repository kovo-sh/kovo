/**
 * Host-executed base-vs-HEAD FP repro gate of the kernel red-blue loop (`scripts/kernel-redblue-loop.mjs`).
 *
 * A reviewer-typed P0 finding (`blocking_fp_regression` / `new_oracle_fp`) must carry an inline `reproScript` (the
 * verdict file is the only artifact that crosses a pool-placed reviewer session). The host materializes it as
 * `<logDir>/repro-r<round>-<n>.mjs` and runs `node --permission <script> <repo-root>` (read-only filesystem limited to
 * the tree, the script and the shared node_modules; no child processes, network, workers or writes; REPRO_TIMEOUT_MS
 * wall clock). The last stdout line must be JSON `{ "confirmed": boolean }` with exit 0.
 *   - no script / crash / timeout / malformed / `confirmed !== true` at HEAD -> `hardening_advisory` P1,
 *     `repro_unverified` with the host diagnostic (nothing is dropped);
 *   - HEAD confirms and the finding's file is absent at `base` (oracle new in the diff) -> `new_oracle_fp` P0 verified;
 *   - HEAD confirms and a detached `base` worktree also confirms -> `pre_existing_monotone` P1 (verified, $0 LLM);
 *   - HEAD confirms and base refutes, crashes, or cannot be checked out -> stays P0 verified (fail closed), with the
 *     repro path for the author.
 * Legacy unclassified findings stay fail-closed P0 and are never run (redblue-verdict.mts).
 */
import { existsSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  childVerdict,
  closeExit,
  foldInfraVerdict,
  type ChildExit,
} from './merge-infra-verdict.mts'
import {
  reclassify,
  sanitizeText,
  withFindings,
  type ParsedVerdict,
  type RedblueFinding,
} from './redblue-verdict.mts'

export const REPRO_TIMEOUT_MS = 5_000
export const MAX_REPRO_BYTES = 64 * 1024

export type GateRunResult = {
  readonly code: number
  readonly output: string
  readonly timedOut?: boolean
}
export type GateRunner = (
  command: string,
  args: readonly string[],
  opts: { cwd: string; env: NodeJS.ProcessEnv; timeoutMs: number; processGroup?: boolean },
) => Promise<GateRunResult>
export type ReproRun =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'refuted' }
  | { readonly kind: 'failed'; readonly detail: string }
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
  readonly gitTimeoutMs: number
}
export type ReproGateResult = {
  readonly verdict: ParsedVerdict
  /** Repros executed (HEAD + base runs). */
  readonly runs: number
  /** `git worktree remove` failure of the base tree, null when clean or unused. */
  readonly cleanupFailure: string | null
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
  const exit: ChildExit =
    res.timedOut === true
      ? { kind: 'timed_out', detail: `timed out after ${REPRO_TIMEOUT_MS}ms` }
      : closeExit(res.code, null, '')
  return foldInfraVerdict(
    childVerdict(exit, 'repro', code => (code === 0 ? parseRepro(res.output) : null)),
    {
      conclusive: r => r,
      inconclusive: (_fault, detail) => ({
        kind: 'failed',
        detail:
          exit.kind === 'timed_out'
            ? exit.detail
            : exit.kind === 'exited'
              ? `exited ${exit.code}: ${tail(res.output)}`
              : `${detail}: ${tail(res.output)}`,
      }),
    },
  )
}

/** The repro's last stdout line must be `{"confirmed": boolean}`; anything else is a failed run. */
function parseRepro(output: string): ReproRun {
  const last =
    String(output ?? '')
      .trim()
      .split('\n')
      .at(-1) ?? ''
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

const reproText = (r: ReproRun): string => (r.kind === 'failed' ? `failed (${r.detail})` : r.kind)

/** Gate every reviewer-typed P0 finding of `verdict`; returns the re-derived verdict (redblue-verdict.mts `withFindings`). */
export async function gateRepros(
  verdict: ParsedVerdict,
  input: ReproGateInput,
): Promise<ReproGateResult> {
  const { run, worktree, base, logDir, round, env, gitTimeoutMs } = input
  const git = (args: string[], cwd = worktree) =>
    run('git', args, { cwd, env, timeoutMs: gitTimeoutMs })
  let tree: BaseTree | null = null
  const baseRoot = join(logDir, `base-r${round}`)
  const baseTree = async (): Promise<BaseTree> => {
    if (tree) return tree
    const res = await git(['worktree', 'add', '--detach', baseRoot, base])
    tree =
      res.code === 0 && res.timedOut !== true
        ? { kind: 'ready', root: baseRoot }
        : {
            kind: 'unavailable',
            detail: `git worktree add ${base} exited ${res.code}: ${tail(res.output)}`,
          }
    const modules = join(worktree, 'node_modules')
    if (
      tree.kind === 'ready' &&
      existsSync(modules) &&
      existsSync(baseRoot) &&
      !existsSync(join(baseRoot, 'node_modules'))
    ) {
      symlinkSync(realpathSync(modules), join(baseRoot, 'node_modules'))
    }
    return tree
  }
  /** true = present at base, false = absent (new in the diff), null = unknown (git failed). */
  const existsAtBase = async (file: string): Promise<boolean | null> => {
    const res = await git(['ls-tree', '--name-only', base, '--', file])
    return res.code === 0 && res.timedOut !== true ? res.output.trim() !== '' : null
  }

  let runs = 0
  const gateOne = async (f: RedblueFinding): Promise<RedblueFinding> => {
    if (f.severity !== 'P0' || f.provenance.kind !== 'reviewer_typed') return f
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
    if (head.kind !== 'confirmed') return unverified(`HEAD: ${reproText(head)}`)
    const verified = (detail: string) =>
      reclassify(f, f.classification, {
        kind: 'repro_verified',
        reproPath,
        detail: `HEAD: confirmed; ${detail}`,
      })
    if (f.file !== null && (await existsAtBase(f.file)) === false) {
      return reclassify(f, 'new_oracle_fp', {
        kind: 'repro_verified',
        reproPath,
        detail: `HEAD: confirmed; ${f.file} is new in ${base}..HEAD`,
      })
    }
    const bt = await baseTree()
    if (bt.kind === 'unavailable') return verified(`base unavailable (${bt.detail})`)
    runs++
    const atBase = await runRepro(run, reproPath, bt.root, env)
    if (atBase.kind === 'confirmed') {
      return reclassify(f, 'pre_existing_monotone', {
        kind: 'repro_pre_existing',
        reproPath,
        detail: `HEAD: confirmed; base ${base}: confirmed`,
      })
    }
    return verified(`base ${base}: ${reproText(atBase)}`)
  }

  const all = [...verdict.findings, ...verdict.advisories].sort((a, b) => a.index - b.index)
  /** Remove the detached base tree (if one was added); the failure text, or null. */
  const cleanup = async (): Promise<string | null> => {
    const used = tree as BaseTree | null
    if (used?.kind !== 'ready') return null
    const res = await git(['worktree', 'remove', '--force', baseRoot])
    return res.code === 0 && res.timedOut !== true
      ? null
      : `git worktree remove exited ${res.code}: ${tail(res.output)}`
  }
  const gated: RedblueFinding[] = []
  try {
    for (const f of all) gated.push(await gateOne(f))
  } catch (err) {
    await cleanup()
    throw err
  }
  return { verdict: withFindings(verdict, gated), runs, cleanupFailure: await cleanup() }
}
