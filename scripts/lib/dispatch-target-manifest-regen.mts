/**
 * Host regeneration of the merge-regenerated shared manifests (dispatch-lease-rules.mts
 * `MERGE_REGENERATED_SHARED_MANIFESTS`) on a branch that lands on a non-main `--target-branch`.
 *
 * On main the merge train rebuilds these files on the composed tip (merge-train-generated-reset.mts). A fast-merge onto
 * an integration branch never passes through the train, and no worker may lease them, so a branch that adds a kernel
 * file had no legal way to carry the manifest change: `gen-kernel-manifest.ts --check` failed its preflight gate. Here
 * the host runs the train's own regen rows (merge-train-regen-registry.mts, selected by merge-train-regen-scope.mts),
 * in the job worktree, BEFORE the R3-05 lane and the preflight gate, and commits the result as ONE ENQUEUE_AUTOFIX bot
 * commit (the author + subject contract the DAG lease gate already exempts, `withAutofixRegenerated`). The kernel
 * guards then judge an accurate manifest instead of a deferred one.
 *
 *   - Main (and `--promote-main`, whose landing is a main merge) is never touched: `strict-main`, no regen, no deferral.
 *   - A `fence: 'none'` row (the kernel manifest) whose generator gives no pass fails closed: `failed` when it named a
 *     verdict (exit 1), `infra_fault` when it never did (unplaced, spawn error, timeout, kill; the train's `toolFail`).
 *   - A `fence: 'shrink-only'` row (a ratchet baseline) keeps the branch's copy when the generator refuses or its output
 *     grows over the pre-regen / target copy beyond what the target TREE itself measures (ratchet-regen-fence.mts
 *     `ratchetRegenVerdictOverBaseTree`, merge-train-manifest-conflict.mts `measureBaseTree`): the gate judges it as
 *     before, so the regen never raises a key past the target tree's own measurement.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { deferUnwiredForTarget } from './dispatch-preflight.mts'
import {
  ENQUEUE_AUTOFIX_AUTHOR,
  ENQUEUE_AUTOFIX_SUBJECT,
  isMergeRegeneratedManifest,
} from './dispatch-lease-rules.mts'
import {
  type GeneratedJsonRegen,
  generatedJsonRegenCommands,
  measureBaseTree,
  regenTriggeredBy,
  runGeneratedJsonRegen,
  toolFail,
  trackedRegenRows,
} from './merge-train-manifest-conflict.mts'
import type { FaultOutcome } from './merge-infra-verdict.mts'
import { trainTriggerRows } from './merge-train-regen-scope.mts'
import { ratchetRegenVerdictOverBaseTree } from './ratchet-regen-fence.mts'

type Env = Record<string, string | undefined>

/**
 * `strict-main`: a main target (nothing regenerated); `fresh`: no row was stale or the generators changed nothing;
 * `committed`: the host commit `sha` carries `paths`; `failed`: fail closed (the row never reaches its gate);
 * `infra_fault`: fail closed too, but the generator named no verdict on the branch (retried, never blamed).
 */
export type TargetManifestRegen =
  | { readonly kind: 'strict-main' }
  | { readonly kind: 'fresh' }
  | { readonly kind: 'committed'; readonly sha: string; readonly paths: readonly string[] }
  | { readonly kind: 'failed'; readonly reason: string }
  | { readonly kind: 'infra_fault'; readonly reason: string }

export interface TargetManifestRegenInput {
  /** The integration ref the branch lands on (`preflightReviewBase(job)`). */
  readonly target: string
  /** Re-attach the job worktree (checked out on the branch) and name it; null = it cannot be attached. */
  readonly attach: () => string | null
  readonly env: Env
  readonly say: (line: string) => void
}

const PREFIX = '[kovo-dispatch] PREFLIGHT_MANIFEST_REGEN'
const BOT_IDENT = [
  '-c',
  `user.name=${ENQUEUE_AUTOFIX_AUTHOR.name}`,
  '-c',
  `user.email=${ENQUEUE_AUTOFIX_AUTHOR.email}`,
]
const CO_AUTHOR = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'

function git(wt: string, args: readonly string[], env: Env): string {
  const r = spawnSync('git', ['-C', wt, ...args], { encoding: 'utf8', env, maxBuffer: 64 << 20 })
  if (r.status !== 0) throw new Error(`git ${args[0]} failed: ${String(r.stderr ?? '').trim()}`)
  return String(r.stdout ?? '')
}

function blobAt(wt: string, rev: string, path: string, env: Env): string | null {
  const r = spawnSync('git', ['-C', wt, 'show', `${rev}:${path}`], { encoding: 'utf8', env })
  return r.status === 0 ? String(r.stdout) : null
}

/** The train's regen rows for the merge-regenerated manifests the branch tracks and its changes make stale. */
function staleRows(wt: string, target: string, env: Env): readonly GeneratedJsonRegen[] {
  const rows = generatedJsonRegenCommands(env).filter(r => isMergeRegeneratedManifest(r.path))
  const tracked = trackedRegenRows(wt, 'HEAD', rows, env)
  const fork = git(wt, ['merge-base', target, 'HEAD'], env).trim()
  const changed = git(wt, ['diff', '--name-only', '-z', fork, 'HEAD'], env)
    .split('\0')
    .filter(Boolean)
  const scoped = trainTriggerRows(tracked, path => blobAt(wt, 'HEAD', path, env))
  return scoped.filter(r => changed.some(c => regenTriggeredBy(r, c)))
}

/** Run one row's generator in `wt`; a kept shrink-only copy is restored. -> null, or the typed failure. */
function regenRow(
  wt: string,
  row: GeneratedJsonRegen,
  target: string,
  i: TargetManifestRegenInput,
): FaultOutcome | null {
  const file = join(wt, row.path)
  const pre = readFileSync(file, 'utf8')
  const out = runGeneratedJsonRegen(row, wt, i.env, i.say)
  const keep = (why: string) => {
    writeFileSync(file, pre)
    i.say(`${PREFIX}_KEPT path=${row.path} reason=${JSON.stringify(why)}`)
    return null
  }
  if (row.fence === 'none') return toolFail(out)
  if (out.kind !== 'passed') return keep(`generator ${out.kind}: ${out.detail}`)
  try {
    const v = ratchetRegenVerdictOverBaseTree(
      readFileSync(file, 'utf8'),
      pre,
      blobAt(wt, target, row.path, i.env),
      () =>
        measureBaseTree({ repo: wt, rev: target, depsSource: wt }, row.path, i.env, bwt =>
          runGeneratedJsonRegen(row, bwt, i.env, i.say),
        ),
    )
    return v.kind === 'shrink-only' ? null : keep(`growth refused: ${v.growth.join(', ')}`)
  } catch (err) {
    return keep(`unjudgeable output: ${(err as Error).message}`)
  }
}

/** Regenerate + commit the stale merge-regenerated manifests of a branch landing on non-main `target`. */
export function regenTargetManifests(i: TargetManifestRegenInput): TargetManifestRegen {
  if (!deferUnwiredForTarget(i.target)) return { kind: 'strict-main' }
  const failed = (reason: string): TargetManifestRegen => {
    i.say(`${PREFIX}_FAILED target=${i.target} ${reason}`)
    return { kind: 'failed', reason: `manifest regen: ${reason}` }
  }
  const wt = i.attach()
  if (wt === null) return failed('worktree re-attach failed')
  try {
    const rows = staleRows(wt, i.target, i.env)
    if (rows.length === 0) return { kind: 'fresh' }
    const paths = rows.map(r => r.path)
    if (git(wt, ['status', '--porcelain', '--', ...paths], i.env).trim())
      return failed(`uncommitted edits in ${paths.join(', ')}`)
    for (const row of rows) {
      const problem = regenRow(wt, row, i.target, i)
      if (problem !== null) {
        git(wt, ['checkout', 'HEAD', '--', ...paths], i.env)
        if (problem.kind === 'violation')
          return failed(`${row.path}: generator failed: ${problem.note}`)
        const reason = `${row.path}: generator named no verdict (${problem.fault}): ${problem.detail}`
        i.say(`${PREFIX}_INFRA_FAULT target=${i.target} ${reason}`)
        return { kind: 'infra_fault', reason: `manifest regen: ${reason}` }
      }
    }
    const dirty = git(wt, ['diff', '--name-only', '-z', '--', ...paths], i.env)
      .split('\0')
      .filter(Boolean)
    if (dirty.length === 0) return { kind: 'fresh' }
    git(wt, ['add', '--', ...dirty], i.env)
    const subject = `${ENQUEUE_AUTOFIX_SUBJECT}: regen ${dirty.join(', ')} for ${i.target}`
    git(
      wt,
      [...BOT_IDENT, 'commit', '--no-verify', '-q', '-m', `${subject}\n\n${CO_AUTHOR}\n`],
      i.env,
    )
    const sha = git(wt, ['rev-parse', 'HEAD'], i.env).trim()
    i.say(`${PREFIX} target=${i.target} head=${sha.slice(0, 12)} paths=${dirty.join(',')}`)
    return { kind: 'committed', sha, paths: dirty }
  } catch (err) {
    return failed((err as Error).message)
  }
}
