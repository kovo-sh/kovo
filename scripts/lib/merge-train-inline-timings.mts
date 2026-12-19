/**
 * The composed batch tip's generated-JSON fold (merge-train-generated-reset.mts): every rebuilt row's changed file is
 * written as a blob and folded into the tip through a private index (`read-tree` + `update-index` + `write-tree`):
 *   - `train` tip (a merge commit merge-batch `buildTip` composed in this pass): the merge commit is re-issued with
 *     the same parents and message plus the rebuilt-path line, so no extra `chore(merge-train)` commit lands;
 *   - `branch` tip (a fast-forward to a branch's own sha, or the CLI): branch shas stay ancestors, so ONE commit with
 *     the train's regen subject goes on top (merge-batch composes a merge commit for every non-fast-forward batch).
 * The fast-test timing seed is never folded here: the train no longer re-syncs it per batch (its measured refresh,
 * fast-test-timings-refresh.mts, is its one writer). Git failures throw; the caller fails closed
 * (`GENERATED_RESET_FAILED`).
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'

type Env = Record<string, string | undefined>
/** A git call returning stdout; throws on a non-zero exit (merge-train-generated-reset.mts `gitOk`). */
export type GitOk = (cwd: string, args: readonly string[], env: Env) => string
/** Who authored the composed tip: `train` = a merge commit of this compose pass (re-issuable); `branch` = not ours. */
export type TipOwner = 'train' | 'branch'

/**
 * `tip` with each `files` path set to its text (tip's own file mode kept), committed per `owner` (module doc); the
 * new sha. merge-train-generated-reset.mts folds every rebuilt row through here.
 */
export function foldBlobsIntoTip(
  gitOk: GitOk,
  c: { readonly repo: string; readonly tip: string; readonly env: Env; readonly owner: TipOwner },
  files: readonly { readonly path: string; readonly text: string }[],
  commit: { readonly subject: string; readonly body: string },
): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(c.env), 'kovo-inline-seed-'))
  try {
    const idx = { ...c.env, GIT_INDEX_FILE: join(dir, 'index') }
    gitOk(c.repo, ['read-tree', c.tip], idx)
    for (const [i, { path, text }] of files.entries()) {
      const file = join(dir, `blob-${i}`)
      writeFileSync(file, text)
      const blob = gitOk(c.repo, ['hash-object', '-w', file], c.env).trim()
      const entry = gitOk(c.repo, ['ls-tree', c.tip, '--', path], c.env).trim()
      const mode = entry.split(' ')[0]
      if (!entry || !mode) throw new Error(`${path}: not tracked at ${c.tip.slice(0, 12)}`)
      gitOk(c.repo, ['update-index', '--cacheinfo', `${mode},${blob},${path}`], idx)
    }
    const tree = gitOk(c.repo, ['write-tree'], idx).trim()
    switch (c.owner) {
      case 'train': {
        const [, ...parents] = gitOk(c.repo, ['rev-list', '--parents', '-n', '1', c.tip], c.env)
          .trim()
          .split(' ')
        const message = gitOk(c.repo, ['log', '-1', '--format=%B', c.tip], c.env).trimEnd()
        const args = [
          'commit-tree',
          tree,
          ...parents.flatMap(p => ['-p', p]),
          '-m',
          message,
          '-m',
          commit.body,
        ]
        return gitOk(c.repo, args, c.env).trim()
      }
      case 'branch':
        return gitOk(
          c.repo,
          ['commit-tree', tree, '-p', c.tip, '-m', commit.subject, '-m', commit.body],
          c.env,
        ).trim()
      default: {
        const never: never = c.owner
        throw new Error(`unknown tip owner ${JSON.stringify(never)}`)
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
