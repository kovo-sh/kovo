/**
 * The pool-node half of pool-op.mts: an operation's module ends with `poolOpMain(import.meta.url, run)`. Run as a script
 * (`node scripts/lib/<name>-op.mts <packed request>`) it hands `run` the request's working tree and input, and prints one
 * `KOVO_POOL_OP_ANSWER` line. Imported, it does nothing.
 *
 * The working tree is this checkout, or a scratch checkout of the requested commit with this checkout's dependencies.
 * Any failure exits 1 without an answer line: pool-op.mts reads that as no verdict.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { closeTempWorktree, openTempWorktree } from './merge-infra-temp-worktree.mts'
import { packJson, POOL_OP_ANSWER, type PoolOpRequest, unpackJson } from './pool-op-wire.mts'

/** `run` in a checkout of `tree`: this one when it is already there. */
async function inTree<O>(tree: string | null, run: (root: string) => O | Promise<O>): Promise<O> {
  const here = process.cwd()
  const head = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim()
  if (tree === null || tree === head) return run(here)
  const opened = openTempWorktree(here, tree, 'kovo-pool-op-', process.env)
  if (!opened.ok) throw new Error(`checkout of ${tree}: ${opened.err}`)
  try {
    linkWorktreeDeps(here, opened.wt)
    return await run(opened.wt)
  } finally {
    closeTempWorktree(here, opened.wt, process.env)
  }
}

export function poolOpMain<I, O>(
  moduleUrl: string,
  run: (root: string, input: I) => O | Promise<O>,
): void {
  const entry = process.argv[1]
  if (!entry || !existsSync(entry) || moduleUrl !== pathToFileURL(realpathSync(entry)).href) return
  const answer = async () => {
    const { tree, input } = unpackJson(process.argv[2] ?? '') as PoolOpRequest
    return inTree(tree, root => run(root, input as I))
  }
  // After evaluation: an operation may `require` modules that import this entry back.
  setImmediate(() =>
    answer().then(
      value => void process.stdout.write(`${POOL_OP_ANSWER}${packJson(value)}\n`),
      (err: unknown) => {
        process.stderr.write(`${(err as Error)?.stack ?? err}\n`)
        process.exitCode = 1
      },
    ),
  )
}
