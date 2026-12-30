/**
 * The pool-node half of pool-op.mts: an operation's module ends with `poolOpMain(import.meta.url, run)`. Run as a script
 * (`node scripts/lib/<name>-op.mts <packed request>`) it hands `run` the request's working tree and input, and prints one
 * `KOVO_POOL_OP_ANSWER` line. Imported, it does nothing.
 *
 * The working tree is this checkout, or a scratch checkout of the requested commit with this checkout's dependencies.
 * Without those packages nothing runs: an operation could read a failed import as a finding. Any failure exits 1 without
 * an answer line: pool-op.mts reads that as no verdict.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { relative } from 'node:path'
import { pathToFileURL } from 'node:url'
import { hostPackagesMissing, linkWorktreeDeps } from './link-worktree-deps.mts'
import { closeTempWorktree, openTempWorktree } from './merge-infra-temp-worktree.mts'
import {
  packJson,
  POOL_OP_ANSWER,
  type PoolOpReply,
  type PoolOpRequest,
  questionId,
  unpackJson,
} from './pool-op-wire.mts'

const headOf = (cwd: string): string =>
  spawnSync('git', ['-C', cwd, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim()

type Ran<O> = Pick<PoolOpReply, 'code' | 'tree'> & { readonly value: O }

/** `run` in a checkout of `tree`: this one when it is already there. The commits are read before `run` can add one. */
async function inTree<O>(
  tree: string | null,
  run: (root: string) => O | Promise<O>,
): Promise<Ran<O>> {
  const here = process.cwd()
  if (hostPackagesMissing(here)) throw new Error(`${here} has no node_modules: no answer`)
  const code = headOf(here)
  if (tree === null || tree === code) return { code, tree, value: await run(here) }
  const opened = openTempWorktree(here, tree, 'kovo-pool-op-', process.env)
  if (!opened.ok) throw new Error(`checkout of ${tree}: ${opened.err}`)
  try {
    // A fresh checkout with a node_modules of its own took it from the commit: those are not the installed packages.
    const { node_modules: packages } = linkWorktreeDeps(here, opened.wt)
    if (packages !== 'linked')
      throw new Error(`node_modules of ${tree} not linked (${packages}): no answer`)
    const at = headOf(opened.wt)
    return { code, tree: at, value: await run(opened.wt) }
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
  const script = relative(process.cwd(), entry)
  const answer = async (): Promise<PoolOpReply> => {
    const packed = process.argv[2] ?? ''
    const { tree, input } = unpackJson(packed) as PoolOpRequest
    const ran = await inTree(tree, root => run(root, input as I))
    return { script, question: questionId(packed), ...ran }
  }
  // After evaluation: an operation may `require` modules that import this entry back.
  setImmediate(() =>
    answer().then(
      reply => void process.stdout.write(`${POOL_OP_ANSWER}${packJson(reply)}\n`),
      (err: unknown) => {
        process.stderr.write(`${(err as Error)?.stack ?? err}\n`)
        process.exitCode = 1
      },
    ),
  )
}
