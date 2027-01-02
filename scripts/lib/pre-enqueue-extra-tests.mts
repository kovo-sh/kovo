/**
 * The extra files of a pre-queue check whose branch has an open merge-gate failure of its own (gate-failure-history.mts
 * `hasOpenGateFailure`): the affected tests its budget leaves to the merge gate (`ShardPlan.extra`). A gate ends at its
 * first failing files, so the next gate of such a branch often fails on other files, one repair at a time.
 *
 *   - Where: on tests-only machines alone, once the check has handed out its own files. One look takes every machine that is
 *     free then. Without one nothing runs, and nothing is waited for.
 *   - How: as a coding session's files (session-tests-broker.mts) run there: one batch of as many files as the machine has
 *     free cores after the other, nearest to the change first. A failing file stops nothing.
 *   - Until: a merge gate or another check waits for such a machine (`machinesWanted`), or the extra files have taken as
 *     long as the check still has: a second run of them then always fits into its time.
 *   - Verdict: a file that failed there gets the second run of any other file of the check (`secondRun`), and that one
 *     counts. Whatever else a machine did not prove, or never got, stays with the merge gate: no fault here is one of the check.
 */
import { join } from 'node:path'
import { machinesWanted, openTestsOnlySide, runOnMachine } from './tests-only-gate.mts'
import type { OpenFile } from './tests-only-failures.mts'
import type { ShardHandle } from './remote-sharded-gate.mts'
import { newStreamGateId, streamToken } from './pre-enqueue-shard-run.mts'

export interface ExtraFiles {
  /** Files a machine gave a result for. */
  readonly ran: number
  readonly of: number
}

export async function runExtraTests(o: {
  readonly req: { readonly repo: string; readonly main: string; readonly merged: string }
  readonly files: readonly string[]
  /** The run logs go here. */
  readonly dir: string
  /** When the whole check has to be over (`performance.now`). */
  readonly endsAt: number
  readonly signal: AbortSignal
  spawn(argv: readonly string[], logPath: string): ShardHandle
  /** Run the files that failed on `node` again; settles with the verdict recorded. */
  secondRun(
    first: {
      readonly node: { readonly node: string; readonly host: string }
      readonly files: readonly string[]
    },
    failed: readonly OpenFile[],
  ): Promise<unknown>
  readonly say: (line: string) => void
}): Promise<ExtraFiles> {
  const { req, signal, say } = o
  const since = performance.now()
  let ran = 0
  const fault = (err: unknown) => say(`PRE_ENQUEUE_EXTRA_FAULT (${String(err)}): left to the gate`)
  const over = () => {
    const now = performance.now()
    if (signal.aborted || now - since >= o.endsAt - now) return true
    try {
      return machinesWanted(process.env)
    } catch (err) {
      fault(err)
      return true
    }
  }
  const run = async () => {
    const range = { repo: req.repo, baseSha: req.main, tipSha: req.merged, baseRef: 'main' }
    const side = await openTestsOnlySide(range, { files: o.files }, say)
    const queue = side ? o.files.filter(side.may) : []
    if (!side || queue.length === 0 || over()) return
    const nodes = await side.place([], 'every')
    const gate = newStreamGateId()
    const share = async (node: (typeof nodes)[number], k: number) => {
      const batch = () => (over() ? [] : queue.splice(0, Math.max(1, Math.floor(node.capacity))))
      const head = batch()
      if (head.length === 0) return node.release()
      const logPath = join(o.dir, `extra-${k}.log`)
      const { handed, open } = await runOnMachine({
        ...{ side, node, head, logPath, onList: null, token: streamToken(gate, k) },
        more: () => {
          const files = batch()
          return files.length ? files : null
        },
        spawn: argv => {
          if (signal.aborted) throw new Error('the check is over')
          const handle = o.spawn(argv, logPath)
          const cancel = () => handle.cancel()
          signal.addEventListener('abort', cancel)
          void handle.done.then(() => signal.removeEventListener('abort', cancel))
          return handle
        },
      })
      const of = (why: OpenFile['why']) => open.filter(f => f.why === why)
      const failed = of('failed')
      ran += handed.length - of('unrun').length
      say(
        `PRE_ENQUEUE_EXTRA node=${node.name} handed=${handed.length} failed=${failed.length} ` +
          `skipped=${of('skipped').length} unrun=${of('unrun').length}`,
      )
      if (failed.length && !signal.aborted)
        await o.secondRun({ node: { node: node.name, host: node.host }, files: handed }, failed)
    }
    await Promise.all(nodes.map((node, i) => share(node, i + 1).catch(fault)))
  }
  await run().catch(fault)
  return { ran, of: o.files.length }
}
