#!/usr/bin/env node
/**
 * `replayOwnChange` (kovo-dispatch-dag-early-replay.mts) in an awaited child (merge-train-kernel-review-child.mts
 * `runTrainChild`): a generated-JSON resolution runs row tools that block their process, up to a whole pool capacity wait.
 * The dispatcher's event loop (pool-lease heartbeats, SIGTERM, sibling DAG nodes) keeps running meanwhile. A child that
 * ends without a result is a fault, never a conflict.
 *
 * CLI (this module's own child): kovo-dispatch-dag-early-replay-child.mts <request JSON>; the result JSON on stdout.
 */
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { plainGit } from './kovo-dispatch-dag-early-record.mts'
import {
  replayOwnChange,
  type Replay,
  type ReplayInput,
} from './kovo-dispatch-dag-early-replay.mts'
import { childVerdict, foldInfraVerdict } from './merge-infra-verdict.mts'
import { runTrainChild } from './merge-train-kernel-review-child.mts'

const SELF = fileURLToPath(import.meta.url)

type Request = Omit<ReplayInput, 'env'>

export async function replayOwnChangeInChild(
  at: Request,
  env: ReplayInput['env'],
  say: (line: string) => void,
): Promise<Replay> {
  const end = await runTrainChild({
    argv: [process.execPath, SELF, JSON.stringify(at)],
    cwd: process.cwd(),
    env,
    say,
    stop: null,
  })
  const read = (code: number): Replay | null => {
    if (code !== 0) return null
    try {
      return JSON.parse(end.stdout) as Replay
    } catch {
      return null // no result printed: inconclusive, with the raw output below
    }
  }
  return foldInfraVerdict<Replay, Replay>(childVerdict(end.exit, 'early-start replay', read), {
    conclusive: r => r,
    inconclusive: (_fault, detail) => ({
      kind: 'fault',
      detail: `${detail}: ${end.tail || '(no output)'}`,
    }),
  })
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  const at = JSON.parse(process.argv[2] ?? '') as Request
  process.stdout.write(
    `${JSON.stringify(replayOwnChange(plainGit, { ...at, env: process.env }))}\n`,
  )
}
