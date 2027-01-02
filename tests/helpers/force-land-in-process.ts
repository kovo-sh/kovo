/**
 * The operator force-land verb run in-process over `forceLandFixture`: a queue with one failed ticket that may
 * force-land, the verb with injected deps, and the real post-merge review start with only its child's spawn faked (no
 * test starts a review).
 */
import type { TestContext } from 'node:test'
import type { spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { writeFileSync } from 'node:fs'
import { buildTip } from '../../scripts/lib/merge-batch-build-tip.mts'
import type { PostMergeReview } from '../../scripts/lib/merge-batch-finish.mts'
import { type ForceLandDeps, forceLandCli } from '../../scripts/lib/merge-train-force-land.mts'
import { trainPush } from '../../scripts/lib/merge-train-git-facts.mts'
import { readQueue } from '../../scripts/lib/merge-train-queue-store.mts'
import { startPostMergeReview } from '../../scripts/lib/post-merge-review.mts'
import { forceLandFixture } from './force-land-fixture.ts'

export const FORCE_LAND_BRANCH = 'agents/tool'

/** A fixture whose queue holds one failed ticket that may force-land, its branch changing `files`. */
export function failedTicket(t: TestContext, files: Record<string, string>) {
  const s = forceLandFixture(t)
  const sha = s.head(FORCE_LAND_BRANCH, files)
  const ticket = {
    branch: FORCE_LAND_BRANCH,
    sha,
    state: 'failed',
    status: 'GATE_FAILED',
    logPath: s.redLog,
    failure: { logPath: s.redLog, failedTests: ['tests/sometimes-red.test.ts'] },
  }
  const q = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }
  writeFileSync(s.queueFile, `${JSON.stringify(q, null, 2)}\n`)
  return { ...s, sha, base: s.git(s.repo, 'rev-parse', 'main') }
}

/** The real post-merge review start with only its child's spawn injected: `children` holds what it would run. */
export function reviewStart() {
  const children: string[][] = []
  const spawnChild = ((_cmd: string, args: string[]) => {
    children.push(args)
    return Object.assign(new EventEmitter(), { unref: () => {}, pid: 4242 })
  }) as unknown as typeof spawn
  const run = () => ({ status: 1, stdout: '', stderr: '' })
  const scopeProbe = { env: {}, run, platform: 'darwin' as const }
  const start: PostMergeReview = range => startPostMergeReview(range, { spawnChild, scopeProbe })
  return { children, start }
}

/** The force-land verb in-process, with its env and its captured stderr. */
export async function forceLand(
  s: ReturnType<typeof failedTicket>,
  deps: Pick<ForceLandDeps, 'markLanded' | 'postMergeReview'> & Partial<ForceLandDeps>,
): Promise<{ code: number; err: string }> {
  const env: NodeJS.ProcessEnv = {
    ...{ KOVO_GATE_STATE_DIR: s.stateDir, KOVO_STATE_DIR: s.queueDir },
    ...{ KOVO_NO_OPUS_REVIEW: undefined, KOVO_REVIEW_QUEUE_FILE: undefined },
  }
  const saved = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]))
  const setEnv = (to: NodeJS.ProcessEnv) => {
    for (const [k, v] of Object.entries(to))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  }
  setEnv(env)
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => (
    lines.push(String(chunk)),
    true
  )) as never
  try {
    const code = await forceLandCli(
      { branch: FORCE_LAND_BRANCH, by: 'oncall', reason: 'r', repo: s.repo },
      {
        ...{ queueFile: s.queueFile, queueDir: s.queueDir, readQueue, push: trainPush },
        ...{ loadBuildTip: async () => buildTip, ...deps },
      },
    )
    return { code, err: lines.join('') }
  } finally {
    process.stderr.write = write
    setEnv(saved)
  }
}
