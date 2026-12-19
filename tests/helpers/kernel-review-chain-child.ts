/**
 * Test-only child-process runner for the REAL R3-05 review chain (`scripts/lib/kovo-dispatch-kernel-review.mjs`
 * `runKernelReviewChain`, no injected spawn). The chain is synchronous end to end (every session, gate and git step is
 * a `spawnSync`), so in-process cases cannot overlap: each blocks the test's event loop until its whole chain ends.
 * Suites run it through `runKernelReviewChainInChild(t, dir, { job, repoRoot, env })` instead: the SAME chain with the
 * SAME job and options, in its own `node` process (this file) under `spawnAsync` bound to `t.signal`, so the case
 * budget is the only clock and the child's whole process group is torn down with the test.
 *
 * A process per chain, never a worker thread of the test process: each chain issues ~150 synchronous spawns, and every
 * spawn forks the spawning process, copying its page tables under its single mmap lock. Chains on worker threads of the
 * ~550 MB test process paid that fork cost on every spawn and serialized their forks on one lock, so a gate host's CPU
 * contention was amplified into per-case timeouts; a small child owns its address space and forks cheaply.
 *
 * Wire: the child's env IS the chain's `env`; argv carries the repo root, the job (JSON) and a result path, and the
 * child writes `{ r, log, job }` there (its stdout/stderr stay the chain's own output). The chain records its
 * decisions on `job` (e.g. `kernelReviewRevisionsUsed`), so the mutated job is returned for the caller to copy back.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnAsync } from './spawn-async.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))
const SELF = fileURLToPath(import.meta.url)

type ChainJob = Record<string, unknown>
export interface ChainRequest {
  readonly job: ChainJob
  readonly repoRoot: string
  readonly env: NodeJS.ProcessEnv
}
export interface ChainResult {
  readonly r: Record<string, unknown>
  readonly log: string
  readonly job: ChainJob
}

/**
 * Run the review chain on `req.job` in a child process and resolve with its result, its `say` log (newline-joined)
 * and the mutated job. `dir` is the case's scratch dir (the result file lands there). Rejects when the child exits
 * non-zero (a thrown chain error, with its stderr) or the case's signal aborts it.
 */
export async function runKernelReviewChainInChild(
  t: Pick<TestContext, 'after' | 'signal'>,
  dir: string,
  req: ChainRequest,
): Promise<ChainResult> {
  const out = join(dir, 'kernel-review-chain-result.json')
  const argv = [SELF, req.repoRoot, JSON.stringify(req.job), out]
  const res = await spawnAsync(t, process.execPath, argv, {
    cwd: dir,
    env: req.env,
    signal: t.signal,
  })
  if (res.status !== 0) {
    throw new Error(
      `kernel review chain child exited ${String(res.status)} (signal ${String(res.signal)}):\n${res.stderr}`,
    )
  }
  return JSON.parse(readFileSync(out, 'utf8')) as ChainResult
}

// Child entry: `node kernel-review-chain-child.ts <repoRoot> <jobJson> <resultPath>`.
if (process.argv[1] === SELF) {
  const [repoRoot, jobJson, out] = process.argv.slice(2)
  if (!repoRoot || !jobJson || !out)
    throw new Error(`usage: node ${SELF} <repoRoot> <jobJson> <resultPath>`)
  const krv = (await import(
    pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
  )) as {
    runKernelReviewChain: (
      job: ChainJob,
      deps: { repoRoot: string; env: NodeJS.ProcessEnv; say: (line: string) => void },
    ) => Record<string, unknown>
  }
  const job = JSON.parse(jobJson) as ChainJob
  const lines: string[] = []
  const r = krv.runKernelReviewChain(job, {
    repoRoot,
    env: process.env,
    say: line => lines.push(line),
  })
  writeFileSync(out, JSON.stringify({ r, log: lines.join('\n'), job } satisfies ChainResult))
}
