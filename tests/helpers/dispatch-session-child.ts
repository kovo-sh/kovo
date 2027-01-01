/**
 * One dispatcher process of `dispatch-session-one-owner.test.ts`: the real claim, the real session tracker and real git,
 * driven by one command per stdin line; each prints one JSON line when done. `KILL_AT=n` ends the process with SIGKILL
 * right before its n-th write (files and `git worktree remove`) after the command `count`.
 */
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { dirname, join } from 'node:path'
import { createInterface } from 'node:readline'

const [repo = '', stream = '', model = ''] = process.argv.slice(2)
const env = process.env
const killAt = Number(env.KILL_AT ?? 0)
let writes = 0
let counting = false
const beforeWrite = () => {
  if (counting && ++writes === killAt) process.kill(process.pid, 'SIGKILL')
}
for (const name of ['writeFileSync', 'renameSync', 'rmSync', 'unlinkSync'] as const) {
  const real = fs[name] as (...a: unknown[]) => unknown
  Object.assign(fs, {
    [name]: (...a: unknown[]) => {
      beforeWrite()
      return real(...a)
    },
  })
}
syncBuiltinESMExports()

const { claimStreamJobs } = await import('../../scripts/lib/kovo-dispatch-repair-claim.mts')
const { createWorkerSessionTracker } = await import('../../scripts/lib/kovo-dispatch-resume.mts')

const say = (line: string) => void process.stderr.write(`${line}\n`)
const print = (v: unknown) => void fs.writeSync(1, `${JSON.stringify(v)}\n`)
const branch = `agents/${stream}`
const folder = join(repo, '..', 'worktrees', stream)
const transcript = join(repo, '..', `transcript-${process.pid}.jsonl`)
const log = join(repo, '..', `job-${process.pid}.log`)

/** Stands still right before the folder is removed, until the test creates `PAUSE`. */
function pause(): void {
  if (!env.PAUSE) return
  print({ at: 'remove' })
  const tick = new Int32Array(new SharedArrayBuffer(4))
  while (!fs.existsSync(env.PAUSE)) Atomics.wait(tick, 0, 0, 10)
}

const git = (cwd: string, args: readonly string[]) => {
  if (args[0] === 'worktree' && args[1] === 'remove') {
    pause()
    beforeWrite()
  }
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: r.stdout.trim(), stderr: r.stderr }
}
const tracker = createWorkerSessionTracker({
  env,
  git,
  say,
  isLocalCliModel: m => m === 'codex',
  localDisabled: () => false,
  abortExit: 130,
  remote: { remoteNode: () => ({ kind: 'online' }), dropRemoteSession: () => null },
  unavailableExit: 75,
  isPlacementRefusal: () => false,
})
const job = {
  stream,
  mode: 'implement',
  model,
  branch,
  autoMerge: true,
  baseSha: git(repo, ['rev-parse', 'main']).stdout,
  local: { worktree: folder },
  runBatchJob: { cmd: 'true' },
}
const plan = { repoRoot: repo, jobs: [job] }
let claims: ReturnType<typeof claimStreamJobs> | null = null

const commands: Record<string, () => unknown> = {
  claim: () => {
    claims = claimStreamJobs(plan, { jobs: [{ stream }] }, { env, say, planFor: () => plan })
    return claims.rows.length === 0
  },
  release: () => claims?.release(),
  arm: () => tracker.arm(plan),
  /** The worker ran here and kept its session: the job log names it. */
  work: () => {
    const sessionId = /=fresh:([0-9a-f-]+)/.exec(job.runBatchJob.cmd)?.[1]
    const facts = {
      kind: 'local',
      sessionId,
      node: 'local',
      worktreePath: folder,
      sessionFile: transcript,
    }
    fs.mkdirSync(dirname(transcript), { recursive: true })
    fs.writeFileSync(transcript, '{}\n')
    const b64 = Buffer.from(JSON.stringify(facts)).toString('base64')
    fs.writeFileSync(log, `[kovo-dispatch] WORKER_SESSION b64=${b64}\n`)
    return { transcript }
  },
  observe: () => tracker.observe({ name: stream, node: 'local', logPath: log }),
  settled: () => tracker.settled([{ stream, exit: 0 }]),
  close: () => tracker.close(),
  count: () => {
    counting = true
  },
}
print({ pid: process.pid })
for await (const line of createInterface({ input: process.stdin })) {
  const value = commands[line]!()
  print({ did: line, value: value ?? null })
}
