/**
 * kovo-dispatch --dag: a `repair-owned` node (its stream's repair claim held by another live process) is a
 * pending handoff, not a failure. The node waits on the stream's merge-train ticket and resolves its
 * dependents from the ticket's terminal state. Hermetic: temp KOVO_STATE_DIR queue, temp git repo, and a real
 * separate process holding the repair-claim flock.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLAIM_LIB = join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-repair-claim.mts')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const cli = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const queue = await load('scripts/lib/merge-train-queue.mjs')
const claim = await load('scripts/lib/kovo-dispatch-repair-claim.mts')

const roots: string[] = []
const holders: number[] = []
after(() => {
  for (const pid of holders) if (alive(pid)) process.kill(pid, 'SIGKILL')
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-repair-wait-')))
  roots.push(d)
  return d
}
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw err
  }
}

/** A separate live process holding `stream`'s repair claim until killed. */
async function holdClaim(stateDir: string, stream: string): Promise<number> {
  mkdirSync(stateDir, { recursive: true })
  const ready = join(stateDir, `${stream}.holder-ready`)
  const src = `
    const m = await import(${JSON.stringify(pathToFileURL(CLAIM_LIB).href)})
    const fs = await import('node:fs')
    const c = m.acquireRepairClaim(${JSON.stringify(stream)}, { env: { KOVO_STATE_DIR: ${JSON.stringify(stateDir)} } })
    fs.writeFileSync(${JSON.stringify(ready)}, c ? 'held' : 'busy')
    setInterval(() => {}, 1000)`
  const sh = spawnSync(
    'sh',
    ['-c', '"$0" --input-type=module -e "$1" >/dev/null 2>&1 & echo $!', process.execPath, src],
    { encoding: 'utf8' },
  )
  const pid = Number(sh.stdout.trim())
  assert.ok(pid > 0, sh.stderr)
  holders.push(pid)
  for (let i = 0; i < 300 && !existsSync(ready); i++) await sleep(10)
  assert.equal(readFileSync(ready, 'utf8'), 'held')
  return pid
}
async function release(pid: number) {
  process.kill(pid, 'SIGTERM')
  for (let i = 0; i < 300 && alive(pid); i++) await sleep(10)
  assert.equal(alive(pid), false, `holder ${pid} did not exit`)
}

/** Temp repo with `agents/up` at a fresh commit -> { repo, tip }. */
function repoWithBranch() {
  const repo = tmp()
  const git = (...a: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      cwd: repo,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('branch', 'agents/up')
  return { repo, tip: git('rev-parse', 'agents/up') }
}

const sink = () => {
  const o = { text: '' }
  return { o, w: { write: (c: string) => ((o.text += c), true) } }
}

/** Run `up -> down` where `up` settles with `upRow`; `during` runs while the DAG is in flight. */
async function runUpDown(repo: string, env: Rec, upRow: Rec, during: () => Promise<void>) {
  const nodes = dag.parseDagManifest(
    [
      { stream: 'up', promptFile: 'up.md' },
      { stream: 'down', promptFile: 'down.md', dependsOn: ['up'] },
    ],
    { baseDir: tmp(), normalizeJob: cli.normalizeJob },
  )
  const ran: string[] = []
  const err = sink()
  const run = dag.runDagDispatch(
    { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true },
    {
      planFor: (o: Rec) => ({
        repoRoot: repo,
        baseSha: 'b',
        jobs: [{ branch: `agents/${o.jobs[0].stream}` }],
      }),
      executePlan: async (_p: unknown, o: Rec) => {
        const stream = o.jobs[0].stream
        ran.push(stream)
        if (stream === 'up') return { exitCode: upRow.exit, rows: [upRow] }
        return { exitCode: 0, rows: [{ stream, exit: 0, detail: null }] }
      },
      leaseTouchedFiles: () => [],
      poolOk: () => true,
      env,
      stdout: sink().w,
      stderr: err.w,
      signalTarget: {},
      sleep: () => sleep(10),
    },
  )
  await during()
  const code = await run
  return { code, ran, log: err.o.text }
}

const ownedRow = {
  stream: 'up',
  mode: 'implement',
  branch: 'agents/up',
  exit: 3,
  detail: 'repair-owned',
}

describe('kovo-dispatch --dag repair-owned handoff', () => {
  it('(a) waits for the owner ticket to land, then runs dependents', async () => {
    const { repo, tip } = repoWithBranch()
    const stateDir = tmp()
    const env = { KOVO_STATE_DIR: stateDir }
    const file = queue.queuePath(env)
    const holder = await holdClaim(stateDir, 'up')
    const r = await runUpDown(repo, env, ownedRow, async () => {
      await sleep(80)
      queue.enqueueBranch({ branch: 'agents/up', sha: tip, stream: 'up' }, { file })
      await sleep(40)
      queue.markLanded('agents/up', tip, { file })
    })
    await release(holder)
    assert.equal(r.code, 0, r.log)
    assert.deepEqual(r.ran, ['up', 'down'])
    assert.match(r.log, /DAG_WAIT_REPAIR id=up branch=agents\/up/)
    assert.match(r.log, /DAG_REPAIR_RESOLVED id=up status=ok/)
    assert.doesNotMatch(r.log, /DAG_SKIP/)
  })

  it('(b) a failed owner ticket skips dependents with the upstream reason', async () => {
    const { repo, tip } = repoWithBranch()
    const stateDir = tmp()
    const env = { KOVO_STATE_DIR: stateDir }
    const file = queue.queuePath(env)
    const holder = await holdClaim(stateDir, 'up')
    const r = await runUpDown(repo, env, ownedRow, async () => {
      await sleep(80)
      queue.enqueueBranch({ branch: 'agents/up', sha: tip, stream: 'up' }, { file })
      queue.markFailed('agents/up', tip, { file, status: 'GATE_FAILED', reason: 'typecheck red' })
      await sleep(60)
      await release(holder)
    })
    assert.notEqual(r.code, 0)
    assert.deepEqual(r.ran, ['up'])
    assert.match(
      r.log,
      /DAG_REPAIR_RESOLVED id=up status=failed detail=merge-train: GATE_FAILED agents\/up — typecheck red/,
    )
    assert.match(r.log, /DAG_SKIP id=down reason=upstream-failed upstream=up/)
  })

  it('(c) a released claim with no ticket fails repair-owned-no-landing', async () => {
    const { repo } = repoWithBranch()
    const stateDir = tmp()
    const env = { KOVO_STATE_DIR: stateDir }
    const holder = await holdClaim(stateDir, 'up')
    const r = await runUpDown(repo, env, ownedRow, async () => {
      await sleep(80)
      await release(holder)
    })
    assert.notEqual(r.code, 0)
    assert.deepEqual(r.ran, ['up'])
    assert.match(r.log, new RegExp(`status=failed detail=${claim.REPAIR_NO_LANDING_DETAIL}`))
    assert.match(r.log, /DAG_SKIP id=down reason=upstream-failed upstream=up/)
  })

  it('(c2) a stale settled ticket for an older head does not count as the landing', async () => {
    const { repo, tip } = repoWithBranch()
    const stateDir = tmp()
    const env = { KOVO_STATE_DIR: stateDir }
    const file = queue.queuePath(env)
    const stale = 'f'.repeat(40)
    queue.enqueueBranch({ branch: 'agents/up', sha: stale, stream: 'up' }, { file })
    queue.markLanded('agents/up', stale, { file })
    assert.notEqual(stale, tip)
    const holder = await holdClaim(stateDir, 'up')
    const r = await runUpDown(repo, env, ownedRow, async () => {
      await sleep(60)
      await release(holder)
    })
    assert.deepEqual(r.ran, ['up'])
    assert.match(r.log, new RegExp(`status=failed detail=${claim.REPAIR_NO_LANDING_DETAIL}`))
  })

  it('(d) an ordinary failed upstream still skips immediately without waiting', async () => {
    const { repo } = repoWithBranch()
    const env = { KOVO_STATE_DIR: tmp() }
    const failed = { ...ownedRow, exit: 1, detail: 'merge-failed' }
    const r = await runUpDown(repo, env, failed, async () => {})
    assert.notEqual(r.code, 0)
    assert.deepEqual(r.ran, ['up'])
    assert.doesNotMatch(r.log, /DAG_WAIT_REPAIR/)
    assert.match(r.log, /DAG_SKIP id=down reason=upstream-failed upstream=up/)
  })
})
