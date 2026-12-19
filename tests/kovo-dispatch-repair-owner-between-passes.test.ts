/**
 * A `repair-owned` DAG wait (awaitRepairOwnedLanding): the owner process releases its stream claim between its
 * own passes (timeout -> auto-resume, escalation hop) and re-takes it. A free claim whose recorded holder process
 * is still alive is inconclusive: the waiter keeps waiting to the existing deadline (STILL_QUEUED) or until the
 * owner's ticket lands — never REPAIR_NO_LANDING. Only an ended holder process with no ticket is "owner done".
 *
 * Hermetic: temp KOVO_STATE_DIR queue + temp git repo + a real separate holder process driven by command files.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  REPAIR_NO_LANDING_DETAIL,
  awaitRepairOwnedLanding,
} from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLAIM_LIB = join(ROOT, 'scripts', 'lib', 'kovo-dispatch-repair-claim.mts')
const queue = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)) as Record<string, any>
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

function tmp(t: TestContext): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-repair-between-')))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** A live holder process: takes the claim, then obeys `<dir>/cmd` (`release` | `acquire`), acking in `<dir>/ack`. */
async function holder(t: TestContext, stateDir: string, stream: string) {
  const dir = tmp(t)
  const src = `
    const m = await import(${JSON.stringify(pathToFileURL(CLAIM_LIB).href)})
    const fs = await import('node:fs')
    const env = { KOVO_STATE_DIR: ${JSON.stringify(stateDir)} }
    let c = m.acquireRepairClaim(${JSON.stringify(stream)}, { env })
    fs.writeFileSync(${JSON.stringify(join(dir, 'ack'))}, c ? 'held' : 'busy')
    let seen = ''
    setInterval(() => {
      let cmd = ''
      try { cmd = fs.readFileSync(${JSON.stringify(join(dir, 'cmd'))}, 'utf8') } catch {}
      if (!cmd || cmd === seen) return
      seen = cmd
      if (cmd.startsWith('release')) { c?.release(); c = null }
      if (cmd.startsWith('acquire')) c = m.acquireRepairClaim(${JSON.stringify(stream)}, { env })
      fs.writeFileSync(${JSON.stringify(join(dir, 'ack'))}, cmd)
    }, 5)`
  const sh = spawnSync(
    'sh',
    ['-c', '"$0" --input-type=module -e "$1" >/dev/null 2>&1 & echo $!', process.execPath, src],
    { encoding: 'utf8' },
  )
  const pid = Number(sh.stdout.trim())
  assert.ok(pid > 0, sh.stderr)
  t.after(() => {
    if (alive(pid)) process.kill(pid, 'SIGKILL')
  })
  const ack = join(dir, 'ack')
  const waitAck = async (want: string) => {
    for (let i = 0; i < 400 && !(existsSync(ack) && readFileSync(ack, 'utf8') === want); i++)
      await sleep(5)
    assert.equal(readFileSync(ack, 'utf8'), want)
  }
  await waitAck('held')
  let n = 0
  const send = async (cmd: 'release' | 'acquire') => {
    const tagged = `${cmd} ${++n}`
    writeFileSync(join(dir, 'cmd'), tagged)
    await waitAck(tagged)
  }
  const exit = async () => {
    process.kill(pid, 'SIGTERM')
    for (let i = 0; i < 400 && alive(pid); i++) await sleep(5)
    assert.equal(alive(pid), false)
  }
  return { pid, send, exit }
}

function repo(t: TestContext) {
  const root = tmp(t)
  const git = (...a: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      cwd: root,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(root, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('branch', 'agents/up')
  return { root, tip: git('rev-parse', 'agents/up') }
}

function waitFor(t: TestContext, lockTimeoutMs: number) {
  const { root, tip } = repo(t)
  const stateDir = tmp(t)
  const env = { KOVO_STATE_DIR: stateDir }
  const log: string[] = []
  const run = () =>
    awaitRepairOwnedLanding(
      'up',
      { stream: 'up', branch: 'agents/up' },
      {
        repoRoot: root,
        env,
        say: l => log.push(l),
        now: Date.now,
        sleep: ms => sleep(Math.min(Number(ms), 10)),
        lockTimeoutMs,
        lockPollMs: 10,
      },
    )
  return { stateDir, env, tip, log, run, file: queue.queuePath(env) as string }
}

test('released between passes by a live owner: keeps waiting to the deadline (STILL_QUEUED), never no-landing', async t => {
  const w = waitFor(t, 400)
  const h = await holder(t, w.stateDir, 'up')
  await h.send('release') // e.g. the first pass timed out; the auto-resume pass has not re-claimed yet
  const r = await w.run()
  assert.equal(r.status, 'failed')
  assert.match(r.detail, /STILL_QUEUED agents\/up/)
  assert.notEqual(r.detail, REPAIR_NO_LANDING_DETAIL)
  assert.match(w.log.join('\n'), new RegExp(`owner claim released by live owner pid=${h.pid}`))
})

test('the owner re-claims for its resume pass and lands: the waiter resolves ok', async t => {
  const w = waitFor(t, 5_000)
  const h = await holder(t, w.stateDir, 'up')
  await h.send('release')
  const pending = w.run()
  await sleep(60)
  await h.send('acquire') // resume pass
  queue.enqueueBranch({ branch: 'agents/up', sha: w.tip, stream: 'up' }, { file: w.file })
  queue.markLanded('agents/up', w.tip, { file: w.file })
  const r = await pending
  assert.deepEqual([r.status, r.exit], ['ok', 0], r.detail)
})

test('clean twin: the holder process ended with no ticket -> REPAIR_NO_LANDING at once', async t => {
  const w = waitFor(t, 5_000)
  const h = await holder(t, w.stateDir, 'up')
  await h.send('release')
  await h.exit()
  const started = Date.now()
  const r = await w.run()
  assert.deepEqual([r.status, r.detail], ['failed', REPAIR_NO_LANDING_DETAIL])
  checkPerfBudget({
    file: import.meta.filename,
    name: 'repair-no-landing',
    ms: Date.now() - started,
    budgetMs: 2_000,
  })
})
