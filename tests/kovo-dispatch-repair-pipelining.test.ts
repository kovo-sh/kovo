/**
 * kovo-dispatch merge repair: per-row pipelining (a bounced row repairs before a slow sibling settles) and
 * the single per-stream repair owner (real flock held by another live process -> REPAIR_SKIPPED_OWNED).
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

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const CLAIM_LIB = join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-repair-claim.mts')
const claim = (await import(pathToFileURL(CLAIM_LIB).href)) as Record<string, any>

const roots: string[] = []
const holders: number[] = []
after(() => {
  for (const pid of holders) if (alive(pid)) process.kill(pid, 'SIGKILL')
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-repair-claim-')))
  roots.push(d)
  return d
}
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

/**
 * A separate live process (detached via `sh -c '... &'`, so no async child handle here) holding `stream`'s
 * repair claim until killed; resolves its pid once it reports the claim held.
 */
async function holdClaim(stateDir: string, stream: string): Promise<{ pid: number }> {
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
    {
      encoding: 'utf8',
    },
  )
  const pid = Number(sh.stdout.trim())
  assert.ok(pid > 0, sh.stderr)
  holders.push(pid)
  for (let i = 0; i < 300 && !existsSync(ready); i++) await sleep(10)
  assert.equal(readFileSync(ready, 'utf8'), 'held')
  rmSync(ready)
  return { pid }
}
const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw err
  }
}
async function killed(h: { pid: number }) {
  process.kill(h.pid, 'SIGTERM')
  for (let i = 0; i < 300 && alive(h.pid); i++) await sleep(10)
  assert.equal(alive(h.pid), false, `holder ${h.pid} did not exit`)
}

describe('per-row repair pipelining', () => {
  it("a fast-bouncing row's repair starts before a slow sibling settles", async () => {
    const env = { KOVO_STATE_DIR: tmp() }
    const events: string[] = []
    const settle = async (job: { name: string; ms: number; detail: string | null }) => {
      await sleep(job.ms)
      events.push(`settled:${job.name}`)
      return { stream: job.name, mode: 'implement', exit: job.detail ? 1 : 0, detail: job.detail }
    }
    const repairRow = async (row: { stream: string }) => {
      events.push(`repair:${row.stream}`)
      return { exit: 0, detail: null, repaired: 1 }
    }
    const jobs = [
      { name: 'fast', ms: 5, detail: 'merge-failed' },
      { name: 'slow', ms: 200, detail: null },
    ]
    const rows = await claim.settleAndRepairRows(jobs, {
      settle,
      attempts: 2,
      repairRow,
      env,
      say: () => {},
    })
    assert.deepEqual(events, ['settled:fast', 'repair:fast', 'settled:slow'])
    assert.deepEqual(
      rows.map((r: any) => [r.stream, r.exit, r.repaired ?? 0]),
      [
        ['fast', 0, 1],
        ['slow', 0, 0],
      ],
      'rows keep job order and carry the repair result',
    )
  })

  it('never repairs read-only rows, non-merge failures, or with a zero budget', async () => {
    const env = { KOVO_STATE_DIR: tmp() }
    const repairRow = async () => assert.fail('no repair expected')
    const settle = async (r: any) => r
    const jobs = [
      { stream: 'a', mode: 'research', detail: 'merge-failed' },
      { stream: 'b', mode: 'implement', detail: 'dirty-worktree' },
    ]
    await claim.settleAndRepairRows(jobs, { settle, attempts: 2, repairRow, env })
    await claim.settleAndRepairRows([{ stream: 'c', mode: 'implement', detail: 'merge-failed' }], {
      settle,
      attempts: 0,
      repairRow,
      env,
    })
  })
})

describe('single repair owner per stream', () => {
  it('a claim held by another live process skips the repair with REPAIR_SKIPPED_OWNED', async () => {
    const stateDir = tmp()
    const env = { KOVO_STATE_DIR: stateDir }
    const holder = await holdClaim(stateDir, 'busy-s')
    const lines: string[] = []
    const rows = await claim.settleAndRepairRows(
      [{ stream: 'busy-s', mode: 'implement', detail: 'merge-failed', exit: 1 }],
      {
        settle: async (r: any) => r,
        attempts: 2,
        repairRow: async () => assert.fail('an owned stream is never repaired twice'),
        env,
        say: (l: string) => lines.push(l),
      },
    )
    assert.deepEqual(lines, [
      `[kovo-dispatch] REPAIR_SKIPPED_OWNED stream=busy-s owner=${holder.pid}`,
    ])
    assert.equal(rows[0].exit, 1)
    assert.equal(rows[0].repairSkipped, 'repair-owned')
    await killed(holder)
    const after = claim.acquireRepairClaim('busy-s', { env })
    assert.ok(after, 'the flock dies with its process: a crash never wedges the stream')
    after.release()
  })

  it('releases the claim after the repair (re-entrant within one process)', async () => {
    const stateDir = tmp()
    const env = { KOVO_STATE_DIR: stateDir }
    const r = await claim.withRepairClaim(
      'rel-s',
      async () => {
        const nested = claim.acquireRepairClaim('rel-s', { env })
        assert.ok(
          nested,
          'the owning process may re-enter (resume dispatch -> its own auto-repair)',
        )
        nested.release()
        return 7
      },
      { env },
    )
    assert.deepEqual(r, { owned: false, value: 7 })
    const holder = await holdClaim(stateDir, 'rel-s') // asserts 'held': the claim was released
    await killed(holder)
  })
})

describe('resume dispatch under the repair claim (real CLI)', () => {
  it('kovo-dispatch --stream <existing> skips without spawning while another process owns the stream', async () => {
    const root = tmp()
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    git('branch', 'agents/own-s')
    writeFileSync(join(root, 'brief.md'), 'Fix the formatting bounce on this stream.\n')
    const stateDir = join(root, 'state')
    const holder = await holdClaim(stateDir, 'own-s')
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--stream', 'own-s', '--prompt-file', join(root, 'brief.md'), '--pool', 'local'],
      {
        cwd: repo,
        encoding: 'utf8',
        timeout: 4000,
        env: {
          ...process.env,
          KOVO_STATE_DIR: stateDir,
          KOVO_TMPDIR: join(root, 'tmp'),
          KOVO_POOL_OFF: '',
          CI: '',
        },
      },
    )
    await killed(holder)
    assert.match(
      r.stderr,
      new RegExp(`REPAIR_SKIPPED_OWNED stream=own-s owner=${holder.pid}`),
      r.stderr,
    )
    assert.match(r.stdout, /own-s .*repair-owned/, r.stdout)
    assert.equal(r.status, 3, `${r.stdout}\n${r.stderr}`)
  })
})
