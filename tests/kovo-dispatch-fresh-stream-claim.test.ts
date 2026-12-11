/**
 * kovo-dispatch: a FRESH implement dispatch (no agents/<stream> yet) takes the same per-stream claim as a resume or
 * repair, so a concurrent dispatcher for that stream sees the new worktree as owned and never commits into it.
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

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-fresh-claim-')))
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

/** Separate process that tries `stream`'s claim once: 'held' (it got it) or 'busy' (another live process owns it). */
function probeFromOtherProcess(stateDir: string, stream: string): string {
  const src = `
    const m = await import(${JSON.stringify(pathToFileURL(CLAIM_LIB).href)})
    const c = m.acquireRepairClaim(${JSON.stringify(stream)}, { env: { KOVO_STATE_DIR: ${JSON.stringify(stateDir)} } })
    process.stdout.write(c ? 'held' : 'busy')`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 4000,
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout
}

/** Detached live process holding `stream`'s claim until killed (the first dispatcher, mid-flight). */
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
  for (let i = 0; i < 300 && !existsSync(ready); i++) await sleep(10)
  assert.equal(readFileSync(ready, 'utf8'), 'held')
  return pid
}
async function kill(pid: number) {
  process.kill(pid, 'SIGTERM')
  for (let i = 0; i < 300 && alive(pid); i++) await sleep(10)
  assert.equal(alive(pid), false, `holder ${pid} did not exit`)
}

const job = (stream: string, mode = 'implement') => ({
  stream,
  mode,
  model: 'm',
  branch: mode === 'implement' ? `agents/${stream}` : null,
})

describe('claimStreamJobs: fresh implement dispatches are claimed too', () => {
  it('holds the claim for a fresh stream until release (a second process sees it owned)', async () => {
    const stateDir = tmp()
    const env = { KOVO_STATE_DIR: stateDir }
    const m = (await import(pathToFileURL(CLAIM_LIB).href)) as Record<string, any>
    const plan = { jobs: [job('fresh-a'), job('look-r', 'research')] }
    const opts = { jobs: plan.jobs.map(j => ({ stream: j.stream })) }
    const gate = m.claimStreamJobs(plan, opts, {
      planFor: () => assert.fail('nothing refused'),
      env,
    })
    assert.equal(gate.plan, plan)
    assert.deepEqual(gate.rows, [])
    assert.equal(
      probeFromOtherProcess(stateDir, 'fresh-a'),
      'busy',
      'fresh implement stream is owned',
    )
    assert.equal(probeFromOtherProcess(stateDir, 'look-r'), 'held', 'read-only modes never claim')
    gate.release()
    assert.equal(
      probeFromOtherProcess(stateDir, 'fresh-a'),
      'held',
      'released once the dispatch is done',
    )
  })

  it('refuses a fresh stream another live process owns and re-plans the rest', async () => {
    const stateDir = tmp()
    const env = { KOVO_STATE_DIR: stateDir }
    const m = (await import(pathToFileURL(CLAIM_LIB).href)) as Record<string, any>
    const holder = await holdClaim(stateDir, 'busy-f')
    try {
      const plan = { jobs: [job('busy-f'), job('free-f')] }
      const opts = { jobs: plan.jobs.map(j => ({ stream: j.stream })) }
      const lines: string[] = []
      const replanned: string[][] = []
      const gate = m.claimStreamJobs(plan, opts, {
        planFor: (o: typeof opts) => {
          replanned.push(o.jobs.map(j => j.stream))
          return { jobs: [job('free-f')] }
        },
        env,
        say: (l: string) => lines.push(l),
      })
      assert.deepEqual(lines, [
        `[kovo-dispatch] REPAIR_SKIPPED_OWNED stream=busy-f owner=${holder}`,
      ])
      assert.deepEqual(replanned, [['free-f']])
      assert.deepEqual(
        gate.rows.map((r: any) => [r.stream, r.exit, r.detail]),
        [['busy-f', 3, 'repair-owned']],
      )
      gate.release()
    } finally {
      await kill(holder)
    }
  })
})

describe('fresh implement dispatch under the stream claim (real CLI)', () => {
  function freshRepo() {
    const root = tmp()
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
        encoding: 'utf8',
      })
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    writeFileSync(join(root, 'brief.md'), 'Tidy the README wording on this stream.\n')
    return { root, repo, stateDir: join(root, 'state') }
  }
  const dispatch = (root: string, repo: string, stateDir: string, stream: string) =>
    spawnSync(
      process.execPath,
      [SCRIPT, '--stream', stream, '--prompt-file', join(root, 'brief.md'), '--pool', 'local'],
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
  const branchExists = (repo: string, stream: string) =>
    spawnSync('git', ['-C', repo, 'rev-parse', '--verify', '-q', `refs/heads/agents/${stream}`])
      .status === 0

  it('skips without creating agents/<stream> while another dispatcher owns the fresh stream', async () => {
    const { root, repo, stateDir } = freshRepo()
    assert.equal(branchExists(repo, 'new-s'), false)
    const holder = await holdClaim(stateDir, 'new-s')
    let r
    try {
      r = dispatch(root, repo, stateDir, 'new-s')
    } finally {
      await kill(holder)
    }
    assert.match(
      r.stderr,
      new RegExp(`REPAIR_SKIPPED_OWNED stream=new-s owner=${holder}`),
      r.stderr,
    )
    assert.match(r.stdout, /new-s .*repair-owned/, r.stdout)
    assert.equal(r.status, 3, `${r.stdout}\n${r.stderr}`)
    assert.equal(
      branchExists(repo, 'new-s'),
      false,
      'no worktree/branch was set up for the owned stream',
    )
  })

  it('clean twin: an unowned fresh stream is dispatched (never repair-owned) and the claim is released', () => {
    const { root, repo, stateDir } = freshRepo()
    const r = dispatch(root, repo, stateDir, 'solo-s')
    assert.doesNotMatch(r.stderr, /REPAIR_SKIPPED_OWNED/, r.stderr)
    assert.doesNotMatch(r.stdout, /repair-owned/, r.stdout)
    assert.notEqual(r.status, 3, `${r.stdout}\n${r.stderr}`)
    assert.equal(
      probeFromOtherProcess(stateDir, 'solo-s'),
      'held',
      'the dispatcher released its claim on exit',
    )
  })
})
