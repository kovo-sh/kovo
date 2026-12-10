/**
 * The pre-placement resume checkpoint never commits into a worktree whose stream repair claim is held by
 * another live process (RESUME_CHECKPOINT_SKIPPED_OWNED); a stale claim (dead pid) checkpoints as before,
 * and --dry-run never commits. The live owner is a real `flock` child holding the claim lock.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const kd = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/kovo-dispatch.mjs')).href
)) as Record<string, any>

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function setup(stream: string) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-ckpt-owner-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const wt = join(root, `wt-${stream}`)
  git(repo, 'worktree', 'add', '-q', '-b', `agents/${stream}`, wt)
  writeFileSync(join(wt, 'edit.txt'), 'live owner edits\n')
  writeFileSync(join(root, 'brief.md'), 'Do the thing.\n')
  const state = join(root, 'state')
  const lock = join(state, 'repair-claims', `${stream}.lock`)
  mkdirSync(dirname(lock), { recursive: true })
  return { root, repo, wt, state, lock }
}

async function dispatch(s: ReturnType<typeof setup>, stream: string, extra: string[] = []) {
  let err = ''
  const code = await kd.runKovoDispatch(
    ['--stream', stream, '--prompt-file', join(s.root, 'brief.md'), '--pool', 'auto', ...extra],
    {
      env: { ...process.env, KOVO_STATE_DIR: s.state, KOVO_POOL_OFF: '', CI: '' },
      cwd: s.repo,
      loadPoolConfig: () => ({}),
      runBatch: async () => ({ jobs: [] }),
      stdout: { write: () => true },
      stderr: { write: (c: string) => ((err += c), true) },
    },
  )
  return { code, err }
}

async function waitHeld(lock: string) {
  for (let i = 0; i < 200; i++) {
    const r = spawnSync('flock', ['-n', '-E', '75', lock, 'true'])
    if (r.status === 75) return
    await new Promise(ok => setTimeout(ok, 10))
  }
  throw new Error('flock holder never took the claim lock')
}

const subject = (s: ReturnType<typeof setup>, stream: string) =>
  git(s.repo, 'log', '-1', '--format=%s', `agents/${stream}`)

describe('resume checkpoint respects a live repair-claim owner', () => {
  it('skips the checkpoint while another live process holds the stream claim', async () => {
    const s = setup('own1')
    const sh = 'flock -n "$1" sleep 30 >/dev/null 2>&1 & echo $!'
    const holder = {
      pid: Number(spawnSync('sh', ['-c', sh, 'sh', s.lock], { encoding: 'utf8' }).stdout),
    }
    writeFileSync(`${s.lock}.owner`, `pid=${holder.pid}\n`)
    await waitHeld(s.lock)
    try {
      const r = await dispatch(s, 'own1')
      assert.match(
        r.err,
        new RegExp(`RESUME_CHECKPOINT_SKIPPED_OWNED stream=own1 owner=${holder.pid}`),
      )
      assert.doesNotMatch(r.err, /RESUME_AUTO_CHECKPOINT/)
      assert.equal(subject(s, 'own1'), 'init', 'no commit into the owned worktree')
      assert.ok(existsSync(join(s.wt, 'edit.txt')))
    } finally {
      process.kill(holder.pid, 'SIGKILL')
    }
  })

  it('a stale claim (dead pid, lock free) checkpoints as before', async () => {
    const s = setup('own2')
    writeFileSync(`${s.lock}.owner`, 'pid=999999999\n')
    const r = await dispatch(s, 'own2')
    assert.equal(r.code, 0, r.err)
    assert.match(r.err, /RESUME_AUTO_CHECKPOINT job=own2 .* committed=1/)
    assert.match(subject(s, 'own2'), /^wip\(own2\): resume-checkpoint/)
  })

  it('--dry-run never commits a checkpoint', async () => {
    const s = setup('own3')
    await dispatch(s, 'own3', ['--dry-run'])
    assert.equal(subject(s, 'own3'), 'init')
  })
})
