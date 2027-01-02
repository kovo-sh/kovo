/**
 * Lifetime of the `/dev/shm/kovo*` dirs: a SIGKILLed owner's dirs go with the next sweep (the test runners' and the
 * worker backend's), a live owner's stay, and a dir without a recorded owner goes only when nothing can still own it.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pidStartTime } from '../scripts/lib/file-lock.mts'
import { sweepDeadShmDirs } from '../scripts/lib/dead-shm-dirs.mts'
import { currentPidNamespace } from '../src/server/runtime/sandbox/worker-backend-owner.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const SHM = '/dev/shm'
const skip =
  existsSync(SHM) && currentPidNamespace() === 'pid:[4026531836]'
    ? false
    : 'needs /dev/shm and the initial PID namespace'

/** A dir on disk (never tmpfs), so the harnesses take `/dev/shm`. */
function diskDir(t: TestContext): string {
  mkdirSync(join(REPO, '.kovo'), { recursive: true })
  const dir = mkdtempSync(join(REPO, '.kovo', 'shm-owner-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Start a process running `body`, which calls `ready()` once its dirs exist and then stays; its kill and its dirs. */
async function owner(t: TestContext, body: string) {
  const tmp = diskDir(t)
  const pidFile = join(tmp, 'pid')
  const prelude = `import { writeFileSync } from 'node:fs'
const ready = () => { writeFileSync(${JSON.stringify(pidFile)}, process.pid + '\\n'); setInterval(() => {}, 1000) }
`
  let ended = false
  const run = spawnAsync(t, process.execPath, ['--input-type=module', '-e', prelude + body], {
    cwd: REPO,
    env: { ...process.env, TMPDIR: tmp, NODE_OPTIONS: '' },
    signal: t.signal,
  }).finally(() => (ended = true))
  const written = () => (existsSync(pidFile) ? readFileSync(pidFile, 'utf8') : '')
  while (!ended && !written().endsWith('\n')) await delay(20)
  if (ended) assert.fail(`the owner exited before it made its dirs: ${JSON.stringify(await run)}`)
  const pid = Number(written())
  const tag = `-${pid}-${pidStartTime(pid)}-`
  const dirs = () => readdirSync(SHM).filter(name => name.includes(tag))
  t.after(() => dirs().forEach(d => rmSync(join(SHM, d), { recursive: true, force: true })))
  const kill = async () => {
    process.kill(pid, 'SIGKILL')
    await run
  }
  return { kill, dirs }
}

const at = (path: string) => JSON.stringify(join(REPO, path))
const MAKERS = {
  'kovo-sim-scan': `const { simulateScan } = await import(${at('tests/sim/sim-scan.ts')})
await simulateScan({ seed: 1, twin: 'vulnerable', profiles: [{ id: 'lead' }], budgetUsd: 5, maxDurationMs: 3_600_000,
  openModel: () => new Promise(() => { ready() }) })`,
  'kovo-seam-scan': `const m = await import(${at('tests/helpers/seam-scan-runtime.ts')})
await m.createSeamScanSharedHost(); ready()`,
  'kovo-seam-pool': `const m = await import(${at('tests/helpers/quirk-kit/seam-pool.ts')})
await m.createSeamPool(); ready()`,
}

describe('recorded owner', { skip, concurrency: true }, () => {
  for (const [prefix, body] of Object.entries(MAKERS))
    test(`${prefix}: a live owner's dir stays, a SIGKILLed owner's goes`, async t => {
      const { kill, dirs } = await owner(t, body)
      const made = dirs()
      assert.ok(
        made.some(name => name.startsWith(prefix)),
        `made ${made.join(' ')}`,
      )
      await sweepDeadShmDirs()
      assert.deepEqual(dirs(), made)
      await kill()
      assert.deepEqual(dirs(), made, 'nothing removed them at the kill')
      await sweepDeadShmDirs()
      assert.deepEqual(dirs(), [])
    })

  test('kovo-ipc: the worker backend itself removes what a killed scan left', async t => {
    const sweep = async () => {
      const { removeDeadIpcDirs } = await import('../src/server/runtime/sandbox/owned-shm-dir.ts')
      removeDeadIpcDirs()
    }
    // A container create that never settles: the dir is mounted, the session not yet open.
    const { kill, dirs } = await owner(
      t,
      `const { LinuxWorkerBackend } = await import(${at('src/server/runtime/sandbox/worker-backend.ts')})
const docker = async args => args[1] === 'create'
  ? await new Promise(() => { ready() }) : ''
await new LinuxWorkerBackend({ dockerRunner: docker, imageId: 'sha256:x', sourceHash: 'x' })
  .openSession('a', new AbortController().signal)`,
    )
    const made = dirs()
    assert.match(made.join(' '), /^kovo-ipc-\S+$/)
    await sweep()
    assert.deepEqual(dirs(), made)
    await kill()
    await sweep()
    assert.deepEqual(dirs(), [])
  })
})

describe('no recorded owner', { skip }, () => {
  /** A scratch root with one unrecorded dir, and a `/proc` with one process started `startedSec` after the epoch. */
  function plant(t: TestContext, startedSec: number) {
    const base = mkdtempSync(join(tmpdir(), 'kovo-shm-plant-'))
    t.after(() => rmSync(base, { recursive: true, force: true }))
    const [root, proc, elsewhere] = [join(base, 'shm'), join(base, 'proc'), join(base, 'app')]
    const dir = join(root, 'kovo-seam-scan-abc123')
    const pid = join(proc, '4242')
    for (const d of [dir, join(pid, 'fd'), elsewhere]) mkdirSync(d, { recursive: true })
    writeFileSync(join(proc, 'stat'), `cpu 0\nbtime ${startedSec}\n`)
    writeFileSync(join(pid, 'stat'), `4242 (node) S ${'0 '.repeat(18)}0 0\n`)
    writeFileSync(join(pid, 'cmdline'), 'node\0server.mjs\0')
    writeFileSync(join(pid, 'mountinfo'), '28 35 0:26 / /proc rw - proc proc rw\n')
    symlinkSync('/usr/bin/node', join(pid, 'exe'))
    return { host: { root, proc }, dir, pid, elsewhere }
  }
  const now = () => Math.floor(Date.now() / 1000)
  const [LATER, EARLIER] = [3600, -3600]

  test('older than every live Kovo process: removed', async t => {
    const p = plant(t, now() + LATER)
    symlinkSync(REPO, join(p.pid, 'cwd'))
    await sweepDeadShmDirs(p.host)
    assert.equal(existsSync(p.dir), false)
  })

  for (const [what, cwd] of [
    ['runs in a checkout', REPO],
    ['lost its checkout', '/gone/wt (deleted)'],
  ] as const)
    test(`a live Kovo process that ${what} is older: kept`, async t => {
      const p = plant(t, now() + EARLIER)
      symlinkSync(cwd, join(p.pid, 'cwd'))
      await sweepDeadShmDirs(p.host)
      assert.ok(existsSync(p.dir))
    })

  test('an older node process that is not Kovo does not keep it; one naming a Kovo script does', async t => {
    // Outside this repo, whatever TMPDIR is.
    for (const [args, kept] of [
      ['/usr/bin/env', false],
      [join(REPO, 'scripts/cli.ts'), true],
      ['/gone/scripts/cli.ts', true],
    ] as const) {
      const p = plant(t, now() + EARLIER)
      symlinkSync('/', join(p.pid, 'cwd'))
      writeFileSync(join(p.pid, 'cmdline'), `node\0${args}\0`)
      await sweepDeadShmDirs(p.host)
      assert.equal(existsSync(p.dir), kept, args)
    }
  })

  for (const use of ['file', 'cwd', 'mount'] as const)
    test(`in use (${use}): kept`, async t => {
      const p = plant(t, now() + LATER)
      symlinkSync(use === 'cwd' ? p.dir : '/', join(p.pid, 'cwd'))
      if (use === 'file') symlinkSync(join(p.dir, 'db'), join(p.pid, 'fd', '7'))
      if (use === 'mount')
        writeFileSync(
          join(p.pid, 'mountinfo'),
          '9 8 0:27 /kovo-seam-scan-abc123 /kovo-ipc rw - tmpfs shm rw\n',
        )
      await sweepDeadShmDirs(p.host)
      assert.ok(existsSync(p.dir))
    })
})
