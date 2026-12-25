/**
 * Real-process cancel of pre-enqueue's static lanes (`scripts/lib/pre-enqueue-static-launch.mts`): the lanes run in their
 * own process groups, so when the owning `pre-enqueue-check.mts tree --checks-only` process dies (plan overlap
 * `child.kill()`, remote-gate group kill, SIGKILL) each lane must notice, stop, and remove the run's temp root. Survivors
 * are read from `/proc` (cwd / open files under the fixture), so the settle wait's `head` counts too.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TREE_CLI = join(REPO, 'scripts/lib/pre-enqueue-check.mts')
/** One check per lane, so several lanes clean up one temp root at once. */
const CHECKS = ['check-slow-a', 'check-slow-b', 'check-slow-c', 'check-slow-d']
const RUN_ROOT = /^kovo-pre-enqueue-static-/

/** Live processes whose cwd or an open file sits under `dir`, as `<pid> <command line>`. */
function holders(dir: string): string[] {
  const link = (p: string) => {
    try {
      return readlinkSync(p)
    } catch {
      return '' // the process or fd is already gone, or belongs to another user
    }
  }
  return readdirSync('/proc')
    .filter(p => /^\d+$/.test(p))
    .flatMap(pid => {
      try {
        const fds = readdirSync(`/proc/${pid}/fd`).map(fd => `/proc/${pid}/fd/${fd}`)
        if (![`/proc/${pid}/cwd`, ...fds].some(p => link(p).startsWith(`${dir}/`))) return []
        return [`${pid} ${readFileSync(`/proc/${pid}/cmdline`, 'utf8').replaceAll('\0', ' ')}`]
      } catch {
        return [] // exited during the scan, or another user's process
      }
    })
}

async function until(what: string, ms: number, done: () => boolean, state: () => string) {
  const deadline = Date.now() + ms
  while (!done()) {
    if (Date.now() > deadline) assert.fail(`${what} not reached in ${ms}ms: ${state()}`)
    await delay(20)
  }
}

/** Start the real checks process over a one-check-per-lane registry; each check records its pid, then runs `body`. */
function startChecks(t: TestContext, body: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-static-orphans-'))
  const wt = join(dir, 'wt')
  const temp = join(dir, 'tmp')
  const pids = join(dir, 'pids')
  mkdirSync(join(wt, 'scripts'), { recursive: true })
  mkdirSync(temp)
  mkdirSync(pids)
  symlinkSync(join(REPO, 'scripts/run-static-checks.ts'), join(wt, 'scripts/run-static-checks.ts'))
  writeFileSync(
    join(wt, 'scripts/worker-gate.sh'),
    '[[ "$1" == --print-static-checks ]] && cat specs.tsv\n',
  )
  writeFileSync(
    join(wt, 'specs.tsv'),
    CHECKS.map(id => `${id}\tnode\tscripts/${id}.mts\n`).join(''),
  )
  for (const id of CHECKS)
    writeFileSync(
      join(wt, `scripts/${id}.mts`),
      "import { writeFileSync } from 'node:fs'\nexport async function main(): Promise<number> {\n" +
        `  writeFileSync(${JSON.stringify(join(pids, id))}, String(process.pid))\n  ${body}\n  return 0\n}\n`,
    )
  const git = (...args: string[]) => {
    const id = ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t']
    const r = spawnSync('git', [...id, ...args], { cwd: wt, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const sha = git('rev-parse', 'HEAD')
  const { NODE_TEST_CONTEXT: _ctx, KOVO_PRE_ENQUEUE_STATIC_CHECKS: _off, ...env } = process.env
  // In its own process group, as the remote gate runs it.
  const { child: parent } = spawnDisposable(
    t,
    process.execPath,
    [TREE_CLI, 'tree', '--main', sha, '--tip', sha, '--checks-only'],
    {
      cwd: wt,
      env: {
        ...env,
        KOVO_POOL_REMOTE: '1',
        KOVO_GATE_NO_MEMO: '1',
        KOVO_TMPDIR: temp,
        TMPDIR: temp,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  let output = ''
  for (const s of [parent.stdout, parent.stderr]) s?.on('data', d => (output += String(d)))
  t.after(() => {
    for (const row of holders(dir)) {
      try {
        process.kill(Number(row.split(' ')[0]), 'SIGKILL')
      } catch {
        // already exited
      }
    }
    rmSync(dir, { recursive: true, force: true })
  })
  const runRoots = () =>
    readdirSync(temp, { recursive: true, encoding: 'utf8' }).filter(p =>
      RUN_ROOT.test(p.split('/').at(-1) ?? ''),
    )
  /** How many distinct lane runners ran the checks, once every check has started. */
  const lanePids = () => {
    const started = readdirSync(pids).map(id => readFileSync(join(pids, id), 'utf8'))
    return started.length === CHECKS.length ? new Set(started).size : 0
  }
  return { dir, parent, lanePids, runRoots, output: () => output }
}

const kills: ReadonlyArray<{ how: string; kill: (pid: number) => void }> = [
  { how: 'SIGTERM to the process', kill: pid => process.kill(pid, 'SIGTERM') },
  { how: 'SIGTERM to its process group', kill: pid => process.kill(-pid, 'SIGTERM') },
  { how: 'SIGKILL to the process', kill: pid => process.kill(pid, 'SIGKILL') },
]

for (const { how, kill } of kills) {
  test(`cancelled checks (${how}): no lane process and no temp root survive`, async t => {
    const run = startChecks(t, 'await new Promise(r => setTimeout(r, 60_000))')
    await until('lane start', 20_000, () => run.lanePids() === CHECKS.length, run.output)
    assert.equal(run.runRoots().length, 1, 'the run has one temp root while it runs')
    const exited = once(run.parent, 'exit')
    kill(run.parent.pid!)
    await exited
    await until(
      'cleanup',
      2_000,
      () => holders(run.dir).length === 0 && run.runRoots().length === 0,
      () => [...holders(run.dir), ...run.runRoots()].join('\n'),
    )
  })
}

test('uncancelled checks: the lane finishes, the run passes and leaves nothing behind', async t => {
  const run = startChecks(t, 'await new Promise(r => setTimeout(r, 200))')
  const [code] = await once(run.parent, 'close')
  assert.equal(code, 0, run.output())
  assert.match(run.output(), /PRE_ENQUEUE_RESULT \{"ok":true/)
  assert.equal(run.lanePids(), CHECKS.length, 'every check ran, one per lane')
  assert.deepEqual(run.runRoots(), [])
  await until(
    'watcher exit',
    2_000,
    () => holders(run.dir).length === 0,
    () => holders(run.dir).join('\n'),
  )
})
