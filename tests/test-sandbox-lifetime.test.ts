/**
 * Lifetime of the fast-test runners' sandboxes (`scripts/lib/test-run-dir.mts`): real runner processes killed mid-test,
 * the owner-judged sweep, and the fleet orphan reaper over the paths the real creator hands out.
 *
 * Every case uses its own short root (<= 24 bytes, so `prepareHermeticTestDir` keeps it): no case sweeps `/tmp`.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { currentOwner } from '../scripts/lib/boot-safe-lock.mts'
import { reapLocalOrphans } from '../scripts/lib/pool-orphan-reaper.mts'
import {
  sweepDeadRunDirs,
  TEST_RUN_DIR_PREFIX,
  TEST_SANDBOX_PREFIXES,
} from '../scripts/lib/test-run-dir.mts'
import { prepareHermeticTestDir } from '../scripts/runtime-profile.ts'
import { createLabSocketDir } from '../src/server/runtime/lab/lab-socket-dir.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const RUNNER = join(REPO_ROOT, 'scripts/run-fast-tests.sh')
const ISOLATED_HEADER = `// ${['@', 'isolated'].join('')}: pinned to its own process\n`

function shortRoot(t: Pick<TestContext, 'after'>): string {
  const root = mkdtempSync('/tmp/kz-')
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

const runDirs = (root: string): string[] =>
  readdirSync(root)
    .filter(n => n.startsWith(TEST_RUN_DIR_PREFIX))
    .map(n => join(root, n))

/** A run dir with one sandbox and the given owner record text (null: none). */
function plantRunDir(root: string, name: string, record: string | null): string {
  const dir = join(root, `${TEST_RUN_DIR_PREFIX}${name}`)
  mkdirSync(join(dir, 'kf-1', 't'), { recursive: true })
  if (record !== null) writeFileSync(join(dir, 'owner'), record)
  return dir
}

const LIVE = { pid: process.pid, owner: currentOwner() }
const REUSED_PID = JSON.stringify({ ...LIVE, owner: { ...LIVE.owner, pidStart: '1' } })

/** Test source that reports its pid and TMPDIR into `seen`, then never finishes. */
const hangingTest = (seen: string): string =>
  `import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { test } from 'node:test'
test('hangs', async () => {
  writeFileSync(${JSON.stringify(seen)}, JSON.stringify({ pid: process.pid, ppid: process.ppid, tmp: tmpdir() }))
  await new Promise(() => setInterval(() => {}, 1000))
})
`

const runnerEnv = (root: string): NodeJS.ProcessEnv => ({
  ...process.env,
  TMPDIR: root,
  KOVO_TMPDIR: join(root, 'scratch'),
  KOVO_CACHE_DIR: join(root, 'cache'),
  KOVO_FAST_TEST_TIMINGS: '0',
  KOVO_FAST_TEST_COMPILE_CACHE: '0',
})

interface Seen {
  readonly pid: number
  readonly ppid: number
  readonly tmp: string
}

/**
 * Start a runner over hanging tests, wait until each runs, send `signal` to the runner process (the parent of the
 * last test's process) and await its end. Returns the tests' sandboxes.
 */
async function killMidTest(
  t: TestContext,
  o: { cwd: string; args: string[]; env: NodeJS.ProcessEnv; seen: string[] },
  signal: 'SIGKILL' | 'SIGTERM',
): Promise<string[]> {
  let ended = false
  const run = spawnAsync(t, 'bash', [RUNNER, ...o.args], {
    cwd: o.cwd,
    env: o.env,
    signal: t.signal,
  }).finally(() => (ended = true))
  const report = (path: string): Seen | null => {
    const text = existsSync(path) ? readFileSync(path, 'utf8') : ''
    return text === '' ? null : (JSON.parse(text) as Seen)
  }
  while (!ended && o.seen.some(s => report(s) === null)) await delay(20)
  if (ended) assert.fail(`runner ended before its tests ran: ${JSON.stringify(await run)}`)
  const running = o.seen.map(s => report(s)!)
  // The detached test children outlive a SIGKILLed runner.
  t.after(() => {
    for (const { pid } of running) {
      try {
        process.kill(pid, 'SIGKILL')
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
      }
    }
  })
  process.kill(running.at(-1)!.ppid, signal)
  await run
  return running.map(r => dirname(r.tmp))
}

describe('killed runners', () => {
  test('SIGKILL mid-test leaves the run dir; the next runner start removes it', async t => {
    const root = shortRoot(t)
    const env = runnerEnv(root)
    const [hang, seen] = [join(root, 'hang.test.mjs'), join(root, 'seen.json')]
    writeFileSync(hang, hangingTest(seen))
    const args = ['--files', hang]
    const [sandbox] = await killMidTest(
      t,
      {
        cwd: REPO_ROOT,
        args,
        env,
        seen: [seen],
      },
      'SIGKILL',
    )
    const dead = dirname(sandbox!)
    assert.deepEqual(runDirs(root), [dead])
    assert.ok(existsSync(sandbox!), 'nothing removed the killed runner sandbox yet')

    // The next runner's own test waits for the background sweep, so the runner cannot exit before it.
    const next = join(root, 'next.test.mjs')
    writeFileSync(
      next,
      `import { existsSync } from 'node:fs'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
test('swept', async () => { while (existsSync(${JSON.stringify(dead)})) await delay(20) })
`,
    )
    const res = await spawnAsync(t, 'bash', [RUNNER, '--files', next], {
      cwd: REPO_ROOT,
      env,
      signal: t.signal,
    })
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    assert.deepEqual(runDirs(root), [], 'the second runner removed its own run dir on exit')
  })

  test('SIGTERM removes the run dir of the scoped runner', async t => {
    const root = shortRoot(t)
    const [hang, seen] = [join(root, 'hang.test.mjs'), join(root, 'seen.json')]
    writeFileSync(hang, hangingTest(seen))
    const o = { cwd: REPO_ROOT, args: ['--files', hang], env: runnerEnv(root), seen: [seen] }
    await killMidTest(t, o, 'SIGTERM')
    assert.deepEqual(runDirs(root), [])
  })

  test('SIGTERM removes the run dir of the full runner, isolated and warm sandboxes alike', async t => {
    const root = shortRoot(t)
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'tests'), { recursive: true })
    for (const d of ['scripts', 'node_modules', 'src'])
      symlinkSync(join(REPO_ROOT, d), join(repo, d), 'dir')
    const seen = [join(root, 'isolated.json'), join(root, 'warm.json')]
    writeFileSync(join(repo, 'tests/iso.test.ts'), ISOLATED_HEADER + hangingTest(seen[0]!))
    writeFileSync(join(repo, 'tests/warm.test.ts'), hangingTest(seen[1]!))
    const quarantine = join(root, 'QUARANTINE.json')
    writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    const sandboxes = await killMidTest(
      t,
      {
        cwd: repo,
        args: [
          '--suites-only',
          '--jobs',
          '2',
          '--tests-dir',
          join(repo, 'tests'),
          '--quarantine',
          quarantine,
        ],
        env: runnerEnv(root),
        seen,
      },
      'SIGTERM',
    )
    assert.match(sandboxes[0]!, /\/kf-\w+$/)
    assert.match(sandboxes[1]!, /\/kw-\w+$/)
    assert.equal(dirname(sandboxes[0]!), dirname(sandboxes[1]!), 'one run dir per runner')
    assert.deepEqual(runDirs(root), [])
  })
})

describe('sweep by owner', () => {
  test('keeps live, missing, corrupt and foreign-host owners; removes a reused pid', async t => {
    const root = shortRoot(t)
    const foreign = { ...LIVE.owner, host: `not-${LIVE.owner.host}`, pidStart: '1' }
    const kept = [
      plantRunDir(root, 'livexx', JSON.stringify(LIVE)),
      plantRunDir(root, 'nonexx', null),
      plantRunDir(root, 'emptyx', ''),
      plantRunDir(root, 'cutoff', REUSED_PID.slice(0, -4)),
      plantRunDir(root, 'nullxx', 'null'),
      plantRunDir(root, 'nopidx', JSON.stringify({ owner: LIVE.owner })),
      plantRunDir(root, 'noownr', JSON.stringify({ pid: 2 ** 30 })),
      plantRunDir(root, 'foreig', JSON.stringify({ ...LIVE, owner: foreign })),
    ]
    const other = join(root, 'other-dir')
    mkdirSync(other)
    writeFileSync(join(other, 'owner'), REUSED_PID)
    const reused = plantRunDir(root, 'reused', REUSED_PID)
    await sweepDeadRunDirs(root)
    assert.equal(existsSync(reused), false)
    assert.deepEqual(runDirs(root).sort(), kept.sort())
    assert.ok(existsSync(other), 'only run dirs are swept')
  })

  test('concurrent sweeps do not throw and remove every dead run dir', async t => {
    const root = shortRoot(t)
    for (let i = 0; i < 20; i += 1) plantRunDir(root, `dead${i}`, REUSED_PID)
    const sweep = `const m = await import(${JSON.stringify(join(REPO_ROOT, 'scripts/lib/test-run-dir.mts'))})
await m.sweepDeadRunDirs(${JSON.stringify(root)})`
    const runs = await Promise.all(
      [1, 2, 3].map(() =>
        spawnAsync(t, process.execPath, ['--input-type=module', '-e', sweep], {
          cwd: REPO_ROOT,
          signal: t.signal,
        }),
      ),
    )
    for (const r of runs) assert.deepEqual([r.status, r.stderr], [0, ''])
    assert.deepEqual(runDirs(root), [])
  })

  test(
    'a sandbox that cannot be removed yet keeps its owner record, so a later sweep finishes it',
    { skip: process.getuid?.() === 0 ? 'root ignores directory modes' : false },
    async t => {
      const root = shortRoot(t)
      const dead = plantRunDir(root, 'busyxx', REUSED_PID)
      const locked = join(dead, 'kf-1', 't')
      writeFileSync(join(locked, 'f'), '')
      chmodSync(locked, 0o500)
      await sweepDeadRunDirs(root)
      assert.ok(existsSync(join(dead, 'owner')))
      chmodSync(locked, 0o700)
      await sweepDeadRunDirs(root)
      assert.deepEqual(runDirs(root), [])
    },
  )

  test('a root removed under a live process gets a fresh run dir', t => {
    const root = shortRoot(t)
    const first = prepareHermeticTestDir(root, 'kf-')
    rmSync(root, { recursive: true })
    const second = prepareHermeticTestDir(root, 'kf-')
    assert.notEqual(dirname(second), dirname(first))
    assert.ok(existsSync(join(second, 't')) && existsSync(join(dirname(second), 'owner')))
  })
})

test('the orphan reaper matches every sandbox kind the creator makes and keeps its exclusions', async t => {
  const root = shortRoot(t)
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const shim = (name: string, body: string) =>
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  shim('find', 'exit 0')
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` }
  /**
   * Whether the real reaper script signals the one 2000 s old process with this command line that `ps` reports, in the
   * columns the script asks for: `pid etimes args` on Linux, `pid ppid pgid stat etime args` on macOS.
   */
  const reaped = async (args: string): Promise<boolean> => {
    const row = `case "$*" in *etimes=*) echo "$! 2000 ${args}";; *) echo "$! 1 $! S 33:20 ${args}";; esac`
    shim('ps', `sleep 60 >/dev/null 2>&1 &\n${row}`)
    const said: string[] = []
    const run = (script: string) =>
      spawnAsync(t, '/bin/sh', ['-c', script], { cwd: root, env, signal: t.signal })
    await reapLocalOrphans('local', run, line => said.push(line))
    if (said.length === 0) return false
    assert.deepEqual(said, ['[pool-scheduler] ORPHAN_KF_REAPED node=local count=1'])
    return true
  }
  for (const prefix of TEST_SANDBOX_PREFIXES) {
    const tap = join(prepareHermeticTestDir(root, prefix), 'r.tap')
    assert.equal(await reaped(`node --test-reporter-destination=${tap}`), true, tap)
  }
  const path = join(prepareHermeticTestDir(root, 'kw-'), 't')
  assert.equal(
    await reaped('node /home/u/.cache/kovo/tmp/kf-abc123/t/x.mjs'),
    true,
    'older branches',
  )
  for (const args of [
    `/usr/bin/claude --add-dir ${path}`,
    `codex exec ${path}`,
    `node scripts/kovo-dispatch.mjs ${path}`,
    `bash scripts/merge-train.sh ${path}`,
    `sh -c KOVO_ORPHAN_KF_REAPER=1 ${path}`,
    'node /srv/app/kr-notes/kf-1',
  ])
    assert.equal(await reaped(args), false, args)
})

test('a lab socket nested under a sandbox TMPDIR stays within sun_path', t => {
  const first = prepareHermeticTestDir('/a/root/too/long/to/be/used/for/sockets', 'kw-')
  t.after(() => rmSync(first, { recursive: true, force: true }))
  assert.match(first, /^\/tmp\/kr-\w{6}\/kw-\w+$/)
  // The first sandbox, and the length a run's counter reaches after 1,296 files.
  for (const sandbox of [first, join(dirname(first), 'kw-zzz')]) {
    const lab = join(sandbox, 't', 'kovo-multirun-lab-XXXXXX', 'tmp')
    // The product's own builder: it throws when the dir or the socket path exceeds its AF_UNIX budget.
    const sockets = createLabSocketDir({ baseDir: lab, access: { kind: 'owner_only' } })
    t.after(() => rmSync(sandbox, { recursive: true, force: true }))
    assert.ok(sockets.socketPath('sink.sock').startsWith(lab))
  }
})
