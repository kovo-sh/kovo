/**
 * A landing's Docker suites go before those of the checks in front of the queue: while one runs or waits, a check starts
 * none, and stops those it runs on their nodes, as no verdict. Both sides are the real `run_docker_fidelity` of
 * merge-stream.sh in processes of their own, the check through `thenDockerSuites`, over one pool state with the real suite
 * runners and scheduler. Stand-ins: `ssh`, `scp`, `docker`, the probes, the pause between two picks, a suite's command.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { fileBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { POOL_REPO_GENESIS } from '../scripts/lib/post-job-placement.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { preEnqueueVerdictOf } from '../scripts/lib/pre-enqueue-deferral.mts'
import { fakeTool } from './helpers/fake-tool.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { processAlive } from './helpers/process-alive.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const [A, B] = ['kovo-test-node-a', 'kovo-test-node-b'] as const
/** An idle 20 GB node, 6 GB of it in reserve, with `availGb` available. */
const node20Gb = (availGb: number) =>
  `0.00 0.00 64 ${20 * 1024 * 1024} ${availGb * 1024 * 1024} 1 1 1 0`
/**
 * Room for one container test (it books 2.5 GB) and no second, as each side finds it. A check's starts only where a whole
 * check would, with 8 GB free: a landing's fits beside it until other work on the node takes memory, as here.
 */
const ROOM_FOR_ONE = { check: node20Gb(15), landing: node20Gb(9.2) }
const IDLE = { check: IDLE_PROBE, landing: IDLE_PROBE }
/** A refused suite asks again after 200 ms, not after 20 s. */
const SHORT_SLEEPS = `data:text/javascript,${encodeURIComponent(
  'const wait = Atomics.wait; Atomics.wait = (a, i, v, ms) => wait(a, i, v, Math.min(ms, 200))',
)}`
const CHECKED: PreEnqueueResult = {
  ...{ ok: true, tsc: 'ok', elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'all' },
}

/** A branch that runs `count` suites, on a pool of `nodes`. */
function rig(t: TestContext, count: number, nodes: readonly string[], probes = IDLE) {
  const dir = mkdtempSync(join(tmpdir(), 'landing-first-'))
  const callers: { suites: () => number[] }[] = []
  // A suite that still runs, after a failed case or a killed landing, would look for its files for ever.
  t.after(() => {
    for (const pid of callers.flatMap(c => c.suites())) if (processAlive(pid)) process.kill(pid)
    rmSync(dir, { recursive: true, force: true })
  })
  const [local, remote, state, bin] = ['local', 'remote', 'state', 'bin'].map(d =>
    join(dir, d),
  ) as [...[string, string, string, string]]
  for (const d of [join(local, 'tests'), state, bin, join(dir, 'tmp')])
    mkdirSync(d, { recursive: true })
  const git = (cwd: string, ...args: string[]) => {
    const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
    const r = spawnSync('git', [...id, ...args], { cwd, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git(local, 'init', '-q', '-b', 'main')
  // A suite only waits for the pool in a repo the pool serves: one that has the genesis commit.
  const objects = git(ROOT, 'rev-parse', '--path-format=absolute', '--git-path', 'objects')
  appendFileSync(join(local, '.git/objects/info/alternates'), `${objects}\n`)
  git(local, 'cat-file', '-e', `${POOL_REPO_GENESIS}^{commit}`)
  git(local, 'commit', '-q', '--allow-empty', '-m', 'base')
  const main = git(local, 'rev-parse', 'HEAD')
  git(dir, 'clone', '-q', local, remote)
  for (let i = 0; i < count; i++)
    writeFileSync(
      join(local, `tests/s${i}-docker.test.ts`),
      '/**\n * @landing-docker-images x\n */\n',
    )
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'suites')
  const merged = git(local, 'rev-parse', 'HEAD')
  const toHost = 'while [ "$1" != -- ]; do shift; done\n'
  fakeTool(join(bin, 'docker'), 'exit 1\n')
  fakeTool(join(bin, 'ssh'), `${toHost}shift 2\nexec sh -c "$*"\n`)
  fakeTool(join(bin, 'scp'), `${toHost}shift\nexec cp "\${1#*:}" "\${2#*:}"\n`)
  const base: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ HOME: dir, KOVO_STATE_DIR: state, KOVO_TMPDIR: join(dir, 'tmp'), KOVO_POOL_OFF: '' },
    KOVO_POOL_LEASES_PATH: join(state, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(state, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'local', disabled: true }, ...nodes.map(name => ({ name, repoDir: remote }))],
    }),
    ...{ KOVO_SSH_BIN: join(bin, 'ssh'), KOVO_SCP_BIN: join(bin, 'scp') },
    ...{ PATH: `${bin}:${process.env.PATH}`, NODE_OPTIONS: `--import=${SHORT_SLEEPS}` },
  }
  for (const key of ['NODE_TEST_CONTEXT', 'KOVO_JOB_PRIORITY']) delete base[key]
  /** One caller's environment: `cmd` is its suites' command, in which `$at` is its own directory. */
  const caller = (name: 'check' | 'landing', cmd: string) => {
    const at = mkdtempSync(join(dir, `${name}-`))
    const suite = JSON.stringify(['sh', '-c', `at='${at}'; ${cmd}`])
    const env = {
      ...{ ...base, KOVO_GATE_STATE_DIR: at, KOVO_MERGE_DOCKER_SUITE_CMD: suite },
      KOVO_POOL_PROBE_FIXTURE: probeFixture(Object.fromEntries(nodes.map(n => [n, probes[name]]))),
    }
    const read = (file: string) =>
      existsSync(join(at, file))
        ? readFileSync(join(at, file), 'utf8').split('\n').slice(0, -1)
        : []
    const c = { at, env, read, suites: () => read('pids').map(Number) }
    callers.push(c)
    return c
  }
  return {
    dir,
    state,
    main,
    merged,
    /** The critical waiters: a landing's suites that were refused a machine. */
    refused: () =>
      fileBoard(join(state, 'pool-admission-waiters'))
        .list()
        .filter(w => w.priority === 'critical'),
    check: (cmd: string) => {
      const c = caller('check', cmd)
      const driver = join(c.at, 'driver.mts')
      const url = pathToFileURL(join(ROOT, 'scripts/lib/pre-enqueue-docker-suites.mts')).href
      writeFileSync(
        driver,
        `import { writeFileSync } from 'node:fs'
import { thenDockerSuites } from ${JSON.stringify(url)}
writeFileSync(${JSON.stringify(join(c.at, 'driver'))}, process.pid + '\\n')
const req = { repoRoot: ${JSON.stringify(local)}, main: '${main}', merged: '${merged}', env: process.env }
const got = thenDockerSuites(${JSON.stringify(CHECKED)}, req, line => process.stderr.write(line + '\\n'))
process.stdout.write(JSON.stringify(got))
`,
      )
      const end = spawnAsync(t, process.execPath, [driver], {
        ...{ cwd: local, env: c.env, signal: t.signal },
      }).then(r => {
        assert.equal(r.status, 0, r.stderr)
        const logs = join(c.at, 'merge-logs')
        const kept = existsSync(logs) ? readdirSync(logs) : []
        const log = kept.map(f => readFileSync(join(logs, f), 'utf8')).join('\n')
        return { got: JSON.parse(r.stdout) as PreEnqueueResult, log }
      })
      /** The shell that runs the lane: the one child of the driver. */
      const shell = () => {
        const pid = c.read('driver')[0]
        return Number(readFileSync(`/proc/${pid}/task/${pid}/children`, 'utf8').trim())
      }
      return { ...c, end, shell }
    },
    land: (cmd: string) => {
      const c = caller('landing', cmd)
      const script = `set -u
echo $$ >'${join(c.at, 'shell')}'
ms='${join(ROOT, 'scripts/merge-stream.sh')}'; SCRIPT_DIR='${join(ROOT, 'scripts')}'
eval "$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"
run_docker_fidelity '${local}' '${main}' '${merged}' landing`
      const end = spawnAsync(t, 'bash', ['-c', script], {
        ...{ cwd: dir, env: c.env, signal: t.signal },
      })
      return { ...c, end, group: () => Number(c.read('shell')[0]) }
    },
  }
}

const until = async (t: TestContext, holds: () => boolean) => {
  while (!holds()) await delay(25, undefined, { signal: t.signal })
}
/** A suite that runs until it is told to end, and says both. */
const HANGS = `trap 'kill "$!"; echo yes >>"$at/ended"; exit 143' TERM; echo $$ >>"$at/pids"; sleep 1000 & wait`
/** One that runs until the test lets it end. */
const HELD = `echo $$ >>"$at/pids"; until [ -e "$at/go" ]; do sleep 0.05; done`

/** Run by two suites: the first to start ends with `code` once the test lets it, the other one hangs. */
const ONE_ENDS = (code: number) =>
  `if mkdir "$at/first" 2>/dev/null; then ${HELD}; exit ${code}; fi; ${HANGS}`
const children = (pid: string) =>
  readFileSync(`/proc/${pid}/task/${pid}/children`, 'utf8').split(' ').filter(Boolean)
/** The jobs of the frozen lane `shell` that wait for a suite's runner: an ended one stays a zombie until the lane goes on. */
const suiteJobs = (shell: number) =>
  children(String(shell)).filter(job =>
    children(job).some(pid =>
      readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes('merge-docker-suite.mts'),
    ),
  )
const isZombie = (pid: string) => /\) Z /.test(readFileSync(`/proc/${pid}/stat`, 'utf8'))

/** Only its container suites are left, for the landing check to settle: neither a pass nor a failure of the branch. */
function assertDeferred({ got, log }: { got: PreEnqueueResult; log: string }) {
  assert.ok(got.ok && got.skipped, `${JSON.stringify(got)}\n${log}`)
  assert.match(JSON.stringify(got), /a landing's Docker suites go first; no verdict/)
  assert.equal(preEnqueueVerdictOf(got)?.kind, 'containers_left')
}
function assertEnded(check: { suites: () => number[]; read: (f: string) => string[] }, n: number) {
  assert.equal(check.suites().length, n)
  assert.deepEqual(
    check.suites().filter(pid => processAlive(pid)),
    [],
  )
  assert.equal(check.read('ended').length, n, 'told to end on its node, not cut off')
}

describe('a landing and the checks in front of the queue', { concurrency: 3 }, () => {
  for (const [what, count] of [
    ['a running suite', 1],
    ['a running suite, and the one that still waits for a worker,', 2],
  ] as const)
    test(`${what} of a check gives way to a landing suite that waits`, async t => {
      const pool = rig(t, count, [A], ROOM_FOR_ONE)
      const check = pool.check(HANGS)
      await until(t, () => check.suites().length === 1)
      // The check looks again only once the landing was refused the one worker.
      const shell = check.shell()
      process.kill(shell, 'SIGSTOP')
      const landing = pool.land('echo $$ >>"$at/pids"')
      await until(t, () => pool.refused().length > 0)
      assert.ok(processAlive(check.suites()[0]!))
      process.kill(shell, 'SIGCONT')
      assertDeferred(await check.end)
      assertEnded(check, 1)
      const landed = await landing.end
      assert.equal(landed.status, 0, landed.stderr)
      assert.equal(landing.suites().length, count)
    })

  for (const [what, code, kind] of [
    ['failed', 1, 'failed'],
    ['ended without a verdict', 75, 'inconclusive'],
  ] as const)
    test(`a check with a suite that ${what} before a landing came did not only give way`, async t => {
      const pool = rig(t, 2, [A])
      const check = pool.check(ONE_ENDS(code))
      await until(t, () => check.suites().length === 2)
      // Frozen, the check finds both at once: the suite that ended and the landing.
      const shell = check.shell()
      process.kill(shell, 'SIGSTOP')
      await until(t, () => /\) T /.test(readFileSync(`/proc/${shell}/stat`, 'utf8')))
      const jobs = suiteJobs(shell)
      assert.equal(jobs.length, 2)
      writeFileSync(join(check.at, 'go'), '')
      await until(t, () => jobs.some(isZombie))
      const landing = pool.land(HELD)
      const board = join(pool.state, 'pool-docker-landings')
      await until(t, () => existsSync(board) && readdirSync(board).length > 0)
      process.kill(shell, 'SIGCONT')
      const { got, log } = await check.end
      assert.equal(preEnqueueVerdictOf(got)?.kind, kind, `${JSON.stringify(got)}\n${log}`)
      assert.equal(check.read('ended').length, 1, 'the other one was stopped')
      if (code === 75) assert.match(log, /stopped \S+: a landing's Docker suites go first/)
      writeFileSync(join(landing.at, 'go'), '')
      assert.equal((await landing.end).status, 0)
    })

  test('a running suite gives way to a landing that finds a worker at once', async t => {
    const pool = rig(t, 1, [A, B])
    const check = pool.check(HANGS)
    await until(t, () => check.suites().length === 1)
    const landing = pool.land(HELD)
    assertDeferred(await check.end)
    assertEnded(check, 1)
    await until(t, () => landing.suites().length === 1)
    writeFileSync(join(landing.at, 'go'), '')
    assert.equal((await landing.end).status, 0)
  })

  test('two checks at once both give way', async t => {
    const pool = rig(t, 1, [A, B])
    const checks = [pool.check(HANGS), pool.check(HANGS)]
    await until(t, () => checks.every(c => c.suites().length === 1))
    const landing = pool.land('exit 0')
    for (const check of checks) {
      assertDeferred(await check.end)
      assertEnded(check, 1)
    }
    assert.equal((await landing.end).status, 0)
  })

  test('a check that comes while a landing suite runs starts nothing; the next one, after it, runs all', async t => {
    const pool = rig(t, 2, [A, B])
    const landing = pool.land(HELD)
    await until(t, () => landing.suites().length === 2)
    const early = pool.check('echo $$ >>"$at/pids"')
    const deferred = await early.end
    assertDeferred(deferred)
    assert.deepEqual(early.suites(), [])
    assert.doesNotMatch(deferred.log, /POST_JOB_OFFLOAD/, 'the pool was not asked')
    writeFileSync(join(landing.at, 'go'), '')
    assert.equal((await landing.end).status, 0)
    const late = pool.check('echo $$ >>"$at/pids"')
    const { got, log } = await late.end
    assert.ok(got.ok && !got.skipped, `${JSON.stringify(got)}\n${log}`)
    assert.equal(late.suites().length, 2)
  })

  test('a landing that was killed defers no check', async t => {
    const pool = rig(t, 1, [A, B])
    const landing = pool.land(HELD)
    await until(t, () => landing.suites().length === 1)
    const board = join(pool.state, 'pool-docker-landings')
    assert.equal(readdirSync(board).length, 1)
    process.kill(-landing.group(), 'SIGKILL')
    await landing.end
    assert.equal(readdirSync(board).length, 1, 'it left its entry')
    const { got, log } = await pool.check('exit 0').end
    assert.ok(got.ok && !got.skipped, `${JSON.stringify(got)}\n${log}`)
    assert.deepEqual(readdirSync(board), [])
  })

  test('two landings never stop each other', async t => {
    const pool = rig(t, 2, [A, B])
    const landings = [pool.land(HELD), pool.land(HELD)]
    await until(t, () => landings.every(l => l.suites().length === 2))
    for (const l of landings) writeFileSync(join(l.at, 'go'), '')
    for (const l of landings) {
      const { status, stderr } = await l.end
      assert.equal(status, 0, stderr)
      assert.equal(l.suites().length, 2, 'no suite ran twice')
    }
  })
})
