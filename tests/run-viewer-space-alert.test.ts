/** The fetch job stops when the disk for stored runs is down to its floor; warning before that is not its task. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pullSweep } from '../tools/run-viewer/collect/pull-sweep.mts'
import { checkDiskReserve } from '../tools/run-viewer/collect/destination.ts'
import { closureOf } from './helpers/node-only-closure.ts'

const VIEWER = join(import.meta.dirname, '../tools/run-viewer')
const GIB = 1024 ** 3
/** The warning message is gone, and so are its options. */
const REMOVED_OPTIONS = [
  ['--warn-free-gb', '250'],
  ['--warn-notify-url', 'http://127.0.0.1:1/chat'],
  ['--warn-state-file', 'warned.json'],
] as const

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-space-alert-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('the reserve stops fetching at 100 GB, and not above it', async t => {
  const at = (freeGb: number) => () => ({ bavail: freeGb, bsize: GIB })
  const dest = tempDir(t)
  assert.equal(checkDiskReserve(dest, 100, 0, at(200)).diskReserveReached, false)
  const asked: string[] = []
  const pull = (freeGb: number) =>
    pullSweep(
      {
        ...{ workers: ['worker-1'], roots: '~/nightly', staging: 'staging', remoteRepo: 'repo' },
        ...{ dest, minFreeGb: 100 },
      },
      {
        ssh: async worker => {
          asked.push(worker)
          return { status: 255, stdout: '', stderr: 'offline' }
        },
        rsync: async () => assert.fail('nothing to copy'),
        statfs: at(freeGb),
      },
    )
  assert.equal((await pull(100)).diskReserve?.diskReserveReached, true)
  assert.deepEqual(asked, [])
  assert.equal((await pull(101)).diskReserve, null)
  assert.deepEqual(asked, ['worker-1'])
})

test('pull-sweep.mts itself stops at --min-free-gb without asking a worker, and fetches above it', t => {
  const dir = tempDir(t)
  const bin = join(dir, 'bin')
  const asked = join(dir, 'asked')
  mkdirSync(bin)
  const summary = '{"refused":0,"problems":[],"diskReserve":null}'
  const ssh = `#!/bin/sh\necho asked >>'${asked}'\ncase "$*" in *sweep.mts*) echo '${summary}' ;; esac\n`
  writeFileSync(join(bin, 'ssh'), ssh, { mode: 0o755 })
  writeFileSync(join(bin, 'rsync'), '#!/bin/sh\n', { mode: 0o755 })
  const env = {
    ...{ HOME: dir, KOVO_TMPDIR: join(dir, 'work'), KOVO_DATA_DIR: join(dir, 'kovo-data') },
    PATH: `${bin}:${dirname(process.execPath)}:${process.env.PATH}`,
  }
  const pull = (...args: string[]) => {
    const command = [join(VIEWER, 'collect/pull-sweep.mts'), '--workers', 'worker-1']
    command.push('--roots', '~/nightly', '--dest', join(dir, 'runs'), '--json', ...args)
    return spawnSync(process.execPath, command, { cwd: dir, env, encoding: 'utf8' })
  }
  const full = pull('--min-free-gb', '999999999')
  assert.equal(full.status, 0, full.stderr)
  assert.match(full.stderr, /^stopped: \d+ bytes free, the floor is \d+\n$/)
  assert.equal(JSON.parse(full.stdout).diskReserve.diskReserveReached, true)
  assert.equal(existsSync(asked), false)

  const roomy = pull('--min-free-gb', '0')
  assert.deepEqual([roomy.status, roomy.stderr], [0, ''])
  assert.equal(JSON.parse(roomy.stdout).diskReserve, null)
  assert.ok(existsSync(asked))

  for (const [flag, value] of REMOVED_OPTIONS) {
    const { status, stderr } = pull(flag, value)
    assert.equal(status, 2, flag)
    assert.match(stderr, new RegExp(`^Unknown option '${flag}'`))
  }
})

test('pull-sweep.mts needs no package and makes no HTTP request of its own', () => {
  const { files, packages } = closureOf('tools/run-viewer/collect/pull-sweep.mts')
  assert.deepEqual(packages, [])
  assert.ok(files.includes('tools/run-viewer/collect/destination.ts'), 'the imports were followed')
  const source = readFileSync(join(VIEWER, 'collect/pull-sweep.mts'), 'utf8')
  assert.doesNotMatch(source, /\bfetch\(|node:https?/)
})

/** Refused by the installer and by pull-sweep.mts alike. */
const BAD_WORKER_REPOS = [
  ...['', 'worker-1', 'worker-1=', '=~/x', '-x=~/x', 'a b=~/x', 'a,b=~/x', 'worker-1=~'],
  ...['worker-1=~/a/../b', 'worker-1=$(id)', 'worker-1=a b', 'worker-1=~/%h', 'worker-1=~/x" "'],
  ...['worker-1=~/x=y', 'worker-1=~/x\n'],
]

test('pull-sweep.mts refuses a malformed --worker-repo, also from the environment', t => {
  const home = tempDir(t)
  const pull = (args: string[], repos?: string) =>
    spawnSync(
      process.execPath,
      [join(VIEWER, 'collect/pull-sweep.mts'), '--roots', '~/nightly', ...args],
      {
        encoding: 'utf8',
        env: { ...process.env, HOME: home, KOVO_RUN_VIEWER_WORKER_REPOS: repos },
      },
    )
  const results = BAD_WORKER_REPOS.map(repo => pull([`--worker-repo=${repo}`]))
  results.push(pull([], 'worker-1=~/fine,worker-2'))
  for (const { status, stderr } of results) {
    assert.equal(status, 2, stderr)
    assert.match(stderr, /^--worker-repo must be <machine name>=<plain path>, not "/)
  }
  assert.deepEqual(readdirSync(home), [])
})

test('the installer passes the floor and the worker checkouts to the fetch job, and no warning options', t => {
  const home = tempDir(t)
  const install = (...args: string[]) => {
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: home }
    delete env.XDG_CONFIG_HOME
    const command = [join(VIEWER, 'deploy/install-devbox.sh'), '--dry-run', '--auth', 'token']
    command.push('--roots', '~/nightly', ...args)
    return spawnSync('bash', command, { encoding: 'utf8', env })
  }
  const lastLine = (...args: string[]) => {
    const { status, stdout, stderr } = install(...args)
    assert.equal(status, 0, stderr)
    assert.doesNotMatch(stdout, /@[A-Z_]+@/)
    return stdout.split('\n').find(line => line.includes('--min-free-gb'))
  }
  const base = '  --staging "~/.local/share/kovo-run-viewer/staging" --min-free-gb'
  const usual = `${base} "50" --remote-repo "~/guardian"`
  assert.equal(lastLine(), usual)
  assert.equal(lastLine('--min-free-gb', '100'), `${base} "100" --remote-repo "~/guardian"`)
  const repos = ['kovo-worker-0=~/guardian', 'kovo-worker-1=~/guardian-lab/repo']
  const repoFlags = repos.flatMap(repo => ['--worker-repo', repo])
  const rendered = repos.map(repo => ` --worker-repo "${repo}"`).join('')
  assert.equal(lastLine(...repoFlags), usual + rendered)
  for (const wrong of [
    ...BAD_WORKER_REPOS.map(repo => ['--worker-repo', repo]),
    ['--worker-repo'],
    ...REMOVED_OPTIONS,
  ]) {
    const { status, stderr } = install(...wrong)
    assert.equal(status, 2, wrong.join(' '))
    assert.match(stderr, /^install-devbox\.sh: /m)
  }
  assert.match(install('--help').stdout, /--dry-run {6}print the units and write nothing\n$/)
})
