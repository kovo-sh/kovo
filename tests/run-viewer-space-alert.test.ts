/** The one message the fetch job sends when the disk for stored runs first runs low. */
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
import { createServer, type IncomingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  type FreeSpaceWarning,
  pullSweep,
  warnOnLowSpace,
} from '../tools/run-viewer/collect/pull-sweep.mts'
import { checkDiskReserve } from '../tools/run-viewer/collect/destination.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const VIEWER = join(import.meta.dirname, '../tools/run-viewer')
const GIB = 1024 ** 3
const ROOM_URL = 'http://localhost:8787/api/rooms/session-visualizer-v2/chat'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-space-alert-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

interface Post {
  readonly method: string | undefined
  readonly url: string | undefined
  readonly headers: IncomingHttpHeaders
  readonly body: string
}

/** A room that answers with `room.status` and keeps what it was sent. */
async function startRoom(t: TestContext) {
  const room = { status: 200, posts: [] as Post[], url: '' }
  const server = createServer(async (request, response) => {
    let body = ''
    for await (const chunk of request) body += chunk
    const { method, url, headers } = request
    room.posts.push({ method, url, headers, body })
    response.writeHead(room.status, { 'Content-Type': 'application/json', Location: '/elsewhere' })
    response.end('{}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  room.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/chat`
  return room
}

function disk(t: TestContext, notifyUrl: string | null) {
  const dest = tempDir(t)
  const stateFile = join(dest, 'free-space-warning.json')
  const problems: string[] = []
  const warning: FreeSpaceWarning = {
    ...{ dest, warnFreeGb: 250, minFreeGb: 100, notifyUrl, stateFile },
  }
  const sweepAt = (freeGb: number, change: Partial<FreeSpaceWarning> = {}) =>
    warnOnLowSpace(
      { ...warning, ...change },
      path => {
        assert.equal(path, dest)
        return { bavail: freeGb * GIB, bsize: 1 }
      },
      problem => problems.push(problem),
    )
  return { dest, stateFile, problems, sweepAt }
}

test('with enough space nothing is sent or written', async t => {
  const room = await startRoom(t)
  const { dest, problems, sweepAt } = disk(t, room.url)
  await sweepAt(300)
  await sweepAt(250)
  assert.deepEqual([room.posts, problems, readdirSync(dest)], [[], [], []])
})

test('the first sweep below the threshold sends one plain message, later ones none', async t => {
  const room = await startRoom(t)
  const { dest, stateFile, problems, sweepAt } = disk(t, room.url)
  await sweepAt(249.99)
  assert.equal(room.posts.length, 1)
  const { method, url, headers, body } = room.posts[0]!
  assert.deepEqual([method, url, headers['content-type']], ['POST', '/chat', 'application/json'])
  assert.equal(headers.origin, undefined)
  const { text, ...rest } = JSON.parse(body)
  assert.deepEqual(rest, { route: false })
  assert.match(
    text,
    /^Devbox run-viewer disk free space has dropped below 250 GB: 249\.9 GB is free now\./,
  )
  assert.match(text, /The 100 GB stop reserve remains active/)
  assert.doesNotMatch(text, /\/home\/|@/)

  const { notifiedAt, ...sent } = JSON.parse(readFileSync(stateFile, 'utf8'))
  assert.deepEqual(sent, { freeBytes: 249.99 * GIB, thresholdGb: 250 })
  assert.equal(new Date(notifiedAt).toISOString(), notifiedAt)
  assert.deepEqual(readdirSync(dest), ['free-space-warning.json'], 'no half-written file stays')

  await sweepAt(200)
  await sweepAt(90)
  assert.equal(room.posts.length, 1)
  assert.deepEqual(problems, [])
})

test('a message that did not arrive is reported and sent again by the next sweep', async t => {
  const room = await startRoom(t)
  const { dest, stateFile, problems, sweepAt } = disk(t, room.url)
  room.status = 500
  await sweepAt(200)
  room.status = 302
  await sweepAt(200)
  assert.equal(room.posts.length, 2, 'a redirect is not followed')
  // Nothing listens on port 1.
  await sweepAt(200, { notifyUrl: 'http://127.0.0.1:1/chat' })
  assert.equal(problems.length, 3)
  assert.match(problems[0]!, /^free-space warning: .*HTTP 500$/)
  assert.match(problems[1]!, /HTTP 302$/)
  assert.match(problems[2]!, /^free-space warning: fetch failed: ./)
  assert.deepEqual(readdirSync(dest), [])

  room.status = 200
  await sweepAt(200)
  await sweepAt(200)
  assert.equal(room.posts.length, 3)
  assert.ok(existsSync(stateFile))
  assert.equal(problems.length, 3)
})

test('after a recovery the next drop sends one message again', async t => {
  const room = await startRoom(t)
  const { stateFile, problems, sweepAt } = disk(t, room.url)
  await sweepAt(200)
  await sweepAt(250)
  assert.equal(existsSync(stateFile), false)
  await sweepAt(240)
  await sweepAt(230)
  assert.equal(room.posts.length, 2)
  assert.deepEqual(problems, [])
})

test('without an address nothing is recorded, and a file that is not ours is left alone', async t => {
  const room = await startRoom(t)
  const { stateFile, problems, sweepAt } = disk(t, room.url)
  await sweepAt(200, { notifyUrl: null })
  assert.equal(existsSync(stateFile), false)
  writeFileSync(stateFile, '{"version":1}')
  await sweepAt(200)
  await sweepAt(300)
  assert.equal(readFileSync(stateFile, 'utf8'), '{"version":1}')
  assert.deepEqual([room.posts.length, problems.length], [0, 2])
})

test('the reserve still stops fetching at 100 GB, and not at the warning threshold', t => {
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
        ssh: worker => {
          asked.push(worker)
          return { status: 255, stdout: '', stderr: 'offline' }
        },
        rsync: () => assert.fail('nothing to copy'),
        statfs: at(freeGb),
      },
    )
  assert.equal(pull(100).diskReserve?.diskReserveReached, true)
  assert.deepEqual(asked, [])
  assert.equal(pull(101).diskReserve, null)
  assert.deepEqual(asked, ['worker-1'])
})

test('pull-sweep.mts itself warns once, and an unreachable room does not fail it', async t => {
  const room = await startRoom(t)
  const dir = tempDir(t)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const summary = '{"refused":0,"problems":[],"diskReserve":null}'
  const ssh = `#!/bin/sh\ncase "$*" in *sweep.mts*) echo '${summary}' ;; esac\n`
  writeFileSync(join(bin, 'ssh'), ssh, { mode: 0o755 })
  writeFileSync(join(bin, 'rsync'), '#!/bin/sh\n', { mode: 0o755 })
  const env = {
    ...{ HOME: dir, KOVO_TMPDIR: join(dir, 'work'), KOVO_DATA_DIR: join(dir, 'kovo-data') },
    PATH: `${bin}:${dirname(process.execPath)}:${process.env.PATH}`,
  }
  const dest = join(dir, 'runs')
  // Not spawnSync: the room answers from this process.
  const pull = async (...args: string[]) => {
    const command = [join(VIEWER, 'collect/pull-sweep.mts'), '--workers', 'worker-1']
    command.push('--roots', '~/nightly', '--dest', dest, '--min-free-gb', '0', ...args)
    const options = { cwd: dir, env, signal: t.signal }
    const { status, stderr } = await spawnAsync(t, process.execPath, command, options)
    return { status, stderr }
  }
  const low = ['--warn-free-gb', '999999999']
  const unreachable = await pull(...low, '--warn-notify-url', 'http://127.0.0.1:1/chat')
  assert.equal(unreachable.status, 0, unreachable.stderr)
  assert.match(unreachable.stderr, /^free-space warning: fetch failed: /m)
  const stateFile = join(dest, 'free-space-warning.json')
  assert.equal(existsSync(stateFile), false)

  // By name, as the installer's default has it; the room listens on the IPv4 address only.
  const byName = room.url.replace('127.0.0.1', 'localhost')
  for (const _ of [1, 2])
    assert.deepEqual(await pull(...low, '--warn-notify-url', byName), { status: 0, stderr: '' })
  assert.equal(room.posts.length, 1)
  assert.ok(existsSync(stateFile))

  const other = join(dir, 'state/warned.json')
  await pull(...low, '--warn-notify-url', room.url, '--warn-state-file', other)
  assert.ok(existsSync(other))
  for (const off of [[], ['--warn-free-gb', '0'], ['--warn-free-gb=-1']])
    assert.equal((await pull(...off, '--warn-notify-url', room.url)).status, 0)
  assert.equal(room.posts.length, 2)
  for (const wrong of [
    ['--warn-free-gb', 'lots'],
    ['--warn-free-gb', ''],
    ['--warn-notify-url', 'file:///etc'],
  ])
    assert.equal((await pull(...wrong)).status, 2, wrong.join(' '))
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

test('the installer passes both options to the fetch job, or neither', t => {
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
  assert.equal(lastLine(), `${usual} --warn-free-gb "250" --warn-notify-url "${ROOM_URL}"`)
  const url = 'https://rooms.example.test/chat?a=1&b=2'
  assert.equal(
    lastLine('--min-free-gb', '100', '--warn-free-gb', '300.5', '--warn-notify-url', url),
    `${base} "100" --remote-repo "~/guardian" --warn-free-gb "300.5" --warn-notify-url "${url}"`,
  )
  assert.equal(lastLine('--warn-free-gb', '0'), usual)
  assert.equal(lastLine('--warn-notify-url', ''), usual)
  const repos = ['kovo-worker-0=~/guardian', 'kovo-worker-1=~/guardian-lab/repo']
  const repoFlags = repos.flatMap(repo => ['--worker-repo', repo])
  const rendered = repos.map(repo => ` --worker-repo "${repo}"`).join('')
  assert.equal(lastLine(...repoFlags, '--warn-free-gb', '0'), usual + rendered)
  assert.equal(
    lastLine(...repoFlags),
    `${usual}${rendered} --warn-free-gb "250" --warn-notify-url "${ROOM_URL}"`,
  )
  for (const wrong of [
    ...BAD_WORKER_REPOS.map(repo => ['--worker-repo', repo]),
    ['--worker-repo'],
    ['--warn-free-gb', '-1'],
    ['--warn-free-gb', ''],
    ['--warn-notify-url'],
    ['--warn-notify-url', 'ftp://x'],
    ['--warn-notify-url', 'http://x/%h'],
    ['--warn-notify-url', 'http://x/" --json "'],
  ]) {
    const { status, stderr } = install(...wrong)
    assert.equal(status, 2, wrong.join(' '))
    assert.match(stderr, /^install-devbox\.sh: /m)
  }
  assert.match(install('--help').stdout, /--dry-run {6}print the units and write nothing\n$/)
})
