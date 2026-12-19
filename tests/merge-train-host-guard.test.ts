/**
 * Merge-train host guard (scripts/lib/merge-train-host.mts): queue reads / writes run only on the host named by
 * `<state>/merge-train-host.json`. Off that host the CLI forwards the exact argv over ssh (an `ssh` shim on PATH
 * here), in-process callers (createDagMergeTrain) get a typed refusal, and a missing record refuses; the local
 * queue file is never touched. A malformed record throws.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(CLI).href)
const guard = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-host.mts')).href)
const REFUSED = 'EMERGETRAINHOSTREFUSED'
const SHA = 'a'.repeat(40)
const REMOTE = 'train-host-elsewhere.invalid'

function stateDir(t: { after: (fn: () => void) => void }, record: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mt-host-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  if (record !== undefined)
    writeFileSync(
      join(dir, 'merge-train-host.json'),
      typeof record === 'string' ? record : JSON.stringify(record),
    )
  return dir
}

function runCli(dir: string, args: string[], extraEnv: Record<string, string> = {}) {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_GATE_STATE_DIR: dir,
    ...extraEnv,
  }
  delete env.KOVO_MERGE_TRAIN_FORWARDED
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: dir,
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
}

const queueFile = (dir: string) => join(dir, 'merge-train-queue.json')

test('this_host: the CLI enqueues into the local queue, unforwarded', t => {
  const dir = stateDir(t, { host: hostname(), ssh: 'unused@nowhere', repo: '/nowhere' })
  const r = runCli(dir, ['enqueue', '--branch', 'agents/x', '--sha', SHA, '--skip-check'])
  assert.equal(r.status, 0, r.stderr)
  assert.doesNotMatch(r.stderr, /MERGE_TRAIN_FORWARDED/)
  const [entry] = q.readQueue(queueFile(dir)).entries
  assert.equal(entry.branch, 'agents/x')
  assert.equal(entry.state, 'queued')
  assert.doesNotThrow(() => guard.assertTrainHostLocal(dir, hostname()))
})

test('remote CLI: one ssh spawn runs the exact argv on the train host and relays its exit code', t => {
  // A fake train-host repo whose queue CLI echoes the argv it received; the ssh shim runs the remote command in sh.
  const remoteRepo = stateDir(t, undefined)
  mkdirSync(join(remoteRepo, 'scripts', 'lib'), { recursive: true })
  writeFileSync(
    join(remoteRepo, 'scripts', 'lib', 'merge-train-queue.mjs'),
    'process.stdout.write(JSON.stringify({ argv: process.argv.slice(2), ' +
      'from: process.env.KOVO_MERGE_TRAIN_FORWARDED, cwd: process.cwd() }) + "\\n"); process.exit(7)\n',
  )
  const dir = stateDir(t, { host: REMOTE, ssh: 'merge@train', repo: remoteRepo })
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const calls = join(dir, 'ssh-calls')
  writeFileSync(
    join(bin, 'ssh'),
    `#!/bin/sh\nprintf '%s\\n' "$1" >> '${calls}'\nshift\nexec sh -c "$1"\n`,
  )
  chmodSync(join(bin, 'ssh'), 0o755)
  const args = ['enqueue', '--branch', "agents/it's $(x) `y`", '--sha', SHA, '--skip-check']
  const r = runCli(dir, args, {
    PATH: `${bin}:${dirname(process.execPath)}:${process.env.PATH}`,
  })
  assert.equal(r.status, 7, r.stderr)
  assert.ok(r.stderr.includes(`MERGE_TRAIN_FORWARDED host=${REMOTE}\n`), r.stderr)
  assert.equal(readFileSync(calls, 'utf8'), 'merge@train\n') // exactly one ssh spawn, to the record's destination
  const remote = JSON.parse(r.stdout)
  assert.deepEqual(remote.argv, args)
  assert.equal(remote.from, hostname())
  assert.equal(remote.cwd, remoteRepo)
  assert.equal(existsSync(queueFile(dir)), false)
})

test('remote CLI (injected spawner): quoted command, remote code, and no second hop', t => {
  const dir = stateDir(t, { host: 'train-b', ssh: 'ops@train-b', repo: "/srv/kovo's repo" })
  const spawned: [string, string][] = []
  const lines: string[] = []
  const deps = {
    hostname: 'laptop-a',
    spawnSsh: (dest: string, command: string) => (spawned.push([dest, command]), 3),
    forwarded: false,
    stderr: (line: string) => lines.push(line),
  }
  const route = guard.routeTrainCli(
    ['drop', '--branch', 'agents/a b', '--reason', "it's"],
    dir,
    deps,
  )
  assert.deepEqual(route, { kind: 'forwarded', code: 3 })
  assert.deepEqual(spawned, [
    [
      'ops@train-b',
      `cd '/srv/kovo'\\''s repo' && KOVO_MERGE_TRAIN_FORWARDED='laptop-a' node scripts/lib/merge-train-queue.mjs ` +
        `'drop' '--branch' 'agents/a b' '--reason' 'it'\\''s'`,
    ],
  ])
  assert.deepEqual(lines, ['MERGE_TRAIN_FORWARDED host=train-b'])
  assert.throws(() => guard.routeTrainCli(['status'], dir, { ...deps, forwarded: true }), {
    code: REFUSED,
    message: /second hop/,
  })
  assert.equal(spawned.length, 1)
  assert.deepEqual(guard.routeTrainCli(['status'], dir, { ...deps, hostname: 'train-b' }), {
    kind: 'local',
  })
})

test('remote in-process: createDagMergeTrain refuses naming the train host; queue untouched', async t => {
  const dir = stateDir(t, { host: REMOTE, ssh: 'merge@train', repo: '/srv/kovo' })
  const said: string[] = []
  const train = q.createDagMergeTrain({
    repo: dir,
    env: { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir },
    say: (l: string) => said.push(l),
    lockTimeoutMs: 1000,
    lockPollMs: 10,
  })
  const opts = { stream: 'agents/x', preflightVerified: false, landing: undefined }
  await assert.rejects(
    train.enqueue('agents/x', opts),
    (err: { code: string; trainHost: string; message: string }) => {
      assert.equal(err.code, REFUSED)
      assert.equal(err.trainHost, REMOTE)
      assert.match(err.message, /not the merge-train host/)
      return true
    },
  )
  await assert.rejects(train.remerge('agents/x'), { code: REFUSED })
  assert.deepEqual(said, [])
  assert.equal(existsSync(queueFile(dir)), false)
})

test('missing record: CLI and in-process both refuse naming the file; queue untouched', async t => {
  const dir = stateDir(t, undefined)
  const r = runCli(dir, ['enqueue', '--branch', 'agents/x', '--sha', SHA, '--skip-check'])
  assert.equal(r.status, 1)
  assert.match(r.stderr, /no train-host record at .*merge-train-host\.json/)
  for (const cmd of [['status'], ['batch-band', '--clear'], ['release', '--branch', 'agents/x']])
    assert.equal(runCli(dir, cmd).status, 1, cmd.join(' '))
  assert.equal(existsSync(queueFile(dir)), false)
  assert.throws(() => guard.assertTrainHostLocal(dir, 'any-host'), {
    code: REFUSED,
    trainHost: null,
  })
})

test('malformed record throws (never a refusal, never a fallback)', t => {
  const shapes: unknown[] = [
    '{not json',
    '[]',
    { host: 'a', ssh: 'b' },
    { host: 'a', ssh: 'b', repo: '/r', extra: 1 },
    { host: '', ssh: 'b', repo: '/r' },
    { host: 'a', ssh: '-oProxyCommand=x', repo: '/r' },
  ]
  for (const shape of shapes) {
    const dir = stateDir(t, shape)
    assert.throws(
      () => guard.assertTrainHostLocal(dir, 'a'),
      (err: { code?: string; message: string }) =>
        err.code !== REFUSED && /merge-train host record .* is malformed/.test(err.message),
      JSON.stringify(shape),
    )
  }
  const dir = stateDir(t, '{not json')
  const r = runCli(dir, ['status'])
  assert.equal(r.status, 1)
  assert.match(r.stderr, /is malformed/)
  assert.equal(existsSync(queueFile(dir)), false)
})
