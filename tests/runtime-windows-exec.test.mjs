// The kovo WSL distro runs every program with `wsl --exec` (no distro shell): docker arguments built from lab files
// (inline build scripts, host names) reach docker verbatim, and the repo import passes its distro path as an argv
// entry, never inside a shell script. Hermetic: fake exec and a temp home; no WSL, Docker or network.
import assert from 'node:assert/strict'
import * as fsp from 'node:fs/promises'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { publishJob, JOB_SCHEMA } from '../packages/cli/src/background-job.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { runStackDocker } from '../packages/cli/src/stack.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

/** Arguments a shell would re-parse: command substitution, quotes, newlines and backticks. */
const HOSTILE = [
  'a$(id).test',
  `node -e "require('http').get('http://web:3000/', r => process.exit(r.statusCode < 500 ? 0 : 1))"`,
  "it's 'quoted'",
  'line one\nline two',
  '`touch /tmp/pwned`',
  '$HOME && echo; rm -rf /',
]

const MERGE = { image: 'kovo:test', mode: 'merge' }

/** A Windows host whose kovo distro exists (dockerd starts) and Docker Desktop is absent. */
function distroHost(t, { fail } = {}) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-wsl-exec-'))
  t.after(() => rmSync(user, { force: true, recursive: true }))
  /** @type {{ cmd: string, args: string[] }[]} */
  const calls = []
  const exec = async (cmd, args) => {
    calls.push({ cmd, args })
    if (cmd === 'docker') return { code: 1, stdout: '', stderr: 'no docker' }
    if (cmd === 'wsl' && args[0] === '--list') return { code: 0, stdout: 'kovo\r\n', stderr: '' }
    if (cmd === 'wsl' && fail?.(args)) return { code: 1, stdout: '', stderr: '' }
    return { code: 0, stdout: '', stderr: '' }
  }
  const ctx = {
    exec,
    fetch: async () => assert.fail('unexpected network request'),
    fs: fsp,
    homedir: () => user,
    log: () => {},
    interactive: false,
    arch: 'x64',
    notice: () => {},
    sleep: async () => {},
  }
  return { ctx, calls, wslCalls: () => calls.filter(c => c.cmd === 'wsl').map(c => c.args) }
}

test('docker arguments with $(...), quotes, newlines and backticks reach docker in the distro verbatim', async t => {
  const host = distroHost(t)
  const runtime = await windows.detect(host.ctx)
  assert.equal(runtime.kind, 'ready')
  assert.equal(runtime.engine, 'wsl-kovo')
  /** @type {{ command: string, argv: string[] }[]} */
  const ran = []
  const runner = async (command, argv) => {
    ran.push({ command, argv })
    return { code: 0, stdout: '', stderr: '' }
  }
  await runStackDocker({ stackRuntime: runtime, runner, env: {} }, {}, [
    'run',
    '--rm',
    'alpine',
    'sh',
    '-c',
    ...HOSTILE,
  ])
  assert.deepEqual(ran, [
    {
      command: 'wsl',
      argv: ['-d', 'kovo', '--exec', 'docker', 'run', '--rm', 'alpine', 'sh', '-c', ...HOSTILE],
    },
  ])
  const compose = windows.wslComposeArgv(['build', '--build-arg', HOSTILE[0]])
  assert.deepEqual(compose, [
    'wsl',
    '-d',
    'kovo',
    '--exec',
    'docker',
    'compose',
    'build',
    '--build-arg',
    HOSTILE[0],
  ])
})

test('no wsl call into the kovo distro hands its command to the distro login shell', async t => {
  const host = distroHost(t)
  await windows.detect(host.ctx)
  const imported = await windows.importRepo(host.ctx, "C:\\Users\\a\\it's $(id) `x`", MERGE)
  assert.equal(imported.kind, 'imported')
  const intoDistro = host.wslCalls().filter(args => args[0] === '-d')
  assert.ok(intoDistro.length >= 4)
  for (const args of intoDistro) {
    assert.ok(!args.includes('--'), `wsl ${args.join(' ')} goes through the distro shell`)
    assert.ok(args.includes('--exec'), `wsl ${args.join(' ')} must run its program with --exec`)
  }
  const prep = intoDistro.filter(args => ['rm', 'mkdir'].includes(args[args.indexOf('--exec') + 1]))
  // Only the folder the archive is unpacked in is ever deleted, never the copy a running lab may use.
  const next = imported.distroPath.replace(/([^/]+)$/, '.$1.next')
  assert.deepEqual(prep, [
    ['-d', 'kovo', '-u', 'root', '--exec', 'rm', '-rf', next],
    ['-d', 'kovo', '-u', 'root', '--exec', 'mkdir', '-p', next],
    ['-d', 'kovo', '-u', 'root', '--exec', 'rm', '-rf', next],
  ])
})

test('a failed distro preparation always names a reason, even when wsl prints nothing', async t => {
  const host = distroHost(t, { fail: args => args.includes('mkdir') })
  const imported = await windows.importRepo(host.ctx, 'C:\\Users\\a\\repo', MERGE)
  assert.equal(imported.kind, 'blocked')
  assert.match(
    imported.reason,
    /^Could not prepare \/var\/lib\/kovo\/apps\/repo-[0-9a-f]{8} in the distro \(mkdir\): \S/,
  )
  assert.match(imported.reason, /code 1/)
})

test('polling a running Windows lab boot keeps its distro copy: the repo is imported only when a boot starts', async t => {
  const h = harness(t, 'win32')
  for (const dir of ['.git', '.kovo']) mkdirSync(join(h.repo, dir))
  const task = {
    kind: 'lab_boot',
    repo: h.repo,
    source: { kind: 'distro', path: '/var/lib/kovo/apps/repo-0123abcd' },
    composeFile: '.kovo/lab.compose.yml',
    service: null,
    port: null,
    projectId: null,
  }
  const progress = { label: 'building web', step: 3, total: 7 }
  publishJob(h.home, labJobName(h.repo), {
    schema: JOB_SCHEMA,
    kind: 'running',
    pid: process.pid,
    task,
    startedAt: Date.now(),
    progress,
  })
  let clock = Date.now()
  const out = await h.cli(['lab', 'boot', '--json'], {
    now: () => (clock += 5_000),
    sleep: async () => {},
  })
  assert.equal(out.envelope?.status, 'ok', out.stdout)
  assert.deepEqual(out.data.job.progress, progress)
  assert.deepEqual(out.data.source, { kind: 'distro', path: '/var/lib/kovo/apps/repo-0123abcd' })
  assert.deepEqual(h.win, [], 'a poll must not delete and re-copy the repo under the running build')
})
