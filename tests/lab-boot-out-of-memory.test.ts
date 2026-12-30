/**
 * `kovo lab boot` out-of-memory classification (hermetic, fake engine, temp dirs only):
 *   - each memory-exhaustion signature (ENOMEM / BuildKit ResourceExhausted, exit code 137 nobody asked for, an OOM-killed container,
 *     V8's "JavaScript heap out of memory") maps to `fixBy: 'sandbox_memory'`, never to the lab file
 *   - the hint reports the sandbox's and the host's memory and lists a lighter build before a bigger sandbox
 *   - every other build failure keeps `fixBy: 'compose_file'` and its old hint
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { startsBuildGate, withEgressFakes } from './helpers/lab-egress-engine.ts'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const lab: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot.mjs')).href)
const diag: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot-diagnostics.mjs')).href)
const jobs: any = await import(pathToFileURL(join(PKG_SRC, 'setup-jobs.mjs')).href)

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const fail = (stderr: string, code = 1): Res => ({ code, stdout: '', stderr })
const GIB = 1024 ** 3
const STOPPED_AT = '2026-12-01T00:00:05.5Z'
const NO_CONTAINERS = { kind: 'known', rows: [] }

const BUILD_OOM = {
  enomem:
    'ERROR: failed to solve: ResourceExhausted: process "/bin/sh -c cargo build --release" did not complete ' +
    'successfully: cannot allocate memory',
  sigkill:
    'ERROR: failed to solve: process "/bin/sh -c yarn build" did not complete successfully: exit code: 137',
  v8: 'FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory',
}

/** A fake engine: `docker info` reports `memTotal`; `inspect` reports `containers` rows; records docker calls. */
function fakeEngine(
  memTotal: string,
  containers: string[] = [],
  buildResult: Res = ok(),
  signals: number[] = [],
) {
  const calls: string[] = []
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async (_args: string[]): Promise<Res> => buildResult,
    docker: async (args: string[]) => {
      calls.push(args.join(' '))
      if (args[0] === 'info') return ok(`${memTotal}\n`)
      // Each container started, got `signals` through Docker, and ended.
      if (args[0] === 'events') {
        const sent = (i: number) => signals.map(signal => `c${i} kill ${signal}\n`).join('')
        return ok(containers.map((_, i) => `c${i} start\n${sent(i)}c${i} die\n`).join(''))
      }
      if (args[0] === 'ps') return ok(containers.map((_, i) => `c${i}\n`).join(''))
      if (args[0] === 'inspect')
        return ok(containers.map((row, i) => `c${i} ${row} ${STOPPED_AT}\n`).join(''))
      return assert.fail(`unexpected docker ${args.join(' ')}`)
    },
  })
  const { docker } = engine
  engine.docker = async (args: string[], options?: { input?: Buffer }) =>
    args.includes('{{.SystemTime}}') ? ok(`${STOPPED_AT}\n`) : docker(args, options)
  return { calls, engine }
}

const vmHost = { sandbox: { kind: 'linux', engine: 'vm' }, hostMemoryBytes: 16 * GIB }

test('each build-output memory signature is memory exhaustion; ordinary build errors are not', () => {
  for (const [name, line] of Object.entries(BUILD_OOM))
    assert.equal(diag.memoryEvidenceLine([`#12 step\n${line}\n`]), line, name)
  for (const other of [
    'ERROR: failed to solve: process "/bin/sh -c npm ci" did not complete successfully: exit code: 1',
    'npm ERR! 404 Not Found - GET https://registry.npmjs.org/left-padd',
    'error: could not compile `app` (bin "app") due to 3 previous errors',
    'listening on port 1370',
  ])
    assert.equal(diag.memoryEvidenceLine([other]), null, other)
})

test('an OOM-killed or exit-137 lab container is memory exhaustion; a crashed one is not', async () => {
  const oomKilled = fakeEngine(String(4 * GIB), ['db false 0', 'web true 137'])
  const killed = await diag.diagnoseOutOfMemory(oomKilled.engine, {
    what: 'The lab',
    texts: ['container web exited'],
    boot: { project: 'kovo-lab-app', before: NO_CONTAINERS },
    host: vmHost,
  })
  assert.equal(killed.kind, 'out_of_memory')
  assert.equal(killed.fixBy, 'sandbox_memory')
  assert.match(killed.hint, /killed web for running out of memory \(OOMKilled\)/)
  assert.ok(
    oomKilled.calls.includes('ps -aq --filter label=com.docker.compose.project=kovo-lab-app'),
  )

  // HUP (1) reloads a program and ends nothing, so the kernel killed it after that too.
  for (const signals of [[], [1]]) {
    const sigkill = fakeEngine(String(4 * GIB), ['web false 137'], ok(), signals)
    const by137 = await diag.diagnoseOutOfMemory(sigkill.engine, {
      what: 'web',
      texts: [''],
      boot: { project: 'p', before: NO_CONTAINERS },
      host: vmHost,
    })
    assert.equal(by137.kind, 'out_of_memory', `signals ${signals}`)
    assert.match(by137.hint, /web was killed with exit code 137/)
  }

  const crashed = fakeEngine(String(4 * GIB), ['web false 1'])
  const none = await diag.diagnoseOutOfMemory(crashed.engine, {
    what: 'web',
    texts: ['TypeError'],
    boot: { project: 'p', before: NO_CONTAINERS },
    host: vmHost,
  })
  assert.deepEqual(none, { kind: 'none' })

  const build = fakeEngine(String(4 * GIB), ['web true 137'])
  const noInspect = await diag.diagnoseOutOfMemory(build.engine, {
    what: 'x',
    texts: ['exit 1'],
    boot: null,
    host: vmHost,
  })
  assert.deepEqual(noInspect, { kind: 'none' }, 'a build never reads stale lab containers')
  assert.deepEqual(build.calls, [])
})

test('the memory hint reports both memory sizes, never blames the lab file, and orders the fixes', async () => {
  const { engine } = fakeEngine(String(8 * GIB))
  const res = await diag.diagnoseOutOfMemory(engine, {
    what: 'Building web',
    texts: [BUILD_OOM.enomem],
    boot: null,
    host: vmHost,
  })
  assert.match(res.hint, /^Building web ran out of memory in Kovo's sandbox/)
  assert.match(res.hint, /The sandbox has 8\.0 GiB of memory; this host has 16\.0 GiB\./)
  assert.match(res.hint, /not a mistake in the lab file/)
  assert.ok(
    res.hint.indexOf('1) make the lab build lighter') <
      res.hint.indexOf('2) give the sandbox more memory'),
  )
  assert.match(res.hint, /has no memory setting/)

  const unknown = fakeEngine('')
  const blind = await diag.diagnoseOutOfMemory(unknown.engine, {
    what: 'x',
    texts: [BUILD_OOM.v8],
    boot: null,
    host: vmHost,
  })
  assert.match(blind.hint, /could not read the sandbox's memory size/)

  const sandboxes = {
    native: { kind: 'linux', engine: 'native' },
    darwin: { kind: 'darwin' },
    win32: { kind: 'win32' },
    other: { kind: 'other', platform: 'freebsd' },
  }
  const advice = {
    native: /already shares all of its memory/,
    darwin: /fixed 4 GiB/,
    win32: /\.wslconfig/,
    other: /no supported way to change it on freebsd/,
  }
  const memory = { kind: 'known', bytes: 4 * GIB }
  for (const [name, sandbox] of Object.entries(sandboxes)) {
    const hint = diag.outOfMemoryHint('x', 'e', memory, { sandbox, hostMemoryBytes: 8 * GIB })
    assert.match(hint, advice[name as keyof typeof advice], name)
  }
})

function bootFixture(t: test.TestContext) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-oom-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'app')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  return { repo, home: join(user, '.kovo-home'), project: lab.labProjectName(repo) }
}

async function bootWithBuild(t: test.TestContext, build: Res) {
  const f = bootFixture(t)
  const model = {
    name: f.project,
    services: {
      web: { build: { context: f.repo }, expose: ['3000'], networks: { default: null } },
    },
    networks: { default: { name: `${f.project}_default` } },
  }
  const { engine } = fakeEngine(String(4 * GIB))
  const { compose } = engine
  engine.compose = async (args: string[], options?: { input?: Buffer }) => {
    if (startsBuildGate(args)) return compose(args, options)
    if (args.includes('version')) return ok('5.8.1\n')
    let rest = args.slice(args.lastIndexOf('-f') + 2)
    while (rest[0] === '--env-file') rest = rest.slice(2)
    if (rest[0] === 'config') return ok(JSON.stringify(model))
    if (rest[0] === 'build') return build
    return assert.fail(`unexpected compose ${rest.join(' ')}`)
  }
  return lab.labBoot(
    { cwd: f.repo, now: () => 0, sleep: async () => {}, runner: async () => assert.fail('no git') },
    {
      repo: f.repo,
      labSource: async () => ({ kind: 'host', path: f.repo }),
      composeFile: lab.LAB_COMPOSE_FILE,
      service: null,
      port: null,
      engine,
      rpc: async () => assert.fail('no rpc'),
      home: f.home,
      enableLocalLab: async () => assert.fail('no consent'),
      onProgress: () => {},
      knownProjectId: null,
    },
  )
}

test('kovo lab boot: an out-of-memory build fails as sandbox_memory; another build failure still blames the file', async t => {
  for (const [name, line] of Object.entries(BUILD_OOM)) {
    const res = await bootWithBuild(t, fail(line, name === 'sigkill' ? 137 : 1))
    assert.equal(res.kind, 'failed', name)
    assert.equal(res.stage, 'build', name)
    assert.equal(res.fixBy, 'sandbox_memory', name)
    assert.match(res.hint, /^Building web ran out of memory/, name)
    assert.doesNotMatch(res.hint, /Fix \.kovo/, name)
    assert.deepEqual(
      jobs.labBootFixes(res).map((r: any) => r.command),
      ['kovo lab boot --json'],
    )
  }
  const other = await bootWithBuild(
    t,
    fail(
      'ERROR: failed to solve: process "/bin/sh -c npm ci" did not complete successfully: exit code: 1',
    ),
  )
  assert.equal(other.fixBy, 'compose_file')
  assert.equal(
    other.hint,
    `Building web failed. Fix .kovo/lab.compose.yml (or the Dockerfile it builds) using the log tail, then retry. ${other.buildHosts.message}`,
  )
})
