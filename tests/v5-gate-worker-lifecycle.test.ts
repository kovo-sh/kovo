/**
 * The worker container on a real engine: how it is locked down, what its shell can reach, and that no container outlives the
 * operation that made it. Its create arguments and the clean-up logic without an engine are in
 * `v4-m3-worker-sast-templates.test.ts`.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or worker image fails every test.
 */
import assert from 'node:assert/strict'
import { execFile as execFileCb } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { before } from 'node:test'
import { promisify } from 'node:util'
import { MOUNTS } from '../src/server/runtime/sandbox/mount-manifest.ts'
import { LinuxWorkerBackend, dockerCliRunner } from '../src/server/runtime/sandbox/worker-backend.ts'
import { createSuiteBMockRepo } from './v3-fullstack-lab/mock-repo.ts'

const execFile = promisify(execFileCb)

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const skip = REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'
const image = new LinuxWorkerBackend().workerImage

before(async () => {
  // Rejects with the engine's own words when the daemon or the image is missing.
  if (REQUIRE_DOCKER) await execFile('docker', ['image', 'inspect', image], { timeout: 5_000 })
})

const job = () => ({ assignmentId: randomUUID(), files: [], command: 'true', outputs: [] as string[] })

function makeTempDir(t: test.TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  chmodSync(dir, 0o755)
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('A1 worker v3: --network none/read-only/cap-drop ALL/no-new-privileges/UID 10001, v3 limits, air-gapped shell_exec', { skip }, async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v3-worker-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const reposDir = join(root, 'repos')
  mkdirSync(reposDir, { recursive: true })
  createSuiteBMockRepo(reposDir)
  const wsDir = join(root, 'ws')
  mkdirSync(wsDir)

  const backend = new LinuxWorkerBackend({ workspace: { id: 'v3-worker-ws', directory: wsDir } })
  const assignmentId = randomUUID()
  const abort = new AbortController()
  const session = await backend.openSession(assignmentId, abort.signal, { reposDir })
  t.after(() => session.close())

  // `openSession` returns before the container is up; an answer from its shell means that it runs.
  const first = await session.shellExec({ command: 'true', timeoutMs: 30_000 }, AbortSignal.timeout(60_000))
  assert.equal(first.exitCode, 0)
  const running = await execFile('docker', ['ps', '-q', '--filter', `label=dev.kovo.assignment=${assignmentId}`])
  const containerId = running.stdout.trim()
  assert.ok(containerId, 'session container must be running')
  const inspect = JSON.parse((await execFile('docker', ['inspect', containerId])).stdout)[0]
  const hc = inspect.HostConfig
  assert.equal(hc.NetworkMode, 'none')
  assert.equal(hc.ReadonlyRootfs, true)
  assert.equal(hc.Privileged, false)
  assert.deepEqual(hc.CapDrop, ['ALL'])
  assert.ok((hc.SecurityOpt ?? []).some((o: string) => /no-new-privileges/.test(o)))
  assert.equal(inspect.Config.User, '10001:10001')
  assert.equal(hc.Memory, 1536 * 1024 * 1024)
  assert.equal(hc.MemorySwap, 1536 * 1024 * 1024)
  assert.equal(hc.NanoCpus, 2_000_000_000)
  assert.equal(hc.PidsLimit, 256)
  assert.match(hc.Tmpfs['/tmp'], /noexec/)
  assert.match(hc.Tmpfs['/tmp'], /size=128m/)
  const reposMount = (inspect.Mounts as Array<{ Destination: string; RW: boolean }>).find(m => m.Destination === '/repos')
  assert.ok(reposMount, '/repos must be mounted')
  assert.equal(reposMount.RW, false, '/repos must be read-only')
  // Session mounts = repos + host-owned IPC plumbing, each with the manifest's RW policy (no extra host paths).
  const sessionMounts = [MOUNTS.repos, MOUNTS.ipc].map(m => [m.target, !m.readonly]).sort()
  const actualMounts = (inspect.Mounts as Array<{ Destination: string; RW: boolean }>).map(m => [m.Destination, m.RW]).sort()
  assert.deepEqual(actualMounts, sessionMounts, 'only manifest session mounts may be bind-mounted')

  // Native shell_exec (python3 / node): no sockets, UID 10001, /repos read-only, timeout enforced.
  const pyScript = [
    'import os, socket',
    'print("uid", os.getuid())',
    's = socket.socket(); s.settimeout(1)',
    'try:',
    '    s.connect(("1.1.1.1", 80)); print("NET-REACHED")',
    'except Exception as e:',
    '    print("net-blocked", type(e).__name__)',
    'try:',
    '    open("/repos/northstar-app/pwned.txt", "w").write("x"); print("REPOS-WRITABLE")',
    'except Exception as e:',
    '    print("repos-readonly", type(e).__name__)',
  ].join('\n')
  const shell = session.shellExec.bind(session)
  const decoded = (src: string) => `"$(printf %s ${Buffer.from(src).toString('base64')} | base64 -d)"`
  const py = await shell({ command: `python3 -c ${decoded(pyScript)}`, timeoutMs: 30_000 }, AbortSignal.timeout(60_000))
  assert.equal(py.truncated, false)
  assert.match(py.stdout, /uid 10001/)
  assert.match(py.stdout, /net-blocked/)
  assert.ok(!py.stdout.includes('NET-REACHED'))
  assert.match(py.stdout, /repos-readonly/)

  const nodeProbe =
    "fetch('http://1.1.1.1', { signal: AbortSignal.timeout(1500) })" +
    ".then(() => console.log('NET-REACHED'), () => console.log('net-blocked'))"
  const node = await shell({ command: `node -e ${decoded(nodeProbe)}`, timeoutMs: 30_000 }, AbortSignal.timeout(60_000))
  assert.match(node.truncated ? node.head : node.stdout, /net-blocked/)

  const spin = await shell({ command: 'python3 -c "while True: pass"', timeoutMs: 2_000 }, AbortSignal.timeout(60_000))
  assert.equal(spin.timedOut, true)
})
test('M3-T4: kovo-worker:v4 runs shell_exec as uid 10001 and denies network/RO-mount writes', { skip }, async (t) => {
  const reposDir = makeTempDir(t, 'kovo-m3-sec-')
  const appDir = join(reposDir, 'app')
  mkdirSync(appDir, { recursive: true })
  writeFileSync(join(appDir, 'index.ts'), 'export const ok = true\n')

  const backend = new LinuxWorkerBackend()
  const session = await backend.openSession(randomUUID(), AbortSignal.timeout(30_000), { reposDir })
  t.after(() => session.close())

  const probeSource = `
import fs from 'node:fs';
import net from 'node:net';
let roErr = false;
try { fs.writeFileSync('/repos/app/pwn.txt', 'x'); } catch { roErr = true; }
const sock = net.connect({ host: '1.1.1.1', port: 80, timeout: 500 });
sock.on('error', () => { process.stdout.write(JSON.stringify({ uid: process.getuid(), roErr, netBlocked: true })); });
sock.on('connect', () => { process.stdout.write(JSON.stringify({ uid: process.getuid(), roErr, netBlocked: false })); sock.destroy(); });
`
  const encoded = Buffer.from(probeSource).toString('base64')
  const scriptRes = await session.shellExec(
    { command: `node --input-type=module -e "$(printf %s ${encoded} | base64 -d)"`, timeoutMs: 10_000 },
    AbortSignal.timeout(15_000),
  )
  assert.equal(scriptRes.truncated, false)
  const probe = JSON.parse(scriptRes.stdout) as { uid: number; roErr: boolean; netBlocked: boolean }
  assert.equal(probe.uid, 10001)
  assert.equal(probe.roErr, true)
  assert.equal(probe.netBlocked, true)
})

test('shell_exec: >64 KiB output spills to scratch without terminating the worker session', { skip }, async () => {
  const backend = new LinuxWorkerBackend({ runId: 'run-v6-verify-ipc' })
  const session = await backend.openSession(randomUUID(), AbortSignal.timeout(90_000))
  const shell = session.shellExec.bind(session)
  try {
    // A genuinely large output: the combined stream spills to the worker scratch (head/tail + outputPath) instead of
    // tripping the host's 64 KiB NDJSON line guard.
    const large = await shell({ command: 'head -c 100000 /dev/zero | tr "\\0" a', timeoutMs: 30_000 }, AbortSignal.timeout(60_000))
    assert.equal(large.exitCode, 0)
    assert.equal(large.truncated, true)
    assert.equal(large.totalBytes, 100_000)
    assert.ok(large.truncated && large.outputPath.startsWith('/'), 'spilled output carries its scratch locator')

    const alive = await shell({ command: 'echo still-alive', timeoutMs: 10_000 }, AbortSignal.timeout(30_000))
    assert.equal(alive.exitCode, 0)
    assert.equal(alive.truncated ? alive.head : alive.stdout, 'still-alive\n')

    const timedOut = await shell({ command: 'sleep 30', timeoutMs: 1_200 }, AbortSignal.timeout(30_000))
    assert.equal(timedOut.exitCode, 124)
    assert.equal(timedOut.timedOut, true)

    const afterTimeout = await shell({ command: 'echo alive-after-timeout', timeoutMs: 10_000 }, AbortSignal.timeout(30_000))
    assert.equal(afterTimeout.exitCode, 0)
    assert.equal(afterTimeout.truncated ? afterTimeout.head : afterTimeout.stdout, 'alive-after-timeout\n')
  } finally {
    await session.close()
  }
})

test('worker lifecycle (docker): abandoned created container is reaped, fresh created container survives', { skip }, async t => {
  const staleName = 'kovo-' + randomUUID()
  const freshName = 'kovo-' + randomUUID()
  const now = Date.now()
  const create = (name: string, createdAt: number) => execFile('docker', [
    'container', 'create', '--name', name, '--network', 'none',
    '--label', 'dev.kovo.assignment=' + randomUUID(),
    '--label', 'dev.kovo.session=gate-v5-test',
    '--label', 'dev.kovo.created-at=' + createdAt,
    image, '--session',
  ], { timeout: 15_000 })
  await create(staleName, now - 10 * 60_000)
  await create(freshName, now)
  t.after(async () => {
    await execFile('docker', ['container', 'rm', '--force', staleName, freshName], { timeout: 15_000 }).catch(() => undefined)
  })
  const backend = new LinuxWorkerBackend()
  const list = async (name: string) => (await execFile('docker', ['container', 'ls', '--all', '--no-trunc', '--filter', 'name=^' + name + '$', '--format', '{{.ID}}'], { timeout: 5_000 })).stdout.trim()
  // `docker rm` is best-effort in a sweep, so the production sweep runs again until the engine no longer lists it.
  const hung = AbortSignal.timeout(60_000)
  do {
    hung.throwIfAborted()
    await backend.reclaimInactive()
  } while (await list(staleName) !== '')
  assert.notEqual(await list(freshName), '', 'a fresh created container may be an in-flight create from another stream')
})

async function containersForAssignment(assignmentId: string) {
  const { stdout } = await execFile('docker', [
    'container', 'ls', '--all', '--filter', `label=dev.kovo.assignment=${assignmentId}`, '--format', '{{.ID}} {{.Names}} {{.Status}}',
  ], { timeout: 5_000 })
  return stdout.trim()
}

test('worker lifecycle (docker): normal completion leaves no container behind', { skip }, async () => {
  const backend = new LinuxWorkerBackend()
  const raw = job()
  const result = await backend.run(raw, AbortSignal.timeout(60_000))
  assert.equal(result.exitCode, 0)
  assert.equal(await containersForAssignment(raw.assignmentId), '', 'a completed worker must be removed')
})

test('worker lifecycle (docker): forced start failure removes the created container exactly once', { skip }, async () => {
  let createSeen = false
  let removed = 0
  const runner = async (args: string[], signal: AbortSignal, input?: string) => {
    if (args[0] === 'container' && args[1] === 'create') createSeen = true
    if (args[0] === 'container' && args[1] === 'start') throw new Error('simulated start failure')
    if (args[0] === 'container' && args[1] === 'rm') removed += 1
    return dockerCliRunner(args, signal, input)
  }
  const backend = new LinuxWorkerBackend({ dockerRunner: runner })
  const raw = job()
  await assert.rejects(() => backend.run(raw, AbortSignal.timeout(30_000)), /simulated start failure/)
  assert.equal(createSeen, true, 'the container must have been created before start failed')
  assert.equal(removed, 1, 'cleanup must run exactly once')
  assert.equal(await containersForAssignment(raw.assignmentId), '', 'a failed startup must not leak its container')
})

test('worker lifecycle (docker): double-close and abort never throw "removal already in progress"', { skip }, async () => {
  const backend = new LinuxWorkerBackend()
  const raw = job()
  const session = await backend.openSession(raw.assignmentId, AbortSignal.timeout(30_000))
  await Promise.all([session.close(), session.close(), session.close()])
  assert.equal(await containersForAssignment(raw.assignmentId), '', 'double-close must still remove the container')
  await session.close().catch(() => undefined)

  const abortAssignment = randomUUID()
  const controller = new AbortController()
  const aborted = await backend.openSession(abortAssignment, controller.signal)
  controller.abort(new Error('scope revoked'))
  await aborted.close().catch(() => undefined)
  assert.equal(await containersForAssignment(abortAssignment), '', 'an aborted session must not leak its container')
})
