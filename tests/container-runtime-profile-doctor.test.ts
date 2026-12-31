import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { release, tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'

const pkg = join(import.meta.dirname, '..', 'packages', 'cli')
const { runCli } = await import(pathToFileURL(join(pkg, 'src', 'cli.mjs')).href)
const { materializeStack } = await import(pathToFileURL(join(pkg, 'src', 'stack.mjs')).href)
const runProcess = promisify(execFile)

type Routes = Record<string, { headers?: Record<string, string>; body: unknown }>
type DockerResult = { code: number; stdout: string; stderr: string }
type DockerRunner = (cmd: string, args: string[]) => Promise<DockerResult>

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c58-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function engineSocket(
  t: TestContext,
  routes: Routes | 'stall',
  received: string[] = [],
): Promise<string> {
  const socketPath = join(scratch(t), 'engine.sock')
  await listenDisposable(
    fromTest(t),
    (req, res) => {
      const path = req.url ?? ''
      received.push(path)
      if (routes === 'stall') return
      const route = routes[path]
      if (!route) {
        res.writeHead(404).end()
        return
      }
      res.writeHead(200, route.headers)
      res.end(typeof route.body === 'string' ? route.body : JSON.stringify(route.body))
    },
    { socketPath },
  )
  return socketPath
}

const docker: DockerRunner = async (_cmd, args) => {
  if (args[0] === 'info') return { code: 0, stdout: '27.3.1\n', stderr: '' }
  if (args[0] === 'compose' && args[1] === 'version')
    return { code: 0, stdout: 'v2.29.1\n', stderr: '' }
  if (args[0] === 'version') {
    return {
      code: 0,
      stdout: JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }),
      stderr: '',
    }
  }
  return { code: 0, stdout: '', stderr: '' }
}

const HEALTHY = { status: 200, headers: {}, text: 'ok' }

async function doctor(
  t: TestContext,
  env: Record<string, string>,
  runner = docker,
  health = HEALTHY,
) {
  const home = scratch(t)
  materializeStack(home)
  let stdout = ''
  const code = await runCli(['doctor', '--dir', home, '--json'], {
    env,
    homedir: home,
    nodeVersion: '24.1.0',
    platform: 'linux',
    runner,
    request: async () => health,
    readTextFile: () => {
      throw Object.assign(new Error('fixture has no AppArmor sysctl'), { code: 'ENOENT' })
    },
    stdout: (line: string) => {
      stdout += line
    },
    stderr: () => {},
  })
  const envelope = JSON.parse(stdout)
  assert.equal(envelope.schemaVersion, 'kovo.agent/v1')
  assert.equal(code, envelope.exitCode)
  const report = envelope.data
  assert.equal(code, report.ok ? 0 : 1)
  return report
}

function podman(networkBackend: string): Routes {
  return {
    '/version': {
      body: { Version: '5.3.1', ApiVersion: '1.41', Components: [{ Name: 'Podman Engine' }] },
    },
    '/info': {
      body: {
        KernelVersion: release(),
        OperatingSystem: 'linux',
        SecurityOptions: ['name=rootless'],
      },
    },
    '/_ping': { body: 'OK' },
    '/libpod/info': {
      body: { host: { networkBackend, security: { rootless: true, selinuxEnabled: true } } },
    },
  }
}

test('the packaged doctor profiles Podman by its server components through the active Docker context', async t => {
  const received: string[] = []
  const socketPath = await engineSocket(t, podman('netavark'), received)
  const home = scratch(t)
  writeFileSync(
    join(home, 'docker'),
    `#!/bin/sh
case "$1" in
  context) printf '%s\n' "$FIXTURE_ENGINE_ENDPOINT" ;;
  info) printf '5.3.1\n' ;;
  version) printf '%s\n' '{"Server":{"Version":"5.3.1","ApiVersion":"1.47"}}' ;;
  compose) printf 'v2.29.1\n' ;;
  image) printf 'sha256:fixture\n' ;;
  *) exit 1 ;;
esac
`,
    { mode: 0o700 },
  )
  // The real process reads the host's AppArmor userns sysctl (Ubuntu 24.04 CI restricts it), so the exit
  // code is host-dependent: parse the report on either exit and pin the exit code to `report.ok`.
  const run = runProcess(
    process.execPath,
    [join(pkg, 'bin', 'kovo.mjs'), 'doctor', '--dir', home, '--json'],
    {
      env: {
        PATH: [home, '/usr/bin', '/bin'].join(delimiter),
        HOME: home,
        DOCKER_CONTEXT: 'fixture',
        DOCKER_HOST: 'tcp://127.0.0.1:2375',
        FIXTURE_ENGINE_ENDPOINT: `unix://${socketPath}`,
        KOVO_ALLOW_LOCAL_LAB: '1',
      },
      timeout: 4_000,
    },
  ).then(
    ({ stdout }) => ({ code: 0, stdout }),
    (error: { code?: unknown; stdout?: unknown }) => {
      if (error.code !== 1 || typeof error.stdout !== 'string') throw error
      return { code: 1, stdout: error.stdout }
    },
  )
  const { code, stdout } = await run
  const report = JSON.parse(stdout).data
  assert.equal(code, report.ok ? 0 : 1)
  const { runtimeProfile } = report
  assert.equal(runtimeProfile.status, 'profiled')
  assert.equal(runtimeProfile.allowLocalLab, true)
  assert.equal(runtimeProfile.socketPath, socketPath)
  const { profile } = runtimeProfile
  assert.equal(profile.engine, 'podman')
  assert.equal(profile.rootless, true)
  assert.deepEqual(profile.selinux, { enabled: true, scratchMountLabel: 'Z' })
  assert.deepEqual(profile.builder, { kind: 'buildah', rootless: true })
  assert.equal(profile.vm.backed, process.platform !== 'linux')
  assert.deepEqual(profile.network, { kind: 'podman', backend: 'netavark' })
  assert.equal(profile.labBridgeIpv4, 'omit_inhibit_ipv4')
  assert.deepEqual(received.sort(), ['/_ping', '/info', '/libpod/info', '/version'])

  const cniSocket = await engineSocket(t, podman('cni'))
  const cni = await doctor(t, { DOCKER_HOST: `unix://${cniSocket}` })
  assert.equal(cni.runtimeProfile.profile.labBridgeIpv4, 'inhibit_ipv4')
})

test('Docker keeps inhibit_ipv4 and reports BuildKit, userns and VM backing from server facts', async t => {
  const socketPath = await engineSocket(t, {
    '/version': {
      body: { Version: '27.3.1', ApiVersion: '1.47', Components: [{ Name: 'Engine' }] },
    },
    '/info': {
      body: {
        KernelVersion: '6.10.14-linuxkit',
        OperatingSystem: 'Docker Desktop',
        SecurityOptions: ['name=seccomp,profile=builtin', 'name=rootless', 'name=userns'],
      },
    },
    '/_ping': { headers: { 'Builder-Version': '2' }, body: 'OK' },
  })
  const { runtimeProfile } = await doctor(t, { DOCKER_HOST: `unix://${socketPath}` })
  assert.equal(runtimeProfile.status, 'profiled')
  assert.equal(runtimeProfile.allowLocalLab, false)
  const { profile } = runtimeProfile
  assert.equal(profile.engine, 'docker')
  assert.equal(profile.apiVersion, '1.47')
  assert.equal(profile.rootless, true)
  assert.equal(profile.usernsRemap, true)
  assert.deepEqual(profile.builder, { kind: 'buildkit', rootless: true })
  assert.deepEqual(profile.selinux, { enabled: false, scratchMountLabel: 'none' })
  assert.equal(profile.vm.backed, process.platform !== 'linux' || release() !== '6.10.14-linuxkit')
  assert.equal(profile.vm.operatingSystem, 'Docker Desktop')
  assert.deepEqual(profile.network, { kind: 'docker_bridge' })
  assert.equal(profile.labBridgeIpv4, 'inhibit_ipv4')
})

test('a Kovo that cannot reach a Docker with SELinux names SELinux until its proxy runs without a label', async t => {
  const socketPath = await engineSocket(t, {
    '/version': { body: { Version: '29.10.2', Components: [{ Name: 'Engine' }] } },
    '/info': { body: { SecurityOptions: ['name=seccomp,profile=builtin', 'name=selinux'] } },
    '/_ping': { body: 'OK' },
  })
  const health = {
    status: 503,
    headers: {},
    text: JSON.stringify({ status: 'degraded', checks: { docker: 'unavailable' } }),
  }
  const hintWith = async (SecurityOpt: string[] | null) => {
    const runner: DockerRunner = async (cmd, args) => {
      if (args[0] === 'compose' && args.includes('ps'))
        return { code: 0, stdout: 'abc123\n', stderr: '' }
      if (args[0] === 'inspect')
        return { code: 0, stdout: JSON.stringify([{ HostConfig: { SecurityOpt } }]), stderr: '' }
      return docker(cmd, args)
    }
    const { checks } = await doctor(t, { DOCKER_HOST: `unix://${socketPath}` }, runner, health)
    const row = checks.find((check: { id: string }) => check.id === 'health')
    assert.equal(row.status, 'FAIL')
    assert.match(row.remediation[0].command, /^kovo up /)
    return row.hint
  }
  assert.match(await hintWith(null), /^SELinux is on in this Docker .*: kovo up /)
  assert.doesNotMatch(await hintWith(['label=disable']), /SELinux/)
})

test('the runtime profile refuses plaintext and the compose proxy without dialing them', async t => {
  const received: string[] = []
  const peer = await listenDisposable(
    fromTest(t),
    (req, res) => {
      received.push(req.url ?? '')
      res.writeHead(500).end()
    },
    { host: '127.0.0.1' },
  )
  const local = await doctor(t, { DOCKER_HOST: `tcp://127.0.0.1:${peer.port}` })
  assert.equal(local.runtimeProfile.status, 'refused')
  assert.equal(local.runtimeProfile.code, 'PLAINTEXT_TCP_ENGINE')
  const proxy = await doctor(t, { DOCKER_HOST: 'tcp://docker-proxy:2375' })
  assert.equal(proxy.runtimeProfile.status, 'refused')
  assert.equal(proxy.runtimeProfile.code, 'LAB_REQUIRES_HOST_DOCKER')
  assert.match(proxy.runtimeProfile.detail, /docker-proxy/)
  assert.deepEqual(received, [])
})

test('a stalled engine socket times out while the independent doctor checks finish', async t => {
  const received: string[] = []
  const socketPath = await engineSocket(t, 'stall', received)
  const { checks, runtimeProfile } = await doctor(t, { DOCKER_HOST: `unix://${socketPath}` })
  assert.equal(runtimeProfile.status, 'timeout')
  assert.match(runtimeProfile.detail, /3000 ms/)
  assert.ok(Number.isFinite(runtimeProfile.durationMs))
  assert.deepEqual(received.sort(), ['/_ping', '/info', '/version'])
  assert.equal(checks.find((check: { id: string }) => check.id === 'docker').status, 'PASS')
})

test('kovo doctor overlaps Docker probes and keeps the report order and durationMs telemetry', async t => {
  const { promise: composeStarted, resolve: releaseInfo } = Promise.withResolvers<void>()
  const runner: DockerRunner = async (cmd, args) => {
    if (args[0] === 'info') await composeStarted
    if (args[0] === 'compose' && args[1] === 'version') releaseInfo()
    return docker(cmd, args)
  }
  const report = await doctor(t, { DOCKER_HOST: 'tcp://127.0.0.1:2375' }, runner)
  assert.deepEqual(
    report.checks.map((check: { id: string }) => check.id),
    [
      'node',
      'docker',
      'docker-api',
      'apparmor-userns',
      'compose',
      'buildx',
      'stack-files',
      'health',
      'isolation',
      'worker-image',
      'local-lab',
      'server-image',
      'scan-worker',
      'container-limits',
    ],
  )
  assert.ok(
    report.checks.every((check: { durationMs: unknown }) => typeof check.durationMs === 'number'),
  )
})
