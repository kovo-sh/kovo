/**
 * Container runtime profile + parallel doctor contracts (c58 M4):
 *   1. a `podman-docker` shim classifies as Podman from the server's own `/version` components (no binary name);
 *      only a verified Podman `netavark` backend omits the lab bridge `inhibit_ipv4` option;
 *   2. a Docker engine keeps `com.docker.network.bridge.inhibit_ipv4=true` and reports rootless BuildKit / VM facts;
 *   3. plaintext `tcp://:2375` (and the compose `docker-proxy`) are refused before any engine byte is sent;
 *   4. a stalled engine socket ends as `status: 'timeout'` at the operator timeout (latency is telemetry only);
 *   5. `kovo doctor` overlaps its Docker probes and keeps the pinned report order.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { runDoctorChecks, labDoctorProbes } from '../src/server/runtime/lab/lab-doctor.ts'
import {
  labBridgeIpv4Policy,
  probeContainerRuntimeProfile,
  unixSocketEngineTransport,
  type RuntimeProfileDeps,
} from '../src/server/runtime/sandbox/container-runtime-profile.ts'
import { resolveWorkerDockerHost } from '../src/server/runtime/sandbox/worker-backend-portability.ts'
import { fromTest } from './helpers/disposable.ts'

const HOST_KERNEL = '6.12.0-host'

type Routes = Record<string, { headers?: Record<string, string>; body: unknown }>

async function engineSocket(t: TestContext, routes: Routes | 'stall'): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c58-engine-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const socketPath = join(dir, 'engine.sock')
  await listenDisposable(
    fromTest(t),
    (req: IncomingMessage, res: ServerResponse) => {
      if (routes === 'stall') return // accept, never answer
      const route = routes[req.url ?? '']
      if (!route) {
        res.writeHead(404).end('{"message":"page not found"}')
        return
      }
      res.writeHead(200, { 'content-type': 'application/json', ...route.headers })
      res.end(typeof route.body === 'string' ? route.body : JSON.stringify(route.body))
    },
    { socketPath },
  )
  return socketPath
}

function deps(env: Record<string, string>, transported: string[] = []): RuntimeProfileDeps {
  return {
    env,
    resolveEndpoint: e => resolveWorkerDockerHost({ PATH: '', ...e }),
    transportFor: socketPath => {
      transported.push(socketPath)
      return unixSocketEngineTransport(socketPath)
    },
    host: { platform: 'linux', kernelRelease: HOST_KERNEL },
  }
}

const never = new AbortController().signal

test('podman-docker shim: Podman classified from /version components; only verified netavark omits inhibit_ipv4', async t => {
  const podman = (networkBackend: string): Routes => ({
    '/version': {
      body: {
        Version: '5.3.1',
        ApiVersion: '1.41',
        Components: [{ Name: 'Podman Engine', Version: '5.3.1' }],
      },
    },
    '/info': {
      body: {
        KernelVersion: HOST_KERNEL,
        OperatingSystem: 'linux',
        SecurityOptions: ['name=rootless', 'name=selinux'],
      },
    },
    '/_ping': { body: 'OK' },
    '/libpod/info': {
      body: { host: { networkBackend, security: { rootless: true, selinuxEnabled: true } } },
    },
  })
  const netavarkSock = await engineSocket(t, podman('netavark'))
  const probe = await probeContainerRuntimeProfile(
    deps({ DOCKER_HOST: `unix://${netavarkSock}` }),
    never,
  )
  assert.equal(probe.kind, 'profiled')
  if (probe.kind !== 'profiled') return
  assert.equal(probe.profile.engine, 'podman')
  assert.equal(probe.profile.rootless, true)
  assert.deepEqual(probe.profile.selinux, { enabled: true, scratchMountLabel: 'Z' })
  assert.deepEqual(probe.profile.builder, { kind: 'buildah', rootless: true })
  assert.equal(probe.profile.vm.backed, false)
  assert.deepEqual(probe.profile.network, { kind: 'podman', backend: 'netavark' })
  assert.deepEqual(labBridgeIpv4Policy(probe.profile), {
    kind: 'omit_inhibit_ipv4',
    reason: 'podman_netavark',
  })

  const cniSock = await engineSocket(t, podman('cni'))
  const cni = await probeContainerRuntimeProfile(deps({ DOCKER_HOST: `unix://${cniSock}` }), never)
  assert.equal(cni.kind, 'profiled')
  if (cni.kind === 'profiled')
    assert.deepEqual(labBridgeIpv4Policy(cni.profile), { kind: 'inhibit_ipv4' })
})

test('Docker engine keeps inhibit_ipv4 and reports rootless BuildKit, userns and VM backing from server facts', async t => {
  const sock = await engineSocket(t, {
    '/version': {
      body: {
        Version: '27.3.1',
        ApiVersion: '1.47',
        Components: [{ Name: 'Engine', Version: '27.3.1' }],
      },
    },
    '/info': {
      body: {
        KernelVersion: '6.10.14-linuxkit',
        OperatingSystem: 'Docker Desktop',
        SecurityOptions: [
          'name=seccomp,profile=builtin',
          'name=rootless',
          'name=userns',
          'name=cgroupns',
        ],
      },
    },
    '/_ping': { headers: { 'Builder-Version': '2' }, body: 'OK' },
  })
  const probe = await probeContainerRuntimeProfile(deps({ DOCKER_HOST: `unix://${sock}` }), never)
  assert.equal(probe.kind, 'profiled')
  if (probe.kind !== 'profiled') return
  const { profile } = probe
  assert.equal(profile.engine, 'docker')
  assert.equal(profile.apiVersion, '1.47')
  assert.equal(profile.rootless, true)
  assert.equal(profile.usernsRemap, true)
  assert.deepEqual(profile.builder, { kind: 'buildkit', rootless: true })
  assert.deepEqual(profile.selinux, { enabled: false, scratchMountLabel: 'none' })
  assert.equal(profile.vm.backed, true, 'server kernel differs from the host kernel')
  assert.equal(profile.vm.operatingSystem, 'Docker Desktop')
  assert.deepEqual(profile.network, { kind: 'docker_bridge' })
  assert.deepEqual(labBridgeIpv4Policy(profile), { kind: 'inhibit_ipv4' })

  const [check] = await runDoctorChecks(
    labDoctorProbes(deps({ DOCKER_HOST: `unix://${sock}` })).filter(
      p => p.code === 'engine_runtime_profile',
    ),
    { timeoutMs: 5_000 },
  )
  assert.equal(check.status, 'pass')
  assert.equal(check.facts.labBridgeIpv4, 'inhibit_ipv4')
  assert.equal(check.remediation, null)
})

test('plaintext tcp://:2375 and the compose docker-proxy are refused before any engine request', async () => {
  const transported: string[] = []
  const local = await probeContainerRuntimeProfile(
    deps({ DOCKER_HOST: 'tcp://127.0.0.1:2375' }, transported),
    never,
  )
  assert.equal(local.kind, 'refused')
  if (local.kind === 'refused') assert.equal(local.endpoint.code, 'PLAINTEXT_TCP_ENGINE')

  const results = await runDoctorChecks(
    labDoctorProbes(deps({ DOCKER_HOST: 'tcp://docker-proxy:2375' }, transported)),
    {
      timeoutMs: 5_000,
    },
  )
  const byCode = Object.fromEntries(results.map(r => [r.code, r]))
  assert.deepEqual(Object.keys(byCode), [
    'local_lab_opt_in',
    'engine_endpoint',
    'engine_runtime_profile',
  ])
  for (const code of ['engine_endpoint', 'engine_runtime_profile']) {
    assert.equal(byCode[code].status, 'fail')
    assert.equal(byCode[code].facts.code, 'LAB_REQUIRES_HOST_DOCKER')
    assert.match(String(byCode[code].remediation), /docker-proxy/)
  }
  assert.equal(byCode.local_lab_opt_in.status, 'warn')

  const untrusted = await probeContainerRuntimeProfile(
    deps({ DOCKER_HOST: 'tcp://203.0.113.9:2375' }, transported),
    never,
  )
  assert.equal(untrusted.kind, 'refused')
  if (untrusted.kind === 'refused')
    assert.equal(untrusted.endpoint.code, 'UNTRUSTED_ENGINE_ENDPOINT')
  assert.deepEqual(transported, [], 'no transport was opened for a refused endpoint')
})

test('a stalled engine socket reports status timeout at the operator timeout; other probes still finish', async t => {
  const sock = await engineSocket(t, 'stall')
  const results = await runDoctorChecks(
    labDoctorProbes(deps({ DOCKER_HOST: `unix://${sock}`, KOVO_ALLOW_LOCAL_LAB: '1' })),
    {
      timeoutMs: 300,
    },
  )
  const byCode = Object.fromEntries(results.map(r => [r.code, r]))
  assert.equal(byCode.local_lab_opt_in.status, 'pass')
  assert.equal(byCode.engine_endpoint.status, 'pass')
  const stalled = byCode.engine_runtime_profile
  assert.equal(stalled.status, 'timeout')
  assert.deepEqual(stalled.facts, { timeoutMs: 300 })
  assert.match(String(stalled.remediation), /300 ms/)
  assert.ok(
    stalled.durationMs >= 250 && Number.isFinite(stalled.durationMs),
    String(stalled.durationMs),
  )

  // A probe that ignores its signal is still not awaited past the timeout.
  const [deaf] = await runDoctorChecks([{ code: 'deaf', run: () => new Promise(() => {}) }], {
    timeoutMs: 50,
  })
  assert.equal(deaf.status, 'timeout')
  await assert.rejects(runDoctorChecks([], { timeoutMs: 0 }), RangeError)
})

test('kovo doctor overlaps its Docker probes and keeps the pinned check order with durationMs telemetry', async t => {
  const pkg = join(import.meta.dirname, '..', 'packages', 'cli', 'src')
  const { runCli } = await import(pathToFileURL(join(pkg, 'cli.mjs')).href)
  const stack = await import(pathToFileURL(join(pkg, 'stack.mjs')).href)
  const home = mkdtempSync(join(tmpdir(), 'kovo-c58-doctor-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  stack.materializeStack(home)
  // `docker info` only answers once `docker compose version` has started: a serial doctor would deadlock here.
  let releaseInfo: () => void = () => {}
  const composeStarted = new Promise<void>(resolve => {
    releaseInfo = resolve
  })
  const runner = async (_cmd: string, args: string[]) => {
    if (args[0] === 'info') {
      await composeStarted
      return { code: 0, stdout: '27.3.1\n', stderr: '' }
    }
    if (args[0] === 'compose' && args[1] === 'version') {
      releaseInfo()
      return { code: 0, stdout: 'v2.29.1\n', stderr: '' }
    }
    if (args[0] === 'version') {
      return {
        code: 0,
        stdout: JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }),
        stderr: '',
      }
    }
    if (args[0] === 'compose') return { code: 0, stdout: '', stderr: '' } // `ps -q`: stack not running
    return { code: 0, stdout: 'sha256:abc\n', stderr: '' }
  }
  let stdout = ''
  const code = await runCli(['doctor', '--dir', home, '--json'], {
    env: {},
    homedir: home,
    nodeVersion: '24.1.0',
    platform: 'darwin',
    runner,
    request: async () => ({ status: 200, headers: {}, text: 'ok' }),
    stdout: (s: string) => {
      stdout += s
    },
    stderr: () => {},
  })
  const report = JSON.parse(stdout)
  assert.deepEqual(
    report.checks.map((c: { id: string }) => c.id),
    [
      'node',
      'docker',
      'docker-api',
      'apparmor-userns',
      'compose',
      'stack-files',
      'health',
      'isolation',
      'worker-image',
    ],
  )
  assert.ok(report.checks.every((c: { durationMs: unknown }) => typeof c.durationMs === 'number'))
  assert.equal(report.checks.find((c: { id: string }) => c.id === 'docker').status, 'PASS')
  assert.equal(code, report.ok ? 0 : 1)
})
