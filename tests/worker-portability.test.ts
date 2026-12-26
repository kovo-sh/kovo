/**
 * c58 M4 worker container portability: the server runtime profile (Docker / rootless Podman / SELinux / VM-backed /
 * rootless Docker) drives the worker identity + bind-relabel plan, every resulting worker argv is admitted by the
 * SANDBOX-RULE grammar under the `worker` role, and root / escape forms of the new flags stay rejected fail-closed.
 * Hermetic: a PATH `docker` shim answers the cached `docker info` probe and the runner spawns.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import {
  runEngineArgv,
  runEngineArgvSyncAs,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  classifyContainerRuntime,
  workerPortabilityPlan,
  type ContainerRuntimeProfile,
  type ProbeDoc,
} from '../src/server/runtime/sandbox/container-runtime-profile.ts'
import { toMountArg, WORKER_UID } from '../src/server/runtime/sandbox/mount-manifest.ts'
import {
  dockerCliRunner,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  withBindRelabel,
  workerEngineCli,
  workerIdentityArgs,
} from '../src/server/runtime/sandbox/worker-backend-portability.ts'
import { WorkerSandboxStartupError } from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'

const LINUX = { platform: 'linux', kernelRelease: '6.8.0-test' }
const DOCKER_INFO = {
  ServerVersion: '27.3.1',
  KernelVersion: '6.8.0-test',
  NCPU: 4,
  SecurityOptions: ['name=seccomp,profile=builtin', 'name=cgroupns'],
}
/** What the real Docker CLI prints for `info` against a rootless Podman socket: Docker-shaped, `name=rootless`. */
const DOCKER_STYLE_ROOTLESS_INFO = {
  ServerVersion: '5.2.0',
  KernelVersion: '6.8.0-test',
  NCPU: 4,
  SecurityOptions: ['name=seccomp,profile=builtin', 'name=rootless', 'name=selinux'],
}
/** `docker version --format '{{json .}}'` documents: only `/version` names the engine. */
const PODMAN_ENGINE_VERSION = {
  Client: { Version: '29.9.2' },
  Server: { Components: [{ Name: 'Podman Engine', Version: '5.2.0' }], Version: '5.2.0' },
}
const DOCKER_ENGINE_VERSION = {
  Client: { Version: '29.9.2' },
  Server: { Components: [{ Name: 'Engine', Version: '29.0.1' }, { Name: 'containerd' }] },
}
const PODMAN_ROOTLESS_SELINUX_INFO = {
  host: {
    kernel: '6.8.0-test',
    os: 'linux',
    security: { rootless: true, selinuxEnabled: true, seccompEnabled: true },
  },
  version: { Version: '5.2.0', APIVersion: '5.2.0' },
}

const shimDir = mkdtempSync(join(tmpdir(), 'kovo-c58-portability-'))
const originalEnv = { PATH: process.env.PATH, DOCKER_HOST: process.env.DOCKER_HOST }
before(() => {
  writeFileSync(
    join(shimDir, 'docker'),
    [
      '#!/bin/sh',
      `if [ "$1" = "info" ]; then printf '%s' '${JSON.stringify(DOCKER_INFO)}'; exit 0; fi`,
      'if [ "$1" = "container" ] && [ "$2" = "start" ]; then PATH=/usr/bin:/bin exec cat; fi',
      'printf "%s|" "$@"',
      '',
    ].join('\n'),
  )
  chmodSync(join(shimDir, 'docker'), 0o755)
  process.env.PATH = shimDir
  process.env.DOCKER_HOST = 'unix:///run/kovo-test/docker.sock'
})
after(() => {
  for (const [name, value] of Object.entries(originalEnv)) {
    if (value === undefined) delete process.env[name]
    else process.env[name] = value
  }
  rmSync(shimDir, { recursive: true, force: true })
})

function profile(overrides: Partial<ContainerRuntimeProfile>): ContainerRuntimeProfile {
  return { engine: 'docker', rootless: false, selinux: false, vmBacked: false, ...overrides }
}

function rejectsWorker(argv: readonly string[], code: RegExp): void {
  assert.throws(() => assertSandboxRuleArgv(argv, 'worker'), code, argv.join(' '))
}

/** A real worker create argv (bind `/kovo-ipc` mount included) from the production builder. */
function realCreateArgs(ipcDir: string): string[] {
  return workerContainerCreateArgs({
    image: 'kovo-worker:v4',
    name: 'kovo-00000000-0000-4000-8000-000000000000',
    assignmentId: 'assign-1',
    runLabel: 'run-1',
    ipcDir,
    ownerPidNs: null,
    ownerStartTime: null,
    env: {},
    extraArgs: ['--session'],
  })
}

const answered = (doc: Record<string, unknown>): ProbeDoc => ({ kind: 'answered', doc })
const UNANSWERED: ProbeDoc = { kind: 'unanswered', reason: 'timeout' }

function classifiedProfile(
  info: ProbeDoc,
  version: ProbeDoc,
  host = LINUX,
): ContainerRuntimeProfile {
  const runtime = classifyContainerRuntime(info, version, host)
  assert.ok(runtime.kind === 'classified', JSON.stringify(runtime))
  return runtime.profile
}

describe('container runtime profile classification', () => {
  const docker = answered(DOCKER_ENGINE_VERSION)

  test('Docker-API and Podman documents classify by structure', () => {
    assert.deepEqual(classifiedProfile(answered(DOCKER_INFO), docker), profile({}))
    assert.deepEqual(
      classifiedProfile(
        answered({ ...DOCKER_INFO, SecurityOptions: ['name=rootless', 'name=selinux'] }),
        docker,
      ),
      profile({ rootless: true, selinux: true }),
    )
    assert.deepEqual(
      classifiedProfile(answered(PODMAN_ROOTLESS_SELINUX_INFO), UNANSWERED),
      profile({ engine: 'podman', rootless: true, selinux: true }),
      'a native Podman info names its engine without /version',
    )
  })

  test('an unanswered probe or an unknown shape never selects an engine', () => {
    const classify = (info: ProbeDoc, version: ProbeDoc) =>
      classifyContainerRuntime(info, version, LINUX)
    assert.deepEqual(classify(UNANSWERED, answered(PODMAN_ENGINE_VERSION)), {
      kind: 'unclassified',
      reason: 'info_unanswered',
    })
    assert.deepEqual(classify(answered({ ServerVersion: '1' }), docker), {
      kind: 'unclassified',
      reason: 'unrecognized_shape',
    })
    assert.deepEqual(classify(answered(DOCKER_INFO), UNANSWERED), {
      kind: 'unclassified',
      reason: 'version_unanswered',
      engineDecidesMounts: false,
    })
    assert.deepEqual(classify(answered(DOCKER_STYLE_ROOTLESS_INFO), UNANSWERED), {
      kind: 'unclassified',
      reason: 'version_unanswered',
      engineDecidesMounts: true,
    })
  })

  test('macOS hosts and kernel-mismatched servers are VM-backed', () => {
    const darwin = { ...LINUX, platform: 'darwin' }
    assert.equal(classifiedProfile(answered(DOCKER_INFO), docker, darwin).vmBacked, true)
    const linuxkit = answered({ ...DOCKER_INFO, KernelVersion: '6.10.14-linuxkit' })
    assert.equal(classifiedProfile(linuxkit, docker).vmBacked, true)
  })
})

describe('Podman detection via /version (Docker CLI talking to a Podman socket)', () => {
  const rootlessInfo = answered(DOCKER_STYLE_ROOTLESS_INFO)

  test('Docker-style rootless info + `Podman Engine` /version is rootless Podman: keep-id on the podman CLI', () => {
    const podman = classifiedProfile(rootlessInfo, answered(PODMAN_ENGINE_VERSION))
    assert.deepEqual(podman, profile({ engine: 'podman', rootless: true, selinux: true }))
    // A raw `/version` body (the socket's own answer, as `kovo doctor` reads it) classifies the same.
    assert.deepEqual(
      classifiedProfile(rootlessInfo, answered(PODMAN_ENGINE_VERSION.Server)),
      podman,
    )
    const plan = workerPortabilityPlan(podman, false)
    assert.deepEqual(plan, { cli: 'podman', identity: { kind: 'keep_id' }, bindRelabel: 'private' })
  })

  test('the identical rootless info from real Docker (or an unknown /version) still fails closed', () => {
    for (const version of [DOCKER_ENGINE_VERSION, { Server: { Components: 'x' } }]) {
      const docker = classifiedProfile(rootlessInfo, answered(version))
      assert.deepEqual(docker, profile({ rootless: true, selinux: true }))
      const plan = workerPortabilityPlan(docker, false)
      assert.equal(plan.cli, 'docker')
      assert.throws(
        () => workerIdentityArgs(plan, WORKER_UID, 1000),
        (err: unknown) =>
          err instanceof WorkerSandboxStartupError && err.code === 'ROOTLESS_DOCKER_MOUNT_IDENTITY',
      )
    }
  })

  test('`--userns keep-id` / `relabel=` never reach the docker binary, across every engine profile', () => {
    for (const engine of ['docker', 'podman'] as const) {
      for (const bits of [0, 1, 2, 3, 4, 5, 6, 7]) {
        for (const hostIsWorkerUid of [false, true]) {
          const p = profile({
            engine,
            rootless: (bits & 1) !== 0,
            selinux: (bits & 2) !== 0,
            vmBacked: (bits & 4) !== 0,
          })
          const plan = workerPortabilityPlan(p, hostIsWorkerUid)
          assert.equal(plan.cli, engine)
          if (plan.cli !== 'docker' || plan.identity.kind === 'unsupported') continue
          const args = workerIdentityArgs(plan, WORKER_UID, 1000)
          assert.ok(!args.includes('--userns'), `${engine}/${bits}/${hostIsWorkerUid}`)
          assert.equal(
            withBindRelabel('type=bind,source=/a,target=/b', plan.bindRelabel),
            'type=bind,source=/a,target=/b',
          )
        }
      }
    }
  })

  test('the podman plan resolves the podman binary on PATH and pins CONTAINER_HOST; absent podman fails loudly', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-podman-cli-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const podmanPlan = workerPortabilityPlan(profile({ engine: 'podman', rootless: true }), false)
    const cliEnv = { PATH: dir, DOCKER_HOST: 'unix:///run/user/1000/podman/podman.sock' }
    assert.throws(
      () => workerEngineCli(podmanPlan, cliEnv),
      (err: unknown) =>
        err instanceof WorkerSandboxStartupError &&
        err.code === 'PODMAN_CLI_UNAVAILABLE' &&
        /no executable `podman` CLI is on PATH/.test(err.message),
    )
    writeFileSync(join(dir, 'podman'), '#!/bin/sh\n')
    chmodSync(join(dir, 'podman'), 0o644)
    assert.throws(
      () => workerEngineCli(podmanPlan, cliEnv),
      /PODMAN_CLI_UNAVAILABLE/,
      'not executable',
    )
    chmodSync(join(dir, 'podman'), 0o755)
    assert.deepEqual(workerEngineCli(podmanPlan, cliEnv), {
      binary: join(dir, 'podman'),
      env: { ...cliEnv, CONTAINER_HOST: cliEnv.DOCKER_HOST },
    })
    // A relative PATH entry never resolves the engine binary.
    assert.throws(
      () => workerEngineCli(podmanPlan, { ...cliEnv, PATH: '.' }),
      /PODMAN_CLI_UNAVAILABLE/,
    )
    assert.deepEqual(workerEngineCli(workerPortabilityPlan(profile({}), false), cliEnv), {
      binary: 'docker',
      env: cliEnv,
    })
  })
})

describe('worker portability plan and identity args', () => {
  test('rootful Docker: shared GID via --group-add, no relabel', () => {
    const plan = workerPortabilityPlan(profile({}), false)
    assert.deepEqual(plan, {
      cli: 'docker',
      identity: { kind: 'shared_group' },
      bindRelabel: 'none',
    })
    assert.deepEqual(workerIdentityArgs(plan, WORKER_UID, 1000), ['--group-add', '1000'])
    assert.deepEqual(workerIdentityArgs(plan, WORKER_UID, null), [])
    assert.deepEqual(workerPortabilityPlan(null, false), plan)
  })

  test('rootless Podman: keep-id onto the worker uid/gid, SELinux :Z relabel on binds', () => {
    const plan = workerPortabilityPlan(
      profile({ engine: 'podman', rootless: true, selinux: true }),
      false,
    )
    assert.deepEqual(plan, {
      cli: 'podman',
      identity: { kind: 'keep_id' },
      bindRelabel: 'private',
    })
    assert.deepEqual(workerIdentityArgs(plan, WORKER_UID, 1000), [
      '--userns',
      'keep-id:uid=10001,gid=10001',
    ])
    assert.equal(
      withBindRelabel('type=bind,source=/dev/shm/kovo-ipc-x,target=/kovo-ipc', plan.bindRelabel),
      'type=bind,source=/dev/shm/kovo-ipc-x,target=/kovo-ipc,relabel=private',
    )
    assert.equal(
      withBindRelabel('type=volume,source=v,target=/s,volume-subpath=a', plan.bindRelabel),
      'type=volume,source=v,target=/s,volume-subpath=a',
    )
  })

  test('rootless Docker fails closed on bare Linux; VM-backed or uid-10001 hosts keep the shared group', () => {
    const plan = workerPortabilityPlan(profile({ rootless: true }), false)
    assert.equal(plan.identity.kind, 'unsupported')
    assert.throws(
      () => workerIdentityArgs(plan, WORKER_UID, 1000),
      (err: unknown) =>
        err instanceof WorkerSandboxStartupError &&
        err.code === 'ROOTLESS_DOCKER_MOUNT_IDENTITY' &&
        /ROOTLESS_DOCKER_MOUNT_IDENTITY: rootless Docker/.test(err.message),
    )
    assert.equal(
      workerPortabilityPlan(profile({ rootless: true, vmBacked: true }), false).identity.kind,
      'shared_group',
    )
    assert.equal(
      workerPortabilityPlan(profile({ rootless: true }), true).identity.kind,
      'shared_group',
    )
    // Docker's --mount has no relabel key: only Podman gets relabel=private.
    assert.equal(workerPortabilityPlan(profile({ selinux: true }), false).bindRelabel, 'none')
  })
})

describe('SANDBOX-RULE admits the worker argvs and rejects escape forms', () => {
  test('real worker create argv (Docker plan) and its rootless Podman + SELinux variant pass under `worker`', t => {
    const ipcDir = mkdtempSync(join(tmpdir(), 'kovo-c58-ipc-'))
    t.after(() => rmSync(ipcDir, { recursive: true, force: true }))
    const docker = realCreateArgs(ipcDir)
    assert.equal(assertSandboxRuleArgv(docker, 'worker'), 'container')
    for (const flag of ['--cap-drop', '--security-opt', '--network', '--user']) {
      assert.ok(docker.includes(flag), `${flag} present`)
    }
    assert.equal(docker[docker.indexOf('--network') + 1], 'none')
    assert.ok(!docker.some(arg => arg.includes('docker.sock')))

    const podmanPlan = workerPortabilityPlan(
      profile({ engine: 'podman', rootless: true, selinux: true }),
      false,
    )
    const podman = docker
      .filter((arg, i) => arg !== '--group-add' && docker[i - 1] !== '--group-add')
      .map(arg => withBindRelabel(arg, podmanPlan.bindRelabel))
    const userAt = podman.indexOf('--user')
    podman.splice(userAt + 2, 0, ...workerIdentityArgs(podmanPlan, WORKER_UID, 1000))
    assert.ok(podman.some(arg => arg.endsWith(',relabel=private')))
    assert.equal(assertSandboxRuleArgv(podman, 'worker'), 'container')
    // The shim's rootful Docker profile never relabels (Docker's --mount has no relabel key).
    assert.ok(
      !(toMountArg({ target: '/kovo-ipc', readonly: false }, ipcDir, {})[1] ?? '').includes(
        'relabel',
      ),
    )
  })

  test('worker lifecycle and stale-container listing verbs pass', () => {
    for (const argv of [
      ['container', 'start', '--attach', '--interactive', 'kovo-x'],
      ['container', 'stop', '--time', '1', 'kovo-x'],
      ['container', 'inspect', '-f', '{{.State.Status}}', 'kovo-x'],
      ['container', 'rm', '--force', 'kovo-x'],
      [
        'container',
        'ls',
        '--all',
        '--no-trunc',
        '--filter',
        'status=created',
        '--format',
        '{{.ID}}\t{{.Names}}',
      ],
      ['image', 'inspect', 'kovo-worker:v4'],
      ['pull', 'kovo-worker:v4'],
      ['version'],
      ['info', '--format', '{{json .}}'],
    ]) {
      assertSandboxRuleArgv(argv, 'worker')
    }
    rejectsWorker(['container', 'ls', '--size'], /flag_not_allowlisted/)
    rejectsWorker(['version', '--kubeconfig', '/x'], /flag_not_allowlisted/)
    rejectsWorker(['info', 'extra'], /malformed/)
  })

  test('root / escape forms of the portability flags stay rejected', t => {
    const ipcDir = mkdtempSync(join(tmpdir(), 'kovo-c58-ipc-'))
    t.after(() => rmSync(ipcDir, { recursive: true, force: true }))
    const base = realCreateArgs(ipcDir)
    const imageAt = base.indexOf('kovo-worker:v4')
    const withFlags = (extra: string[]) => [
      ...base.slice(0, imageAt),
      ...extra,
      ...base.slice(imageAt),
    ]
    for (const extra of [
      ['--group-add', '0'],
      ['--group-add=0'],
      ['--group-add', '00'],
      ['--group-add', 'docker'],
      ['--group-add', 'keep-groups'],
      ['--add-host', 'foo:host-gateway'],
      ['--add-host=foo:host-gateway'],
      ['--add-host', 'foo:10.0.0.1'],
      ['--add-host', 'foo:127.0.0.2'],
      ['--add-host', 'foo=127.0.0.1'],
      ['--userns', 'host'],
      ['--userns', 'keep-id'],
      ['--userns', 'keep-id:uid=0,gid=10001'],
      ['--userns', 'keep-id:uid=10001,gid=0'],
      ['--userns=auto'],
      ['--mount', 'type=bind,source=/srv/x,target=/x,relabel=shared'],
      ['--mount', 'type=volume,source=v,target=/x,relabel=private'],
      ['--mount', 'type=bind,source=/var/run/docker.sock,target=/s,relabel=private'],
    ]) {
      rejectsWorker(
        withFlags(extra),
        /SANDBOX-RULE violation \[(forbidden_value|flag_not_allowlisted)\]/,
      )
    }
    assert.equal(
      assertSandboxRuleArgv(withFlags(['--add-host', 'svc-a.lab:127.0.0.1']), 'worker'),
      'container',
    )
  })
})

describe('ContainerEngineRunner worker role', () => {
  test('worker docker runner admits, streams stdin, and refuses unsafe argv without spawning', async () => {
    const out = await dockerCliRunner(
      ['container', 'ls', '--all', '--no-trunc', '--format', '{{.ID}}'],
      AbortSignal.timeout(4_000),
    )
    assert.equal(out, 'container|ls|--all|--no-trunc|--format|{{.ID}}|')
    const echoed = await dockerCliRunner(
      ['container', 'start', '--attach', '--interactive', 'kovo-x'],
      AbortSignal.timeout(4_000),
      '{"op":"ping"}',
    )
    assert.equal(echoed, '{"op":"ping"}')
    await assert.rejects(
      dockerCliRunner(
        ['container', 'create', '--group-add', '0', 'img'],
        AbortSignal.timeout(4_000),
      ),
      /SANDBOX-RULE violation \[forbidden_value\] container create: --group-add/,
    )
  })

  test('worker role reaches an allow-listed loopback TCP endpoint; lab role stays Unix-socket only', async () => {
    const env = { PATH: shimDir, DOCKER_HOST: 'tcp://127.0.0.1:2375' }
    assert.equal(
      runEngineArgvSyncAs(['container', 'rm', '--force', 'kovo-x'], 'worker', 4_000, env),
      'container|rm|--force|kovo-x|',
    )
    await assert.rejects(
      runEngineArgv(['inspect', 'kovo-x'], undefined, 'lab', env),
      /requires a local Docker Unix socket/,
    )
  })
})
