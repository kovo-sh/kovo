/**
 * Worker exec core portability: the `WorkerBackendCore` default attach-session spawner goes through the SANDBOX-RULE
 * `ContainerEngineRunner` under the `worker` role (validated endpoint, restricted CLI env, group-reaped process) —
 * never a raw engine spawn — and Docker / rootless-Podman endpoints get byte-identical admitted argv. Hermetic: a PATH
 * `docker` shim records each invocation; the host env is injected through `WorkerHost.env`.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, beforeEach, describe, test } from 'node:test'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { WorkerBackendCore } from '../src/server/runtime/sandbox/worker-backend-exec.ts'
import type {
  DockerRunner,
  WorkerHost,
} from '../src/server/runtime/sandbox/worker-backend-types.ts'

const shimDir = mkdtempSync(join(tmpdir(), 'kovo-worker-exec-portability-'))
const invocationLog = join(shimDir, 'invocations.log')
writeFileSync(
  join(shimDir, 'docker'),
  [
    '#!/bin/sh',
    // The once-per-process daemon probe (`info` / `version`) that picks the worker engine CLI: unprofiled -> docker.
    'if [ "$1" = "info" ] || [ "$1" = "version" ]; then printf "{}"; exit 0; fi',
    `printf '%s|' "$@" >> '${invocationLog}'`,
    `printf '\\n' >> '${invocationLog}'`,
    'printf "%s|" "$@"',
    'printf "host=%s leak=%s" "$DOCKER_HOST" "$KOVO_LEAK_PROBE"',
    '',
  ].join('\n'),
)
chmodSync(join(shimDir, 'docker'), 0o755)
after(() => rmSync(shimDir, { recursive: true, force: true }))
beforeEach(() => rmSync(invocationLog, { force: true }))

const DOCKER_SOCKET = 'unix:///run/kovo-test/docker.sock'
const PODMAN_ROOTLESS_SOCKET = 'unix:///run/user/1000/podman/podman.sock'

function engineEnv(dockerHost: string): NodeJS.ProcessEnv {
  return { PATH: shimDir, DOCKER_HOST: dockerHost, KOVO_LEAK_PROBE: 'host-secret' }
}

/** Test seam over the abstract core: exposes the default spawner and the recording runner's argv. */
class ProbeCore extends WorkerBackendCore {
  async reclaimInactive(): Promise<void> {}
  attach(name: string): ChildProcess {
    return this.spawnSession(name)
  }
}

function probeCore(env: NodeJS.ProcessEnv, dockerRunner?: DockerRunner): ProbeCore {
  const ipcDir = mkdtempSync(join(shimDir, 'ipc-'))
  const host = {
    env,
    processSessionId: randomUUID(),
    liveContainers: new Set<string>(),
    trackLiveContainer() {},
    resolveWorkerImage: (image: string | undefined) => image ?? 'kovo-worker:v4',
    dockerVerifyHardwareCap: () => 1,
    warmWorkersEnabled: () => false,
    ensureWorkerImageAvailable: async () => {},
    makeOneShotIpcDir: () => ({ ipcDir, cleanupDir: ipcDir }),
    workerContainerCreateArgs: (input: { name: string; image: string }) => [
      'container',
      'create',
      '--name',
      input.name,
      input.image,
    ],
  } as unknown as WorkerHost
  return new ProbeCore({ ...(dockerRunner ? { dockerRunner } : {}) }, host)
}

async function drain(child: ChildProcess): Promise<{ stdout: string; code: number | null }> {
  const chunks: Buffer[] = []
  child.stdout?.on('data', (chunk: Buffer) => chunks.push(chunk))
  child.stdin?.end()
  const code = await new Promise<number | null>((resolve, reject) => {
    child.once('error', reject)
    child.once('close', resolve)
  })
  return { stdout: Buffer.concat(chunks).toString('utf8'), code }
}

function launched(): string[] {
  return existsSync(invocationLog)
    ? readFileSync(invocationLog, 'utf8').split('\n').filter(Boolean)
    : []
}

describe('worker exec core: default attach session through the SANDBOX-RULE runner', () => {
  test('admits the attach argv under the worker role with the restricted CLI env', async () => {
    const name = `kovo-${randomUUID()}`
    const { stdout, code } = await drain(probeCore(engineEnv(DOCKER_SOCKET)).attach(name))
    assert.equal(code, 0)
    assert.equal(
      stdout,
      `container|start|--attach|--interactive|${name}|host=${DOCKER_SOCKET} leak=`,
    )
    assert.deepEqual(launched(), [`container|start|--attach|--interactive|${name}|`])
  })

  test('Docker and rootless Podman endpoints launch byte-identical admitted argv', async () => {
    const name = `kovo-${randomUUID()}`
    const docker = await drain(probeCore(engineEnv(DOCKER_SOCKET)).attach(name))
    const podman = await drain(probeCore(engineEnv(PODMAN_ROOTLESS_SOCKET)).attach(name))
    assert.equal(
      docker.stdout.replace(DOCKER_SOCKET, '<endpoint>'),
      podman.stdout.replace(PODMAN_ROOTLESS_SOCKET, '<endpoint>'),
    )
    assert.match(podman.stdout, new RegExp(`host=${PODMAN_ROOTLESS_SOCKET} `))
    const [dockerArgv, podmanArgv] = launched()
    assert.equal(dockerArgv, podmanArgv)
    const argv = ['container', 'start', '--attach', '--interactive', name]
    assert.equal(assertSandboxRuleArgv(argv, 'worker'), assertSandboxRuleArgv(argv, 'lab'))
  })

  test('a flag-shaped container name is rejected before any engine process launches', () => {
    const core = probeCore(engineEnv(DOCKER_SOCKET))
    for (const name of ['--privileged', '--detach-keys=ctrl-p', '-a']) {
      assert.throws(() => core.attach(name), /SANDBOX-RULE violation/, name)
    }
    assert.deepEqual(launched(), [])
  })

  test('a non-allowlisted engine endpoint fails closed before any engine process launches', () => {
    const core = probeCore(engineEnv('tcp://203.0.113.5:2375'))
    assert.throws(() => core.attach(`kovo-${randomUUID()}`), /local Docker Unix socket/)
    assert.deepEqual(launched(), [])
  })
})

describe('worker exec core: one-shot run engine argv', () => {
  test('every core-issued argv (attach start, confirmed rm) is admitted under the worker role', async () => {
    const issued: string[][] = []
    const runner: DockerRunner = async args => {
      issued.push([...args])
      return args[1] === 'start'
        ? JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
        : ''
    }
    const core = probeCore(engineEnv(DOCKER_SOCKET), runner)
    const result = await core.run(
      { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] },
      new AbortController().signal,
    )
    assert.equal(result.stdout, 'ok')
    const coreIssued = issued.filter(argv => argv[1] !== 'create')
    assert.deepEqual(
      coreIssued.map(argv => argv.slice(0, 3)),
      [
        ['container', 'start', '--attach'],
        ['container', 'rm', '--force'],
      ],
    )
    for (const argv of coreIssued) assert.equal(assertSandboxRuleArgv(argv, 'worker'), 'container')
    assert.deepEqual(launched(), [])
  })
})
