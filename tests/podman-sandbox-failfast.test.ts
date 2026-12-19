/**
 * Rootless Podman behind `DOCKER_HOST` + the real Docker CLI: the server classifies the engine from `/version`
 * (`Podman Engine`), drives worker argv through the `podman` binary (never `docker --userns keep-id`), and a worker
 * sandbox that cannot start settles the run `sandbox_unavailable` (fail fast) instead of a GREEN dead-shell run.
 * Hermetic, < 5s: PATH `docker` / `podman` shims; this file's process owns the once-per-process daemon probe cache.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import {
  classifySwarmRunFailure,
  SwarmRunFailedError,
} from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import { workerContainerCreateArgs } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  classifyWorkerCreateFailure,
  WorkerSandboxStartupError,
} from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'

const DOCKER_STYLE_ROOTLESS_INFO = {
  ServerVersion: '5.2.0',
  KernelVersion: '6.8.0-test',
  NCPU: 4,
  SecurityOptions: ['name=seccomp,profile=builtin', 'name=rootless', 'name=selinux'],
}
const PODMAN_ENGINE_VERSION = {
  Client: { Version: '29.9.2' },
  Server: { Components: [{ Name: 'Podman Engine', Version: '5.2.0' }], Version: '5.2.0' },
}
const SOCKET = 'unix:///run/kovo-test/podman/podman.sock'

const shimDir = mkdtempSync(join(tmpdir(), 'kovo-podman-failfast-'))
const dockerLog = join(shimDir, 'docker.log')
const originalEnv = { PATH: process.env.PATH, DOCKER_HOST: process.env.DOCKER_HOST }
before(() => {
  const shim = (name: string, body: string[]) => {
    writeFileSync(join(shimDir, name), ['#!/bin/sh', ...body, ''].join('\n'))
    chmodSync(join(shimDir, name), 0o755)
  }
  shim('docker', [
    `if [ "$1" = "info" ]; then printf '%s' '${JSON.stringify(DOCKER_STYLE_ROOTLESS_INFO)}'; exit 0; fi`,
    `if [ "$1" = "version" ]; then printf '%s' '${JSON.stringify(PODMAN_ENGINE_VERSION)}'; exit 0; fi`,
    // The real Docker CLI rejects keep-id: any worker argv reaching it is a regression.
    `printf '%s|' "$@" >> '${dockerLog}'`,
    'echo "invalid USER mode" >&2',
    'exit 125',
  ])
  shim('podman', ['printf "podman|%s" "$CONTAINER_HOST"', 'printf "|%s" "$@"'])
  writeFileSync(dockerLog, '')
  process.env.PATH = shimDir
  process.env.DOCKER_HOST = SOCKET
})
after(() => {
  for (const [name, value] of Object.entries(originalEnv)) {
    if (value === undefined) delete process.env[name]
    else process.env[name] = value
  }
  rmSync(shimDir, { recursive: true, force: true })
})

describe('worker argv on a Podman socket reached through the Docker CLI', () => {
  test('the real create argv carries keep-id + relabel and runs on the podman binary, never docker', async t => {
    const ipcDir = mkdtempSync(join(tmpdir(), 'kovo-podman-ipc-'))
    t.after(() => rmSync(ipcDir, { recursive: true, force: true }))
    const argv = workerContainerCreateArgs({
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
    assert.equal(argv[argv.indexOf('--userns') + 1], 'keep-id:uid=10001,gid=10001')
    assert.ok(argv.some(arg => arg.endsWith(',relabel=private')))
    assert.ok(!argv.includes('--group-add'))
    const out = await runEngineArgv(argv, AbortSignal.timeout(4_000), 'worker', process.env)
    assert.ok(out.startsWith(`podman|${SOCKET}|container|create|`), out)
    assert.ok(out.includes('|--userns|keep-id:uid=10001,gid=10001|'))
    assert.equal(readFileSync(dockerLog, 'utf8'), '', 'no worker argv reached the docker binary')
  })

  test('lab argv keep the Docker CLI (its `--config` global has no Podman equivalent)', async () => {
    await assert.rejects(
      runEngineArgv(['container', 'ls', '--all'], undefined, 'lab', process.env),
      /Docker command failed \(container\): invalid USER mode/,
    )
    assert.equal(readFileSync(dockerLog, 'utf8'), 'container|ls|--all|')
  })
})

describe('a worker sandbox that cannot start fails the run fast', () => {
  const PROBE_MS = 2_000
  const createError = new Error('Docker command failed (container): create refused')
  const runner = (answers: Record<string, boolean>) => async (args: string[]) => {
    if (answers[args[0] === 'image' ? 'inspect' : args[0]!]) return '{}'
    throw new Error(`Docker command failed (${args[0]}): exit 1`)
  }

  test('a failed create is re-probed by exit status: missing image vs unreachable engine', async () => {
    const signal = new AbortController().signal
    const missing = await classifyWorkerCreateFailure(
      createError,
      'kovo-worker:v4',
      runner({ inspect: false, version: true }),
      signal,
      PROBE_MS,
    )
    assert.ok(missing instanceof WorkerSandboxStartupError)
    assert.equal(missing.code, 'WORKER_IMAGE_MISSING')
    assert.equal(missing.cause, createError)
    assert.match(missing.message, /kovo-worker:v4 .*\(create: Docker command failed/)
    const down = await classifyWorkerCreateFailure(
      createError,
      'kovo-worker:v4',
      runner({ inspect: false, version: false }),
      signal,
      PROBE_MS,
    )
    assert.ok(down instanceof WorkerSandboxStartupError)
    assert.equal(down.code, 'CONTAINER_ENGINE_UNAVAILABLE')
    // Image present (a per-command failure), an aborted caller, or an already-typed refusal pass through unchanged.
    assert.equal(
      await classifyWorkerCreateFailure(
        createError,
        'img',
        runner({ inspect: true }),
        signal,
        PROBE_MS,
      ),
      createError,
    )
    assert.equal(
      await classifyWorkerCreateFailure(
        createError,
        'img',
        runner({}),
        AbortSignal.abort(),
        PROBE_MS,
      ),
      createError,
    )
    assert.equal(
      await classifyWorkerCreateFailure(missing, 'img', runner({}), signal, PROBE_MS),
      missing,
    )
  })

  test('a re-probe the engine never answers (deadline or caller abort) leaves the create failure transient', async () => {
    // The real engine runner rejects with `signal.reason` on abort: no exit status, so nothing is proven.
    const hangs = (args: string[], signal: AbortSignal): Promise<string> =>
      new Promise((_, reject) =>
        signal.addEventListener('abort', () => reject(signal.reason), { once: true }),
      )
    const slowDaemon =
      (slow: string, answers: Record<string, boolean>) => (args: string[], signal: AbortSignal) =>
        args[0] === slow ? hangs(args, signal) : runner(answers)(args)
    const signal = new AbortController().signal
    // A slow daemon after a timed-out cold create: `image inspect` times out.
    assert.equal(
      await classifyWorkerCreateFailure(createError, 'img', slowDaemon('image', {}), signal, 20),
      createError,
    )
    // `image inspect` exits non-zero but `version` times out: the engine is slow, not proven unavailable.
    assert.equal(
      await classifyWorkerCreateFailure(createError, 'img', slowDaemon('version', {}), signal, 20),
      createError,
    )
    // The caller aborts mid-`version` probe: an abort is not a failed exit either.
    const caller = new AbortController()
    const aborting = (args: string[], probeSignal: AbortSignal) => {
      if (args[0] === 'version') queueMicrotask(() => caller.abort())
      return slowDaemon('version', {})(args, probeSignal)
    }
    assert.equal(
      await classifyWorkerCreateFailure(createError, 'img', aborting, caller.signal, 60_000),
      createError,
    )
  })

  test('a startup refusal anywhere in the failures settles `sandbox_unavailable`, whatever the progress', () => {
    const refusal = new WorkerSandboxStartupError('ROOTLESS_DOCKER_MOUNT_IDENTITY', 'no mapping')
    const wrapped = new AggregateError([new Error('other'), new Error('lane', { cause: refusal })])
    const settlement = classifySwarmRunFailure([new Error('x'), wrapped], {
      provesRun: 3,
      confirmed: 2,
    })
    assert.deepEqual(settlement, {
      kind: 'sandbox_unavailable',
      code: 'ROOTLESS_DOCKER_MOUNT_IDENTITY',
    })
    assert.match(
      new SwarmRunFailedError([wrapped], settlement, 'coding-swarm').message,
      /^coding-swarm: sandbox_unavailable:ROOTLESS_DOCKER_MOUNT_IDENTITY: 1 failure\(s\)/,
    )
    assert.deepEqual(
      classifySwarmRunFailure([new Error('container went away')], { provesRun: 0, confirmed: 0 }),
      { kind: 'engine_failure' },
    )
  })
})
