/**
 * An unanswered daemon probe is never kept for the process: a PATH `docker` shim whose `info` / `version` fail first and
 * answer later, driving the real process-wide probe cache in order (one process, one cache).
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  resolveLabRuntime,
  type LabEngineRunner,
} from '../src/server/runtime/lab/lab-container-runtime.ts'
import {
  cachedDaemonCpuCount,
  cachedWorkerPortabilityPlan,
} from '../src/server/runtime/sandbox/worker-backend-portability.ts'
import { workerSandboxStartupFailureOf } from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'

/** What the Docker CLI prints for a rootful SELinux Podman socket: only `version` tells it from Docker. */
const INFO = JSON.stringify({ NCPU: 3, SecurityOptions: ['name=selinux'] })
const PODMAN_VERSION = JSON.stringify({ Server: { Components: [{ Name: 'Podman Engine' }] } })

test('failed info, then failed version, then both answered: only the last is kept', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-probe-retry-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'calls')
  const answer = (verb: 'info' | 'version', doc: string) => writeFileSync(join(dir, verb), doc)
  writeFileSync(
    join(dir, 'docker'),
    `#!/bin/sh\necho "$1" >> '${log}'\n[ -f '${dir}'/"$1" ] || exit 1\nPATH=/usr/bin:/bin cat '${dir}'/"$1"\n`,
  )
  chmodSync(join(dir, 'docker'), 0o755)
  const env = { PATH: dir, DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' }
  const calls = () => {
    const seen = existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : []
    rmSync(log, { force: true })
    return seen
  }
  const nextTurn = () => new Promise(resolve => setImmediate(resolve))

  const unreachable = cachedWorkerPortabilityPlan(env)
  assert.deepEqual([unreachable.cli, unreachable.bindRelabel], ['docker', 'none'])
  cachedDaemonCpuCount(env)
  assert.deepEqual(calls(), ['info'], 'one create argv (one synchronous turn) probes once')

  await nextTurn()
  answer('info', INFO)
  assert.throws(
    () => cachedWorkerPortabilityPlan(env),
    (err: unknown) => /not `version`/.test(String(err)) && !workerSandboxStartupFailureOf(err),
    'neither engine is assumed, and the refusal is retryable',
  )
  assert.deepEqual(calls(), ['info', 'version'])

  await nextTurn()
  answer('version', PODMAN_VERSION)
  const plan = cachedWorkerPortabilityPlan(env)
  assert.deepEqual([plan.cli, plan.bindRelabel], ['podman', 'private'])
  assert.equal(cachedDaemonCpuCount(env), 3)
  assert.deepEqual(calls(), ['info', 'version'])

  await nextTurn()
  assert.deepEqual(cachedWorkerPortabilityPlan(env), plan)
  assert.deepEqual(calls(), [], 'a classified engine is kept for the process')
})

test('the lab engine keeps both compose label sets when `version` does not answer', async () => {
  const run =
    (version: () => string): LabEngineRunner =>
    async argv => {
      if (argv[0] === 'ps') return 'c1\n'
      return argv[0] === 'info' ? INFO : version()
    }
  const resolve = async (version: () => string) => {
    const env = { DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' }
    const signal = new AbortController().signal
    const resolution = await resolveLabRuntime({ kind: 'auto' }, env, run(version), signal)
    assert.ok(resolution.kind === 'resolved')
    return [resolution.runtime, resolution.source]
  }
  const unanswered = await resolve(() => {
    throw new Error('version timed out')
  })
  assert.deepEqual(unanswered, ['podman', 'probe_unclassified'])
  const docker = JSON.stringify({ Server: { Components: [{ Name: 'Engine' }] } })
  assert.deepEqual(await resolve(() => docker), ['docker', 'probe_classified'])
})
