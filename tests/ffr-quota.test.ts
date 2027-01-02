/**
 * An attach fork mirrors its live primary's cgroup limits: through the real `AttachLabForks`, from the engine's own
 * `inspect` document to the fork's `docker run` argv (scripted engine, no Docker). An unlimited primary's fork runs at the
 * registered lab ceilings, never at the sidecar defaults.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { describe, it, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { LabForkStandbySized } from '../src/server/runtime/lab/lab-fork-memory.ts'
import { readAttachForkTemplate } from '../src/server/runtime/lab/lab-attach-fork-template.ts'
import { mirrorContainerQuotas } from '../src/server/runtime/lab/lab-runner-boot.ts'
import { ATTACH_RUN, attachedStack, isForkRun } from './helpers/attach-fork-primary-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'

const MIB = 1024 ** 2
const GIB = 1024 ** 3
const ORIGIN = 'http://127.0.0.1:18080'

/** The limits of a fork of a primary whose inspect document says `hostConfig`. */
async function limitsOf(hostConfig: unknown, env: NodeJS.ProcessEnv = {}) {
  const doc = {
    ...{ Id: 'a'.repeat(64), Name: '/app-a-web-1', Image: 'sha256:0011', Mounts: [] },
    Config: { Env: [], Cmd: ['/server'], User: '1000:1000' },
    HostConfig: hostConfig,
    NetworkSettings: {
      Ports: { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] },
      Networks: { 'app-a_backend': {} },
    },
  }
  const exec = {
    run: async () => JSON.stringify(doc),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const signal = new AbortController().signal
  const read = await readAttachForkTemplate(exec, 'app-a-web-1', ORIGIN, signal)
  if (read.kind !== 'template') return assert.fail(read.kind)
  return mirrorContainerQuotas(read.template.quotas, env)
}

describe('the limits read from the primary', () => {
  it('CPU: NanoCpus, else CpuQuota / CpuPeriod', async () => {
    const cpus = async (host: object) => (await limitsOf(host)).cpus
    assert.equal(await cpus({ NanoCpus: 2_500_000_000 }), '2.50')
    assert.equal(await cpus({ NanoCpus: 3e9, CpuQuota: 100_000, CpuPeriod: 100_000 }), '3.0')
    assert.equal(await cpus({ NanoCpus: 0, CpuQuota: 150_000, CpuPeriod: 50_000 }), '3.0')
    assert.equal(await cpus({ NanoCpus: 0, CpuQuota: 200_000, CpuPeriod: 0 }), '2.0')
    assert.equal(await cpus({ NanoCpus: 16e9 }), '4.0', 'clamped to the registered ceiling')
  })

  it('PIDs and memory, clamped to the operator ceilings', async () => {
    const host = { PidsLimit: 300, Memory: 3 * GIB }
    const mirrored = await limitsOf(host)
    assert.equal(mirrored.pidsLimit, 300)
    assert.equal(mirrored.memoryLimit, '3072m')
    const env = { KOVO_LAB_MAX_PIDS_LIMIT: '200', KOVO_LAB_MAX_MEMORY_LIMIT: '1g' }
    const clamped = await limitsOf(host, env)
    assert.equal(clamped.pidsLimit, 200)
    assert.equal(clamped.memoryLimit, '1024m')
  })

  it('an unlimited primary maps to the ceilings, however its engine spells unlimited', async () => {
    const ceilings = { memoryLimit: '4096m', cpus: '4.0', pidsLimit: 512 }
    for (const host of [
      { NanoCpus: 0, CpuQuota: 0, CpuPeriod: 0, PidsLimit: 0, Memory: 0 },
      { NanoCpus: 0, CpuQuota: -1, CpuPeriod: 100_000, PidsLimit: -1, Memory: -1 },
      { NanoCpus: 0, PidsLimit: null },
      {},
    ])
      assert.deepEqual(await limitsOf(host), ceilings, JSON.stringify(host))
    const pids = async (max: string) =>
      (await limitsOf({}, { KOVO_LAB_MAX_PIDS_LIMIT: max })).pidsLimit
    assert.equal(await pids('2048'), 2048)
    assert.equal(await pids('99999'), 4096)
  })

  it('a limit that is not a number throws, never reads as unlimited', async () => {
    await assert.rejects(limitsOf({ PidsLimit: '300' }), /HostConfig\.PidsLimit "300" is not a/)
  })
})

/** The first fork's `[--memory, --cpus, --pids-limit]`, and the memory its run's standbys were first sized by. */
async function forkOf(t: TestContext, hostConfig: object) {
  const sized: LabForkStandbySized[] = []
  const onSized = (record: unknown): void => void sized.push(record as LabForkStandbySized)
  subscribe('lab.fork.standby_sized', onSized)
  t.after(() => void unsubscribe('lab.fork.standby_sized', onSized))
  const h = await attachedStack(t, {
    user: '1000:1000',
    around: async (argv, answer) =>
      argv[0] === 'inspect' && argv[4] === '{{json .}}'
        ? JSON.stringify({ ...(JSON.parse(answer()) as object), HostConfig: hostConfig })
        : answer(),
  })
  const { signal } = new AbortController()
  const forked = await h.port.fork(signal, FRESH_STATE)
  assert.equal(forked.kind, 'forked', JSON.stringify(forked))
  await h.port.prewarm(signal)
  await h.router.disposeRun(ATTACH_RUN)
  const run = h.calls.find(isForkRun) ?? assert.fail('no fork was launched')
  const flags = ['--memory', '--cpus', '--pids-limit'].map(name => run[run.indexOf(name) + 1])
  const estimate = sized.find(s => s.forkMemory === 'unmeasured')
  return { flags, estimateBytes: estimate?.forkMemoryBytes }
}

/** The fork set's one cloned database server, at the sidecar limit. */
const DB_SERVER_BYTES = 512 * MIB

test('a launched fork carries its primary limits, and its standbys are sized by them', async t => {
  const host = { NanoCpus: 2e9, PidsLimit: 256, Memory: GIB }
  const { flags, estimateBytes } = await forkOf(t, host)
  assert.deepEqual(flags, ['1024m', '2.0', '256'])
  assert.equal(estimateBytes, GIB + DB_SERVER_BYTES)
})

test('a launched fork of an unlimited primary is not caged at 1 CPU / 128 PIDs / 2 GiB', async t => {
  const { flags, estimateBytes } = await forkOf(t, { NanoCpus: 0, PidsLimit: null, Memory: 0 })
  assert.deepEqual(flags, ['4096m', '4.0', '512'])
  assert.equal(estimateBytes, 4 * GIB + DB_SERVER_BYTES)
})
