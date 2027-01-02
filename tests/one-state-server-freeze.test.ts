/**
 * What `freezeServerS0` removes when it fails, for every point it can fail at (hermetic, < 1s): exactly what it had
 * claimed by then, the init container before the volume it mounts, with every failure in the thrown error. The real
 * supervisor keeps the run record; only the container engine is scripted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { isErr } from '../src/server/core/fx/result.ts'
import { volumeCloneError } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { freezeServerS0, hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerSpec,
  ForkSupervisor,
} from '../src/server/runtime/lab/lab-fork-cloned-server-contracts.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'

const RUN = 'run-freeze'
const SPEC: ClonedServerSpec = {
  live: {
    ...{ engine: 'postgres', container: 'app-a-db-1', user: 'app', database: 'app' },
    auth: { kind: 'password_env', password: 'pw' },
  },
  liveId: 'a'.repeat(64),
  image: `sha256:${'b'.repeat(64)}`,
  port: 5432,
  user: '999:999',
  dataDirectory: '/var/lib/postgresql/data',
  dataMount: '/var/lib/postgresql/data',
  socketDirs: [],
  mounts: [],
  networks: [{ networkName: 'app-a_default', aliases: ['db'] }],
}

/** Every step of a freeze that can fail, named as `steps` records it. */
type Step =
  | 'stage'
  | 'claim volume'
  | 'volume create'
  | 'claim container'
  | 'run'
  | 'release container'
  | 'container rm'
  | 'volume rm'

/** Freeze with every step of `failing` rejecting; `file` is the staged file's name. */
async function freeze(t: TestContext, failing: readonly Step[], file = 'dump.sql') {
  const stateDir = mkdtempSync(join(tmpdir(), 'kosf-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const steps: string[] = []
  const at = (step: string): void => {
    steps.push(step)
    if (failing.some(f => f === step)) throw new Error(`${step} failed`)
  }
  const docker: DockerRunner = async args => {
    at(args[0] === 'run' ? 'run' : args.slice(0, 2).join(' '))
    return ''
  }
  const real = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const supervisor: ForkSupervisor = {
    stateDir,
    claimArtifact: (runId, artifact) => {
      at(`claim ${artifact.kind}`)
      real.claimArtifact(runId, artifact)
    },
    releaseArtifact: (runId, artifact, outcome) => {
      at(`release ${artifact.kind}`)
      real.releaseArtifact(runId, artifact, outcome)
    },
    ownerExtraLabels: () => real.ownerExtraLabels(),
    removeContainerOutcome: (...args) => real.removeContainerOutcome(...args),
  }
  const adapter: ClonedServerAdapter = {
    ...PG_ADAPTER,
    stageS0: async (_io, { stagingDir }) => {
      at('stage')
      const source = join(stagingDir, file)
      writeFileSync(source, 'select 1')
      return { env: [], files: [{ source, target: '/dump.sql' }], script: 'true' }
    },
  }
  const exec = {
    run: async (argv: readonly string[]) => assert.fail(argv.join(' ')),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const signal = AbortSignal.timeout(5_000)
  const input = { runId: RUN, spec: SPEC, identities: [SPEC.live], signal }
  const thrown = await freezeServerS0(
    adapter,
    hostForkIo({ docker, exec, supervisor }),
    input,
  ).then(
    made => (isErr(made) ? volumeCloneError(made.error) : null),
    (err: unknown) => err,
  )
  const staging = readdirSync(stateDir).filter(f => f.startsWith(PG_ADAPTER.names.s0Staging))
  assert.deepEqual(staging, [], 'the staging dir never outlives the call')
  const record = readLabRunRecord(stateDir, RUN)
  return {
    thrown,
    removals: steps.filter(s => s === 'container rm' || s === 'volume rm'),
    named: { containers: record?.containerNames ?? [], volumes: record?.volumes ?? [] },
  }
}

const messageOf = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const FAILS_AT: readonly (readonly [Step, RegExp, readonly Step[]])[] = [
  ['stage', /^stage failed$/, []],
  ['claim volume', /^claim volume failed$/, []],
  ['volume create', /^lab volume clone create /, ['volume rm']],
  ['claim container', /^claim container failed$/, ['volume rm']],
  ['run', /^run failed$/, ['container rm', 'volume rm']],
]
for (const [step, message, removals] of FAILS_AT)
  test(`a freeze that fails at "${step}" cleans up with [${removals.join(', ')}]`, async t => {
    const out = await freeze(t, [step])
    assert.match(messageOf(out.thrown), message)
    assert.deepEqual(out.removals, removals)
    assert.deepEqual(out.named, { containers: [], volumes: [] })
  })

test('a staged file refused after the volume was made removes the volume alone', async t => {
  const out = await freeze(t, [], 'a,b.sql')
  assert.match(messageOf(out.thrown), /is not a plain path$/)
  assert.deepEqual(out.removals, ['volume rm'])
})

test('a restore that ran but could not be released still removes the container, then the volume', async t => {
  const out = await freeze(t, ['release container'])
  assert.deepEqual(out.removals, ['container rm', 'volume rm'])
  assert.ok(out.thrown instanceof AggregateError)
  // Releasing it fails again once the clean-up has removed it.
  const failed = 'release container failed'
  assert.deepEqual(out.thrown.errors.map(messageOf), [failed, failed])
})

test('a failed removal never keeps the next one, and the error names every failure in order', async t => {
  const out = await freeze(t, ['run', 'container rm', 'volume rm'])
  assert.deepEqual([...new Set(out.removals)], ['container rm', 'volume rm'])
  assert.ok(out.thrown instanceof AggregateError)
  assert.match(out.thrown.message, /freezing S_0 of app-a-db-1 and its cleanup failed$/)
  const [first, second, third, ...more] = out.thrown.errors.map(messageOf)
  assert.equal(first, 'run failed')
  assert.match(second ?? '', /^lab fork server: container \S+ was not removed$/)
  assert.equal(third, 'volume rm failed')
  assert.deepEqual(more, [])
  assert.equal(out.named.containers.length, 1, 'what is left stays named for the run to reap')
  assert.equal(out.named.volumes.length, 1)
})

test('a freeze that succeeds removes nothing and keeps the volume named', async t => {
  const out = await freeze(t, [])
  assert.equal(out.thrown, null)
  assert.deepEqual(out.removals, [])
  assert.equal(out.named.volumes.length, 1)
  assert.deepEqual(out.named.containers, [])
})
