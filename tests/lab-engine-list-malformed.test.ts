/**
 * An engine inspect document whose list member is no list is never read as "declares none" (hermetic; the engine CLI is the
 * wire boundary): each lab reader answers its own unattested arm, or rejects. An omitted or `null` list still declares none.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { readAttachTopology } from '../src/server/runtime/lab/lab-attach-topology.ts'
import { attachUnresolvedFinding } from '../src/server/runtime/lab/lab-attach-unresolved.ts'
import { inspectContainerMeta } from '../src/server/runtime/lab/lab-db-anchor.ts'
import {
  engineItems,
  readEngineList,
  readEngineStrings,
} from '../src/server/runtime/lab/lab-engine-list.ts'
import { inspectClonedServerSpec } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { primaryMountDrift } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { attestPgForkPeers } from '../src/server/runtime/lab/lab-fork-pg-peers.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { pgForkEngine } from './helpers/pg-fork-server-engine.ts'

const ID = 'a'.repeat(64)
const NET = 'app-a_default'
const signal = AbortSignal.timeout(5_000)

interface ServerDoc {
  Mounts: unknown
  NetworkSettings: { Networks: Record<string, { DNSNames?: unknown }> }
}

/** An engine with one container `ID`: `inspected` answers every inspect of it. */
const engineOf = (inspected: unknown): DbPlantExecutor => ({
  run: async argv => {
    if (argv[0] === 'ps') return ID
    if (argv[0] === 'network') return JSON.stringify({ [ID]: { Name: 'app-a-web-1' } })
    return JSON.stringify(inspected)
  },
  readSession: HERMETIC_READS,
})
const docOf = (over: object, endpoint: object = {}) => ({
  Id: ID,
  Name: '/app-a-web-1',
  State: { Status: 'running', StartedAt: '2026-01-01T00:00:00Z' },
  NetworkSettings: { Networks: { [NET]: { NetworkID: 'net-1', ...endpoint } } },
  ...over,
})

test('null and absent declare none, a list is read whole, any other shape is malformed', () => {
  for (const none of [null, undefined, []])
    assert.deepEqual(readEngineList(none, 'x'), { kind: 'read', items: [] })
  assert.deepEqual(readEngineStrings(['a', '', 'b'], 'x'), { kind: 'read', items: ['a', 'b'] })
  for (const bad of [{}, 'a', 0, false]) {
    assert.equal(readEngineList(bad, 'x').kind, 'malformed')
    assert.throws(() => engineItems(readEngineStrings(bad, 'x')), /x is not an array/)
  }
  assert.equal(readEngineStrings(['a', 1], 'x').kind, 'malformed')
})

test('a primary whose .Mounts is no list is unattested, never a primary without mounts', async () => {
  const drift = (Mounts: unknown) =>
    primaryMountDrift(engineOf(docOf({ Mounts })), {
      primary: { name: 'app-a-web-1', id: ID },
      mounts: [],
      signal,
    })
  assert.deepEqual(await drift(null), { kind: 'held' })
  const moved = await drift({ '/data': {} })
  assert.ok(moved.kind === 'moved')
  assert.equal(moved.fault, 'fork_mounts_unattested')
})

test('a stack whose endpoint names are no list has no topology to keep an answer for', async () => {
  const read = (Aliases: unknown) =>
    readAttachTopology(engineOf(docOf({}, { Aliases })), { primaryId: ID, project: null, signal })
  assert.equal((await read(null)).kind, 'observed')
  assert.deepEqual(await read('web'), { kind: 'unattested' })
})

test('a live peer whose names are no list is unattested, never an alias-free one', async () => {
  const attest = (Aliases: unknown) =>
    attestPgForkPeers(
      engineOf(
        docOf({ Config: { Labels: { 'dev.kovo.lab': '1', 'dev.kovo.run': 'r' } } }, { Aliases }),
      ),
      {
        runId: 'r',
        networkName: NET,
        primary: { name: 'other', id: 'b'.repeat(64) },
        servers: [],
        externalBridgePeerIds: new Set(),
        signal,
      },
    )
  assert.deepEqual((await attest(null)).unattested, [])
  assert.equal((await attest({ web: true })).unattested.length, 1)
})

test('a published port whose bindings are no list rejects instead of naming no holder', async () => {
  const exec = engineOf(docOf({ HostConfig: { PortBindings: { '80/tcp': '8080' } } }))
  await assert.rejects(
    attachUnresolvedFinding(exec, 'http://127.0.0.1:8080', signal),
    /port binding is not an array/,
  )
})

test('a container whose env or endpoint names are no list rejects; null ones are empty', async () => {
  const meta = (env: unknown, Aliases: unknown) =>
    inspectContainerMeta(
      engineOf(['/db', env, '/', [], { n: { NetworkID: 'net-1', Aliases } }, null, 'private']),
      ID,
      signal,
    )
  assert.equal((await meta(null, null)).kind, 'inspected')
  await assert.rejects(meta({ A: 'b' }, null), /\.Config\.Env is not an array/)
  await assert.rejects(meta([], 'db'), /Aliases is not an array/)
})

test('a live server whose .Mounts or names are no list is never cloned', async () => {
  const engine = pgForkEngine({
    network: NET,
    servers: [{ container: 'app-a-db-1', aliases: ['db'] }],
    primary: { name: 'app-a-web-1', id: ID, mountArgs: [] },
    peers: [],
  })
  const spec = (edit: (doc: ServerDoc) => void) =>
    inspectClonedServerSpec(
      PG_ADAPTER,
      {
        run: async argv => {
          const out = engine.answer(argv) ?? assert.fail(argv.join(' '))
          if (argv[0] !== 'inspect') return out
          const doc = JSON.parse(out) as ServerDoc
          edit(doc)
          return JSON.stringify(doc)
        },
        readSession: HERMETIC_READS,
      },
      {
        live: {
          engine: 'postgres',
          container: 'app-a-db-1',
          user: 'app',
          database: 'app',
          auth: { kind: 'password_env', password: 'pw' },
        },
        networkName: NET,
        fronts: () => [],
        signal,
      },
    )
  assert.ok((await spec(() => undefined)).aliases.includes('db'))
  await assert.rejects(
    spec(doc => (doc.Mounts = {})),
    /\.Mounts is not an array/,
  )
  await assert.rejects(
    spec(doc => (doc.NetworkSettings.Networks[NET]!.DNSNames = 'db')),
    /DNSNames is not an array/,
  )
})
