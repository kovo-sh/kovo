/**
 * Every rejected or confirmed capsule the live seam stores names the operation its probe asked for (`op_id`), so
 * `kovo-why` can group rejections by route. Rounds run over the production in-process seam on loopback forks.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { mintEvaluationId } from '../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { seamKernelSnapshotPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { rejectTuplesFromSnapshots } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { authzCoreOf } from '../src/server/verify/replay/kis-authz-core-shape.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { createKisSaveThread } from '../src/server/verify/replay/kis-save-thread.ts'
import { liveKisSink, resolvedOpIdOf } from '../src/server/verify/replay/live-kis-sink.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
  type AuthzLoopbackRound,
} from './helpers/authz-core-loopback.ts'
import { createdRecordDisclosure } from './helpers/fn6-k5-rounds.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'

useAuthzLoopbackHost()

const PROBED = 'GET /api/%72eports/:id'
const cross = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES } as const
const rbac = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE } as const

/** The stored `op_id` column and the capsule's own field, row by row. */
async function storedOf(round: AuthzLoopbackRound) {
  const r = await proveOnForks(round)
  const columns = r.stored.storage.listKernelInputSnapshots(r.stored.runId).map(row => row.opId)
  assert.ok(columns.length > 0, r.why)
  assert.deepEqual(
    columns,
    r.rows.map(row => row.snapshot.opId),
  )
  return { ...r, columns }
}

describe('live capsules are stored under the operation they probed', () => {
  const ROUNDS: readonly (readonly [string, AuthzLoopbackRound])[] = [
    ['confirmed authz_effect', { ...cross, script: crossScript(true), guard: 'raw_path' }],
    ['open authz_effect', { ...cross, script: crossScript(false), guard: 'none' }],
    ['confirmed wire_rbac', { ...rbac, script: readScript(true), guard: 'raw_path' }],
    ['open wire_rbac', { ...rbac, script: readScript(false), guard: 'none' }],
  ]
  for (const [name, round] of ROUNDS)
    test(name, async () => {
      const { columns, rows, why } = await storedOf(round)
      assert.deepEqual([...new Set(columns)], [PROBED], why)
      for (const { opId } of rejectTuplesFromSnapshots(rows.map(r => r.snapshot)))
        assert.equal(opId, PROBED, 'a reject cluster names its operation')
    })

  test('an open policy tells the prover its live effect qualifies for Tier 2', async () => {
    const { out, rows, why } = await storedOf({
      ...cross,
      script: crossScript(false),
      guard: 'none',
    })
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.match(
      out.hint ?? '',
      /On this round's recorded wire the live effect qualifies for Tier 2 policy review/,
    )
    assert.ok(rows.some(r => authzCoreOf(r.snapshot) !== undefined))
  })
})

/** Reports whose id is a wordy share token, issued under a credential field: no id shape gives it away. */
const SHARE = 'quiet-summer-picnic'
async function serveShares(): Promise<AppCopy> {
  let note = ''
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      if (!USERS.has(req.headers.authorization ?? '')) return send(401, { error: 'login' })
      if (req.method === 'POST') {
        note = (JSON.parse(raw) as { note: string }).note
        return send(201, { share_token: SHARE })
      }
      return send(200, { note })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

test('a share token on the probed path is stored neither in op_id nor in the capsule', async () => {
  const script = `
const made = await kovo.user('olga').fetch('/api/shares', {
  method: 'POST', json: { note: String(kovo.mint('victimCanary')) },
})
const { share_token } = await made.json()
await kovo.user('olga').fetch('/api/shares/' + share_token)
await kovo.probe(() => kovo.user('mia').fetch('/api/shares/' + share_token))
`
  const { columns, rows, why } = await storedOf({
    ...cross,
    ...{ script, guard: 'none', serve: serveShares },
  })
  assert.deepEqual([...new Set(columns)], ['GET /api/shares/:id'], why)
  for (const { snapshot } of rows) assert.equal(JSON.stringify(snapshot).includes(SHARE), false)
})

test('a rejected round no kernel judged is stored under the operation of its probe', async () => {
  const r = await storedOf({
    ...{ oracle: 'sensitive_disclosure', mode: 'secret_mint', tenants: TWO_WORKSPACES },
    ...{ script: crossScript(false), guard: 'none' },
  })
  assert.deepEqual(
    r.rows.map(({ snapshot }) => [snapshot.custody, snapshot.opId]),
    [['host_gap', PROBED]],
    r.why,
  )
})

test('a causal capsule, whose arms live outside its facts, is stored under its probe too', async () => {
  const stored: (string | null)[] = []
  const storage = withKisReadBack({
    insertKernelInputSnapshot: insert => {
      stored.push(insert.opId)
      return { ...insert, id: 'kis-1', attemptIndex: 0, createdAt: '' }
    },
    event: () => {},
    recordProofAttempt: () => {},
    run: (id: string) => ({ id, approvedPersonaIds: [] }),
  })
  const swarmRuntime = {
    personas: new Map(),
    persistSwarmLead: () => assert.fail('the KIS tap never persists a swarm lead'),
  }
  const seam = createTestExecutionSeam({ storage, swarmRuntime })
  const { port, close } = seamKernelSnapshotPort(seam, 'run', () => {}, 1024 * 1024)
  assert.ok(port.kind === 'bound')
  const request = createdRecordDisclosure()
  port.onCausalProofEvaluated(
    request,
    createKernel().evaluateCausalProof(request),
    undefined,
    mintEvaluationId(),
  )
  await close()
  assert.equal(stored.length, 1)
  assert.match(stored[0] ?? '', /^[A-Z]+ \/\S+$/)
})

describe('resolvedOpIdOf', () => {
  const fact = (over: Partial<KisFact>): KisFact => ({
    ...{ exchangeId: 'probe', seq: 1, origin: 'https://app-a.example.test', status: 200 },
    ...{ method: 'GET', path: '/api/items/7', actorPersona: 'principal_b', actorTenant: null },
    ...over,
  })
  const gap = (probe: KisFact) => () =>
    captureHostGapSnapshot({
      ...{ oracle: 'cross_tenant_read', reasonCode: 'x', reason: 'x', missingFact: null },
      facts: [probe],
      claims: { probe: 'probe', anonControls: [], controls: [], transcript: ['probe'] },
      canaries: [],
    })

  test('names the protocol operation of a multiplexed endpoint, and reaches the stored row', async () => {
    const graphql = fact({
      ...{ method: 'POST', path: '/graphql' },
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ query: 'query Report { report { id } }' }),
    })
    const opId = resolvedOpIdOf(gap(graphql))
    assert.equal(opId, 'POST /graphql#gql:query:report')
    const stored: (string | null)[] = []
    const store = withKisReadBack({
      insertKernelInputSnapshot: insert => {
        stored.push(insert.opId)
        return { ...insert, id: 'kis-1', attemptIndex: 0, createdAt: '' }
      },
      event: () => {},
    })
    const saves = createKisSaveThread(liveHostRuntime)
    await saves.save({
      ...{ oracle: 'cross_tenant_read', operation: 'probe', capture: gap(graphql) },
      sink: () => liveKisSink(store, 'run'),
    })
    await saves.close()
    assert.deepEqual(stored, [opId])
  })

  test('a capsule that cannot be captured resolves none and never throws', () => {
    assert.equal(
      resolvedOpIdOf(() => {
        throw new Error('unsealable')
      }),
      null,
    )
  })
})
