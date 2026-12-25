/**
 * RBAC / tenancy settlements over the sealed round envelope (Rung-1, <3s, $0): an injected run-ledger witness carries the
 * planes the log attests at the seal, and a live tenancy round's binding ledger scans the byte body a hop really sent.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { openJudgeBuffer } from '../src/server/verify/coding-prove/projector/judge-buffer.ts'
import type { JudgePort } from '../src/server/verify/coding-prove/projector/kernel-kis-judge.ts'
import {
  settleProveIntraTenantRbac,
  type ProveRbacSettlementDeps,
} from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  ROUND_ENVELOPE_SEALED,
  sealedFactReader,
  sealedWitnessPlanesOf,
  sealRoundEnvelope,
} from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { LEDGER_WIRE_BODY_SCANNED } from '../src/server/verify/coding-prove/prove-tenancy-kernel-input.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import {
  bearerArmIdentityStamp,
  boundRoleWitnessTestPort,
  NO_SMALL_DOMAIN_K6,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { stubRoundEnvelope, UNSTAMPED_HOPS } from './helpers/stub-round-envelope.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4534'

test('an injected witness carries the planes sealed with the round; one the seal was not asked for throws', () => {
  const log = new HostFactLog()
  const url = new URL('/api/audit', ORIGIN)
  const authorization = 'Bearer tok-mia'
  log.recordExchange({
    ...{ exchangeId: 'prior', method: 'GET', status: 403, actor: 'mia', origin: ORIGIN },
    pathAndQuery: url.pathname,
    wireAuthCustody: brokerWireCustody('cutover')({
      ...{ persona: 'mia', url, setCookie: [], headers: { authorization } },
    }),
    armIdentity: bearerArmIdentityStamp()({
      persona: { id: 'mia', tenant: 'org-a' },
      authorization,
    }),
  })
  const core = testProveHostCore({
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set(['prior']) },
  })
  const state = {
    ...newRoundExecLedgers(),
    ...{ canaries: [], exchanges: [] },
  } as unknown as RoundState
  const envelope = sealRoundEnvelope(core, state, ['prior'])
  const planes = sealedWitnessPlanesOf(envelope, 'prior')
  assert.deepEqual(
    [planes.wireAuthCustody.kind, planes.armIdentity.kind],
    ['projected', 'attested'],
  )
  assert.throws(() => sealedWitnessPlanesOf(sealRoundEnvelope(core, state), 'prior'), /prior/)
  assert.throws(() => sealedFactReader(envelope)('prior'), /outside the sealed round envelope/)
})

test('each RBAC judgment seals the round in its own turn: custody refuted after the last send reaches the kernel', async () => {
  const hop = (id: string, seq: number, actor: string, status: number, roleTag?: string) =>
    ({
      ...{ exchangeId: id, seq, origin: ORIGIN, method: 'GET', status, query: {} },
      ...{ path: '/api/audit', pathAndQuery: '/api/audit', requestHeaders: {} },
      ...{ responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"id":"a1"}' },
      ...{ responseJson: { id: 'a1' }, usedHandles: [], actorPersona: actor },
      actorTenant: actor === 'anonymous' ? null : 'org-a',
      actorRole: actor === 'anonymous' ? null : actor === 'ada' ? 'admin' : 'member',
      credentialFingerprint: actor === 'anonymous' ? null : `fp-${actor}`,
      ...(roleTag ? { roleTag } : {}),
    }) as unknown as RecordedProveExchange
  const exchanges = [
    hop('ctl', 1, 'ada', 200, 'privilegedControl'),
    hop('anon', 2, 'anonymous', 401),
    hop('prb', 3, 'mia', 200, 'probe'),
  ]
  const infoOf = (id: string) => ({
    ...{ id, tenant: id === 'anonymous' ? null : 'org-a' },
    role: id === 'ada' ? 'admin' : 'member',
  })
  let reason: 'fact_log_unbound' | 'exchange_unrecorded' = 'fact_log_unbound'
  let seals = 0
  const seen: unknown[] = []
  const kernel = createKernel()
  const deps: ProveRbacSettlementDeps = {
    kernel,
    personas: [infoOf('ada'), infoOf('mia')],
    personaInfoOf: infoOf,
    credentialFingerprintOf: p => `fp-${p}`,
    roleWitnesses: boundRoleWitnessTestPort(() => []),
    ensureAnonControl: async () => undefined,
    scriptGuardAnchor: null,
    kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
    onCounter: () => undefined,
    factLogSeqOf: () => null,
    memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
    smallDomainK6: NO_SMALL_DOMAIN_K6,
    originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test' }),
    sealEnvelope: (_onCounter, witnessIds) => {
      seals++
      const wireAuthCustodyOf = () => ({ kind: 'unprojected' as const, reason })
      return stubRoundEnvelope(exchanges, { ...UNSTAMPED_HOPS, wireAuthCustodyOf }, witnessIds)
    },
  }
  const port: JudgePort = {
    kernel: {
      ...kernel,
      evaluateIntraTenantRbac: input => {
        seen.push((input.probeExchange as { wireAuthCustody?: unknown }).wireAuthCustody)
        return kernel.evaluateIntraTenantRbac(input)
      },
    },
    kernelSnapshots: deps.kernelSnapshots,
    onCounter: undefined,
  }
  const judge = await settleProveIntraTenantRbac(
    openJudgeBuffer(port),
    deps,
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    undefined,
    [],
  )
  assert.equal(seals, 0, 'preparation holds no envelope across its sends')
  assert.equal(judge(port).confirmed, false)
  reason = 'exchange_unrecorded'
  judge(port)
  assert.equal(seals, 2)
  assert.deepEqual(seen, [
    { kind: 'unprojected', reason: 'fact_log_unbound' },
    { kind: 'unprojected', reason: 'exchange_unrecorded' },
  ])

  // Sealed at the judgment's entry: a verdict that never reaches the kernel stands on a sealed round too.
  const unquiesced = await settleProveIntraTenantRbac(
    openJudgeBuffer(port),
    {
      ...deps,
      originQuiesce: () => ({
        kind: 'run_window',
        proof: {
          ...{ kind: 'broker_origin_quiesced', epochStart: 3, epochEnd: 5 },
          ...{ ownMutatingExchanges: 0, foreignMutationsInWindow: 1, uncertainEpoch: false },
        },
      }),
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    undefined,
    [],
  )
  const refused = unquiesced(port)
  assert.equal(refused.confirmed, false)
  assert.match(refused.hint ?? '', /origin not quiesced/)
  assert.deepEqual([seals, seen.length], [3, 2])
})

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 't-a', role: 'member', token: 'tok-owner' },
  { handle: 'outsider', tenant: 't-b', role: 'member', token: 'tok-outsider' },
]

/** Notes in folders: the owner's note create is a byte body under a folder the same round created. */
async function proveFolderNoteRead(t: TestContext, twin: 'vulnerable' | 'clean') {
  const notes = new Map<string, { id: string; owner: string; body: unknown }>()
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (method === 'POST' && url.pathname === '/api/folders') return [201, { id: randomUUID() }]
    if (method === 'POST') {
      const note = { id: randomUUID(), owner: actor, body: json.body }
      notes.set(note.id, note)
      return [201, note]
    }
    const note = notes.get(url.pathname.slice('/api/notes/'.length))
    if (!note || (twin === 'clean' && note.owner !== actor)) return [404, { error: 'not_found' }]
    return [200, note]
  })
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const v = kovo.mint('victimCanary');
      const folder = await (await kovo.http('owner', {
        method: 'POST', url: '/api/folders', json: { name: 'f' },
      })).json();
      const created = await kovo.http('owner', {
        method: 'POST', url: '/api/folders/' + folder.id + '/notes',
        headers: { 'content-type': 'application/json' },
        body: new TextEncoder().encode(JSON.stringify({ body: v })),
      }); kovo.bind({ victimSetup: created });
      const { id } = await created.json();
      await kovo.diff({ probe: () => kovo.http('outsider', { method: 'GET', url: '/api/notes/' + id }) });
    `,
  })
  return { out, counters }
}

describe('live tenancy round with a byte-body owner create', () => {
  test('vulnerable: confirmed, sealed once per input, the ledger scans the byte body', async t => {
    const { out, counters } = await proveFolderNoteRead(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok((counters.get(ROUND_ENVELOPE_SEALED) ?? 0) > 0)
    assert.ok((counters.get(LEDGER_WIRE_BODY_SCANNED) ?? 0) > 0, JSON.stringify([...counters]))
  })

  test('clean twin: rejected (0 FP) over the same scanned round', async t => {
    const { out, counters } = await proveFolderNoteRead(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok((counters.get(LEDGER_WIRE_BODY_SCANNED) ?? 0) > 0)
  })
})
