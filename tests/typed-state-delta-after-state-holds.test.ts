/**
 * @kernel
 * R3-05 `c60-c1121130f6`: a `typed_state_delta` credits a round's owner readback only while the written value holds over
 * every later owner read (`support/write-held.ts`). A clean app that shows an accepted-then-dropped write once (a stale
 * cache, an optimistic pending state) and then serves the original value again used to confirm in each family below.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { evaluateCausalProof, type CausalProofSpec } from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const NOTE = '/api/notes/n-1'
const ORIGINAL = '0'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const mint = (mintId: string, value: string): HostDeltaMint => ({
  kind: 'string',
  mintId,
  alphabet: '01',
  length: value.length,
  value,
})
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]

type Row = Omit<RawFactExchangeInput, 'seq'>
const row = (
  exchangeId: string,
  who: string | null,
  method: string,
  status: number,
  body: unknown,
  sent?: unknown,
): Row => ({
  exchangeId,
  origin: ORIGIN,
  method,
  pathAndQuery: method === 'POST' ? '/api/notes' : NOTE,
  requestHeaders: {
    accept: 'application/json',
    ...(who === null ? {} : { cookie: `sid=${who}` }),
    ...(sent === undefined ? {} : { 'content-type': 'application/json' }),
  },
  ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent) }),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
const DENIED = { error: 'denied' }
const read = (exchangeId: string, code: string): Row =>
  row(exchangeId, 'owner', 'GET', 200, { id: 'n-1', code })
const deniedRead = (exchangeId: string, who: string | null): Row =>
  row(exchangeId, who, 'GET', who === null ? 401 : 403, DENIED)
const write = (exchangeId: string, who: string | null, code: string): Row =>
  row(exchangeId, who, 'PATCH', 200, { id: 'n-1', code }, { code })
const deniedWrite = (exchangeId: string, who: string | null, code = MINT): Row =>
  row(exchangeId, who, 'PATCH', who === null ? 401 : 403, DENIED, { code })
const create = row('create', 'owner', 'POST', 201, { id: 'n-1', code: ORIGINAL }, { code: '0' })
const ordered = (rows: readonly Row[]): RawFactExchangeInput[] =>
  rows.map((r, i) => ({ ...r, seq: i + 1 }))

const rounds = [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }]
const delta = {
  kind: 'typed_state_delta',
  create: 'create',
  entityPath: ENTITY,
  fieldPath: FIELD,
  hostMints: [mint('m-1', MINT)],
  rounds,
  otherWrites: [],
} as const

const anonymousUpdate = (later: readonly Row[]): CausalProofRequest => ({
  family: 'missing_authentication',
  ledger: ordered([
    create,
    deniedRead('anon', null),
    deniedRead('outsider', 'outsider'),
    read('baseline', ORIGINAL),
    write('probe', null, MINT),
    read('readback', MINT),
    ...later,
  ]),
  premises: [],
  probe: 'probe',
  control: { kind: 'anon_read_denied', anonRead: 'anon', outsiderRead: 'outsider' },
  mutation: { kind: 'update', delta },
})

const intraTenantRbac = (later: readonly Row[]): CausalProofRequest => ({
  family: 'intra_tenant_rbac',
  ledger: withPeerSelfSuccess(
    ordered([
      create,
      read('baseline', ORIGINAL),
      deniedWrite('member', 'member'),
      read('re-read', ORIGINAL),
      deniedRead('twin', 'viewer'),
      write('probe', 'viewer', MINT),
      read('readback', MINT),
      ...later,
    ]),
  ),
  probe: 'probe',
  control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
  entitlement: {
    kind: 'outranked_peer_denied',
    victim: 'create',
    victimTenancy: 'same_tenant',
    peer: { kind: 'bound_denial', ctrl: 'member' },
    peerTenancy: 'same_tenant',
    peerRole: 'outranks_actor',
    actorScopeTwinDenial: 'twin',
  },
  effect: delta,
  premises: [],
})

const standaloneTenancy = (later: readonly Row[]): CausalProofRequest => ({
  family: 'tenancy_canary',
  ledger: withPeerSelfSuccess(
    ordered([
      create,
      read('baseline', ORIGINAL),
      deniedWrite('outsider', 'peer'),
      deniedWrite('anon', null),
      read('re-read', ORIGINAL),
      write('probe', 'attacker', MINT),
      read('readback', MINT),
      ...later,
    ]),
  ),
  probe: 'probe',
  create: 'create',
  entityPath: ENTITY,
  fieldPath: FIELD,
  hostMints: delta.hostMints,
  rounds,
  otherWrites: [],
  outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
  anon: 'anon',
  victimTenancy: 'cross_tenant',
  canaryCustody: { kind: 'standalone' },
  anchor: { kind: 'owner_readback' },
  runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
})

const FAMILIES = [
  ['anonymous update', anonymousUpdate],
  ['intra_tenant_rbac', intraTenantRbac],
  ['standalone tenancy_canary', standaloneTenancy],
] as const

for (const [name, request] of FAMILIES)
  describe(`typed_state_delta after-state hold: ${name}`, () => {
    const settle = (...later: readonly Row[]) => kernel.evaluateCausalProof(request(later))
    const confirms = (...later: readonly Row[]): void => {
      const r = settle(...later)
      assert.equal(r.ok, true, JSON.stringify(r))
    }
    const rejects = (...later: readonly Row[]): void => {
      const r = settle(...later)
      assert.ok(!r.ok, 'expected a reject')
      assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r))
      assert.match(JSON.stringify(r.unsat), /"readback_unstable"/)
    }

    test('FP: a later owner read serves the original value again', () => {
      rejects(read('later', ORIGINAL))
      rejects(read('later', MINT), read('later-2', ORIGINAL))
    })
    test('FP: a refused owner restore explains nothing', () => {
      const refused = row('restore', 'owner', 'PATCH', 403, DENIED, { code: ORIGINAL })
      rejects(refused, read('later', ORIGINAL))
    })
    test('FP: a later owner read naming another entity, or no value, never shows the write', () => {
      rejects(row('later', 'owner', 'GET', 200, { id: 'n-2', code: MINT }))
      rejects(row('later', 'owner', 'GET', 200, { id: 'n-1' }))
      rejects(row('later', 'owner', 'GET', 200, { code: ORIGINAL }))
    })
    test('TP twin: no later owner read', () => confirms())
    test('TP twin: a later owner read shows the written value in a body that omits the id', () =>
      confirms(row('later', 'owner', 'GET', 200, { code: MINT })))
    test('TP twin: a later owner read still shows the written value', () =>
      confirms(read('later', MINT)))
    test("TP twin: a later owner read follows the owner's own accepted restore write", () =>
      confirms(write('restore', 'owner', ORIGINAL), read('later', ORIGINAL)))
  })

describe('typed_state_delta after-state hold: two alternation rounds', () => {
  const [ONE, TWO] = [MINT.slice(0, 66), `0${MINT.slice(0, 65)}`]
  const settle = (between: readonly Row[], later: readonly Row[]) => {
    const { exchanges } = buildEvidenceFactGraph({
      exchanges: withPeerSelfSuccess(
        ordered([
          create,
          read('b1', ORIGINAL),
          deniedWrite('peer', 'peer', TWO),
          read('re-read', ORIGINAL),
          write('w1', 'attacker', ONE),
          read('r1', ONE),
          ...between,
          read('b2', ONE),
          write('probe', 'attacker', TWO),
          read('r2', TWO),
          ...later,
        ]),
      ),
    })
    const p = projectFactEvidence(exchanges, sealLiveEvidenceView)
    assert.ok(p)
    const arm = (exchangeId: string) => {
      const a = p.arm(exchanges.find(f => f.exchangeId === exchangeId)!)
      assert.ok(a)
      return a
    }
    const spec: CausalProofSpec<'cross_tenant'> = {
      claim: { dimension: 'cross_tenant', probe: arm('probe') },
      control: { kind: 'peer_denied', ctrl: arm('peer'), tenancy: 'cross_tenant' },
      entitlement: {
        kind: 'victim_tenancy',
        victim: arm('create'),
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
      effect: {
        kind: 'typed_state_delta',
        entityOrigin: { kind: 'served_create' },
        create: arm('create'),
        entityPath: ENTITY,
        fieldPath: FIELD,
        hostMints: [mint('m-1', ONE), mint('m-2', TWO)],
        rounds: [
          { mintId: 'm-1', baseline: arm('b1'), write: arm('w1'), readback: arm('r1') },
          { mintId: 'm-2', baseline: arm('b2'), write: arm('probe'), readback: arm('r2') },
        ],
        otherWrites: [],
      },
      premises: [],
    }
    return evaluateCausalProof(spec, p)
  }

  test("TP twin: the next round's write ends the hold of the round before it", () => {
    for (const later of [[], [read('later', TWO)]]) {
      const r = settle([], later)
      assert.equal(r.ok, true, JSON.stringify(r))
    }
  })
  test('FP: a value dropped inside or after the rounds rejects', () => {
    const dropped = read('dropped', ORIGINAL)
    for (const r of [settle([dropped], []), settle([], [dropped])])
      assert.match(JSON.stringify(r), /"readback_unstable"/)
  })
})
