/**
 * nkts W1-07: a persisted capsule's `facts` and claim id lists decode strictly, and an exchange-fact capsule's every
 * cited id names one of its facts. A malformed or dangling capsule is refused by the single reader (never a later throw
 * in a lead gate, never a silently shortened control list); the families that persist no facts still read.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  hydrateIntraTenantRbacInput,
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisCausalProofInput } from '../src/server/verify/replay/kis-causal-capsule.ts'
import {
  factsAndClaimListsDecode,
  resolveExchangeClaims,
} from '../src/server/verify/replay/kis-exchange-claims-codec.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'

const ORIGIN = 'http://app-a.test'
const fact = (exchangeId: string, over: object = {}) => ({
  exchangeId,
  seq: 1,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/doc/1',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})
const CLAIMS = {
  probe: 'probe',
  controls: ['control'],
  anonControls: ['anon'],
  transcript: ['probe', 'control'],
  priorRunGrants: ['prior'],
}
const FACTS = ['probe', 'control', 'anon', 'prior'].map(id => fact(id))
const capsule = (over: object = {}) => ({
  schemaVersion: 1,
  oracle: 'tenancy_canary',
  opId: null,
  outcome: 'rejected',
  reasonCode: 'no_leak',
  failedStage: null,
  facts: FACTS as readonly unknown[],
  personas: [],
  claims: CLAIMS as object,
  canaries: [],
  policyPremise: null,
  verdict: { confirmed: false, reasonCode: 'no_leak', rejectedBy: 'no_leak', reason: 'r' },
  ...over,
})
const read = (v: unknown) => readKernelInputSnapshot(JSON.stringify(v), KIS_INLINE_ONLY)
const REFUSED = { ok: false, reason: 'invalid_capsule' }
const { anonControls: _anon, ...NO_ANON } = CLAIMS
const { transcript: _transcript, ...NO_TRANSCRIPT } = CLAIMS
const { priorRunGrants: _prior, ...NO_PRIOR } = CLAIMS

describe('exchange-fact capsules', () => {
  it('a capsule whose every cited id is recorded reads and hydrates each list whole', () => {
    const r = read(capsule())
    assert.ok(r.ok, JSON.stringify(r))
    for (const input of [
      hydrateTenancyCanaryInput(r.snapshot),
      hydrateIntraTenantRbacInput(r.snapshot),
    ]) {
      const ids = (xs: readonly { readonly exchangeId: string }[] | undefined) =>
        xs?.map(x => x.exchangeId)
      assert.deepEqual(ids(input.controlExchanges), CLAIMS.controls)
      assert.deepEqual(ids(input.anonExchanges), CLAIMS.anonControls)
      assert.deepEqual(ids(input.transcript), CLAIMS.transcript)
      assert.deepEqual(ids(input.priorRunGrants), CLAIMS.priorRunGrants)
    }
  })

  it('legacy and unobserved readings stay readable', () => {
    for (const over of [
      { claims: NO_PRIOR },
      { claims: { ...CLAIMS, transcript: null } },
      // A claimed-but-absent probe is the kernel's own missing-evidence reject.
      { claims: { ...CLAIMS, probe: 'never-recorded' } },
      // An upgrade whose status the host never saw, and a hop with no host order.
      { facts: [...FACTS, fact('ws', { status: null, seq: null })] },
    ])
      assert.ok(read(capsule(over)).ok, JSON.stringify(over))
  })

  it('a dangling id in any claim list refuses the capsule', () => {
    for (const list of ['controls', 'anonControls', 'transcript', 'priorRunGrants'] as const) {
      const claims = { ...CLAIMS, [list]: [...CLAIMS[list], 'gone'] }
      assert.deepEqual(read(capsule({ claims })), REFUSED, list)
      const facts = FACTS as unknown as KernelInputSnapshotV1['facts']
      assert.deepEqual(resolveExchangeClaims(facts, claims), {
        kind: 'dangling',
        exchangeId: 'gone',
      })
    }
  })

  it('an in-memory capsule citing an unrecorded exchange never replays with a shortened list', () => {
    const r = read(capsule())
    assert.ok(r.ok)
    const cut = {
      ...r.snapshot,
      facts: r.snapshot.facts.filter(f => f.exchangeId !== 'anon'),
    } as KernelInputSnapshotV1
    assert.throws(() => hydrateTenancyCanaryInput(cut), /unrecorded exchange anon/)
    assert.throws(() => hydrateIntraTenantRbacInput(cut), /unrecorded exchange anon/)
  })
})

describe('structural refusal', () => {
  const MALFORMED_CLAIMS: readonly object[] = [
    NO_ANON,
    NO_TRANSCRIPT,
    { ...CLAIMS, controls: 'control' },
    { ...CLAIMS, anonControls: [7] },
    { ...CLAIMS, transcript: [null] },
    { ...CLAIMS, priorRunGrants: null },
  ]
  it('a missing or mistyped claim list is refused at read, never a later throw', () => {
    for (const claims of MALFORMED_CLAIMS)
      assert.deepEqual(read(capsule({ claims })), REFUSED, JSON.stringify(claims))
  })

  it('a malformed fact is refused', () => {
    for (const bad of [
      null,
      'probe',
      fact('x', { exchangeId: 7 }),
      fact('x', { seq: '1' }),
      fact('x', { path: undefined }),
      fact('x', { status: '200' }),
      fact('x', { actorPersona: 7 }),
      fact('x', { responseHeaders: ['a'] }),
      fact('x', { responseBody: {} }),
    ])
      assert.deepEqual(read(capsule({ facts: [...FACTS, bad] })), REFUSED, JSON.stringify(bad))
  })
})

describe('families whose facts are derived on read', () => {
  const pins = JSON.parse(
    readFileSync(new URL('./parity/corpus/r305-gap2a-h1-h2-fp.json', import.meta.url), 'utf8'),
  ) as { causalSealerPins: { id: string; request: KisCausalProofInput }[] }
  const { request } = pins.causalSealerPins.find(
    p => p.id === 'gap2a-h1h2-control-first-session-plane-tp',
  )!
  const causal = captureCausalProofSnapshot(request, createKernel().evaluateCausalProof(request))

  const wireArm = (id: string) => ({
    hostWitness: { signedExchangeId: id, verifiedBy: 'broker_transcript' },
    exchangeId: id,
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/me',
    status: 200,
    principal: null,
    requestHeaders: {},
    responseHeaders: {},
    responseBody: '',
  })
  const header = capsule({
    oracle: 'header_contract',
    facts: [],
    claims: { probe: 'v', controls: [], anonControls: ['c'], transcript: null },
    headerContract: {
      mode: 'cors_credentialed_read',
      canaryOrigin: 'http://canary.test',
      victimRead: wireArm('v'),
      anonControl: wireArm('c'),
      browserExecWitness: null,
    },
  })
  const scenario = capsule({
    oracle: 'same_tenant_refused_then_done',
    facts: [],
    claims: { probe: 'replay', controls: ['denied'], anonControls: [], transcript: ['denied'] },
    scenario: {
      family: 'same_tenant_refused_then_done',
      input: { transcript: [], deniedId: 'denied', replayId: 'replay', effect: {}, quiesce: {} },
    },
  })
  const families: readonly (readonly [string, { readonly claims: object }])[] = [
    ['causal', causal],
    ['header_contract', header],
    ['scenario', scenario],
  ]

  for (const [name, valid] of families) {
    it(`${name}: empty facts at rest still read; a missing anonControls list is refused`, () => {
      assert.deepEqual((valid as { facts?: unknown }).facts, [])
      const r = read(valid)
      assert.ok(r.ok, JSON.stringify(r))
      const { anonControls: _a, ...claims } = valid.claims as typeof CLAIMS
      assert.deepEqual(read({ ...valid, claims }), REFUSED)
    })
  }

  it('the causal capsule cites ids its facts at rest never held, and replays its own verdict', () => {
    assert.ok(factsAndClaimListsDecode(causal.facts, { ...causal.claims }))
    assert.equal(resolveExchangeClaims(causal.facts, causal.claims).kind, 'dangling')
    const r = read(causal)
    assert.ok(r.ok)
    assert.equal(evaluateSnapshot(r.snapshot)?.confirmed, causal.verdict.confirmed)
  })

  it('a query_differential row older than its round codec stays readable', () => {
    const claims = { probe: 'q', controls: ['base'], anonControls: [], transcript: null }
    assert.ok(read(capsule({ oracle: 'query_differential', facts: [], claims })).ok)
  })
})
