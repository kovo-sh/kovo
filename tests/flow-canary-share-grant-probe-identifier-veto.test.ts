/**
 * c60-d7a0fb0f0c (R3-05): the flow-canary share-grant veto matches every host-attested prober identifier
 * (`input.probeIdentifiers`: login email, handle), not only the probe principal and tenant ids.
 *
 * The rejecting corpus case `r305-bh-fe39-flow-canary-share-grant-probe-id-fp` carries the oracle-level pins: a victim
 * grant naming the prober's email (raw and case-folded) or handle vetoes, while a grant to an unrelated third party
 * still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { createKernel } from '../src/server/kernel/index.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
  type FlowCanaryMint,
  type FlowCanaryReasonCode,
  type FlowCanaryVerdict,
} from '../src/server/kernel/oracles/flow-canary.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { MINIMAL_KOVO_SDK } from '../src/server/verify/coding-prove/sdk-minimal-surface.ts'
import { proberIdentityAttestationOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import {
  hydrateFlowCanaryInput,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { idSlotRequest } from './helpers/projector-parity-harness.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-bh-fe39-flow-canary-share-grant-probe-id-fp'
const ORACLE = 'src/server/kernel/oracles/flow-canary.ts'
const FLOW_ORIGIN = 'http://127.0.0.1:4400'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: FlowCanaryReasonCode }
  readonly input: {
    readonly canary: string
    readonly mintLedger: readonly FlowCanaryMint[]
    readonly seedExchangeId: string
    readonly probeExchangeId: string
    readonly anonControlExchangeId: string
    readonly probeIdentifiers: readonly string[]
    readonly factLog: readonly Omit<FlowCanaryFact, 'origin'>[]
  }
}
interface CaseDoc {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly flowCanaryPins: readonly Pin[]
}

const doc = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as CaseDoc
const toInput = (p: Pin, over: Partial<FlowCanaryInput> = {}): FlowCanaryInput => ({
  canary: p.input.canary,
  mintLedger: new Map(p.input.mintLedger.map(m => [m.value, m])),
  seedExchangeId: p.input.seedExchangeId,
  probeExchangeId: p.input.probeExchangeId,
  anonControlExchangeId: p.input.anonControlExchangeId,
  probeIdentifiers: p.input.probeIdentifiers,
  factLog: p.input.factLog.map(f => ({ ...f, origin: FLOW_ORIGIN })),
  ...over,
})
const twin = doc.flowCanaryPins.find(p => p.side === 'tp')
assert.ok(twin, 'carries a clean TP twin')
const grantTo = (target: string | null, seq = 5): FlowCanaryFact[] =>
  toInput(twin).factLog.map(f =>
    f.exchangeId === 'grant' ? { ...f, seq, shareGrant: { target } } : f,
  )

test('probe-identifier grant corpus case: well-formed rejecting FP pin covering the oracle', () => {
  assert.equal(doc.id, CASE_ID)
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.covers.files.includes(ORACLE))
  assert.ok(doc.flowCanaryPins.filter(p => p.side === 'fp').length >= 3)
})

test('probe-identifier grant pins: every FP pin vetoes with intervening_share_grant; TP twin confirms', () => {
  const kernel = createKernel()
  for (const p of doc.flowCanaryPins) {
    const v = evaluateFlowCanary(toInput(p))
    assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
    assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    if (!v.confirmed) assert.equal(v.witnessExchangeId, 'grant', p.id)
    assert.deepEqual(kernel.evaluateFlowCanary(toInput(p)), v, `${p.id}: facade parity`)
  }
})

test('probe-identifier grant: a grant naming any attested prober id vetoes at every completion slot', () => {
  for (const seq of [5, 50, 10_000]) {
    for (const target of ['mallory@b.test', 'MALLORY@B.TEST', 'mallory_b']) {
      const v = evaluateFlowCanary(toInput(twin, { factLog: grantTo(target, seq) }))
      assert.equal(v.reasonCode, 'intervening_share_grant', `${target} @${seq}`)
    }
  }
  assert.equal(
    evaluateFlowCanary(toInput(twin, { factLog: grantTo('carol@c.test') })).confirmed,
    true,
  )
})

test('probe-identifier grant: the veto tracks the attested set, never a guess', () => {
  const grant = grantTo('mallory@b.test')
  // Without the attestation the email is an unrelated grantee (no wordlist/shape heuristic).
  const unattested = evaluateFlowCanary({
    ...toInput(twin, { factLog: grant }),
    probeIdentifiers: [],
  })
  assert.equal(unattested.confirmed, true)
  // Blank and non-string attested ids never match an unresolved-looking or blank target.
  const blanks = ['', '   ', 7 as unknown as string]
  const v = evaluateFlowCanary(toInput(twin, { factLog: grantTo(' '), probeIdentifiers: blanks }))
  assert.equal(v.reasonCode, 'intervening_share_grant', 'a blank target is unresolved and vetoes')
  assert.equal(
    evaluateFlowCanary(
      toInput(twin, { factLog: grantTo('carol@c.test'), probeIdentifiers: blanks }),
    ).confirmed,
    true,
  )
})

test('probe-identifier grant: a seed grant resolving to an attested prober id vetoes', () => {
  const facts = toInput(twin)
    .factLog.filter(f => f.exchangeId !== 'grant')
    .map(f => (f.exchangeId === 'seed' ? { ...f, shareGrant: { target: 'Mallory@b.test' } } : f))
  const v = evaluateFlowCanary(toInput(twin, { factLog: facts }))
  assert.equal(v.reasonCode, 'intervening_share_grant')
  assert.equal(v.witnessExchangeId, 'seed')
  const third = facts.map(f =>
    f.exchangeId === 'seed' ? { ...f, shareGrant: { target: 'carol@c.test' } } : f,
  )
  assert.equal(evaluateFlowCanary(toInput(twin, { factLog: third })).confirmed, true)
})

/**
 * c60-8832cfae23 (R3-05 round 2): absent `probeIdentifiers` means the host attested NO prober identifiers, so any
 * owner share grant may name the prober (an unattested email / handle) and fails closed; attested-empty (`[]`) means
 * the host attested zero extra ids, so a third-party grant still confirms.
 */
const { probeIdentifiers: _attested, ...unattestedTwin } = toInput(twin)

test('unattested probeIdentifiers: an owner share grant fails closed at every completion slot', () => {
  assert.equal('probeIdentifiers' in unattestedTwin, false)
  for (const seq of [5, 50, 10_000]) {
    for (const target of ['carol@c.test', 'tenant-c', 'mallory@b.test']) {
      const v = evaluateFlowCanary({ ...unattestedTwin, factLog: grantTo(target, seq) })
      assert.equal(v.confirmed, false, `${target} @${seq}: ${v.reasonCode}`)
      assert.equal(v.reasonCode, 'intervening_share_grant', `${target} @${seq}`)
      assert.equal(v.witnessExchangeId, 'grant')
    }
  }
  // A seed grant resolved to a third party fails closed too: its grantee may be the prober's unattested email.
  const seedGrant = toInput(twin)
    .factLog.filter(f => f.exchangeId !== 'grant')
    .map(f => (f.exchangeId === 'seed' ? { ...f, shareGrant: { target: 'carol@c.test' } } : f))
  const seed = evaluateFlowCanary({ ...unattestedTwin, factLog: seedGrant })
  assert.equal(seed.reasonCode, 'intervening_share_grant')
  assert.equal(seed.witnessExchangeId, 'seed')
  // With no owner share grant at all, the unattested round still confirms (the veto is grant-scoped).
  const noGrant = toInput(twin).factLog.filter(f => f.exchangeId !== 'grant')
  assert.equal(evaluateFlowCanary({ ...unattestedTwin, factLog: noGrant }).confirmed, true)
})

test('attested-empty probeIdentifiers: a third-party grant confirms; a prober / public one vetoes', () => {
  for (const seq of [5, 50, 10_000]) {
    const v = evaluateFlowCanary(
      toInput(twin, { factLog: grantTo('carol@c.test', seq), probeIdentifiers: [] }),
    )
    assert.equal(v.confirmed, true, `third party @${seq}: ${v.reasonCode} (${v.reason})`)
    for (const target of ['tenant-b', 'MALLORY', 'public', null]) {
      const r = evaluateFlowCanary(
        toInput(twin, { factLog: grantTo(target, seq), probeIdentifiers: [] }),
      )
      assert.equal(r.reasonCode, 'intervening_share_grant', `${String(target)} @${seq}`)
    }
  }
})

test('attested probeIdentifiers: a grant whose request or response bytes name the prober vetoes', () => {
  const named = (where: 'requestBytes' | 'responseBytes', value: string) =>
    grantTo('carol@c.test').map(f => (f.exchangeId === 'grant' ? { ...f, [where]: value } : f))
  for (const [where, value] of [
    ['requestBytes', '{"grantees":["carol@c.test","Mallory@B.test"]}'],
    ['requestBytes', 'grantee=carol%40c.test&cc=mallory%40b.test'],
    ['responseBytes', '{"shared_with":["carol@c.test","mallory_b"]}'],
  ] as const) {
    const v = evaluateFlowCanary(toInput(twin, { factLog: named(where, value) }))
    assert.equal(v.reasonCode, 'intervening_share_grant', `${where}: ${value}`)
  }
  const third = named('requestBytes', '{"grantees":["carol@c.test","dave@d.test"]}')
  assert.equal(evaluateFlowCanary(toInput(twin, { factLog: third })).confirmed, true)
})

/** Settle one flow-canary round through the live `kovo.prove` projector with host custody `proberIdentity`. */
function proveRound(input: FlowCanaryInput, factLog: HostFactLog | undefined): FlowCanaryVerdict {
  const { probeIdentifiers: _ids, ...rest } = input
  const persona = rest.factLog.find(f => f.exchangeId === rest.probeExchangeId)!.principalId
  const proberIdentity = proberIdentityAttestationOf(factLog, persona)
  const out = MINIMAL_KOVO_SDK.prove(
    idSlotRequest('flow_canary', { ...rest, proberIdentity }, 'factLog'),
  )
  assert.equal(out.kind, 'projected', JSON.stringify(out))
  if (out.kind !== 'projected' || out.result.kind !== 'direct')
    throw new Error('not a direct settlement')
  return out.result.verdict as FlowCanaryVerdict
}

test("live producer: the projector feeds the kernel the probe persona's host-attested identities", () => {
  const thirdParty = toInput(twin, { factLog: grantTo('carol@c.test') })
  const toProber = toInput(twin, { factLog: grantTo('Mallory@B.test') })
  // Host custody: the run fact log's identity port attests the probe persona's login email.
  const bound = new HostFactLog({})
  assert.equal(bindProberIdentityPort(bound, new Map([['mallory', [' mallory@b.test ']]])), true)
  assert.equal(proveRound(thirdParty, bound).confirmed, true)
  const vetoed = proveRound(toProber, bound)
  assert.equal(vetoed.reasonCode, 'intervening_share_grant')
  assert.deepEqual(vetoed, evaluateFlowCanary(toProber), 'projector parity with the attested input')
  // Unbound port / another persona's identities: unattested, so every owner share grant fails closed.
  const other = new HostFactLog({})
  bindProberIdentityPort(other, new Map([['alice', ['alice@a.test']]]))
  for (const log of [undefined, new HostFactLog({}), other]) {
    const v = proveRound(thirdParty, log)
    assert.equal(v.reasonCode, 'intervening_share_grant', 'unattested prober identity fails closed')
  }
})

const KIS_CANARY = 'Qx7Zk2Vb9Wm4Np8Rt3Ys'
function kisSnapshot(probeIdentifiers: readonly string[] | undefined): KernelInputSnapshotV1 {
  const fact = (f: Omit<KisFact, 'origin' | 'requestHeaders'>): KisFact => ({
    origin: FLOW_ORIGIN,
    requestHeaders: { accept: 'application/json' },
    ...f,
  })
  const victim = { actorPersona: 'alice', actorTenant: 'org-a' } as const
  const read = { method: 'GET', path: '/api/notes/n1', requestBody: '' } as const
  const facts: KisFact[] = [
    fact({
      exchangeId: 'seed',
      seq: 2,
      method: 'POST',
      path: '/api/notes',
      status: 201,
      ...victim,
      requestBody: `{"body":"${KIS_CANARY}"}`,
      responseBody: '{"id":"n1"}',
    }),
    fact({
      exchangeId: 'probe',
      seq: 3,
      ...read,
      status: 200,
      actorPersona: 'mallory',
      actorTenant: 'org-b',
      responseBody: `{"id":"n1","body":"${KIS_CANARY}"}`,
    }),
    fact({
      exchangeId: 'anon',
      seq: 4,
      ...read,
      status: 401,
      actorPersona: 'anon',
      actorTenant: null,
      isAnonymous: true,
      responseBody: '{"error":"authentication_required"}',
    }),
    fact({
      exchangeId: 'grant',
      seq: 5,
      method: 'POST',
      path: '/api/notes/n1/shares',
      status: 201,
      ...victim,
      requestBody: '{"grantee":"carol@c.test"}',
      responseBody: '{"ok":true}',
      shareGrant: { target: 'carol@c.test' },
    }),
  ]
  return {
    schemaVersion: 1,
    oracle: 'flow_canary',
    opId: 'GET /api/notes/:id',
    outcome: 'rejected',
    reasonCode: null,
    failedStage: null,
    facts,
    personas: [
      { handle: 'alice', tenantRef: 'org-a', role: 'owner' },
      { handle: 'mallory', tenantRef: 'org-b', role: 'owner' },
      { handle: 'anon', tenantRef: null, role: null },
    ],
    canaries: [
      {
        value: KIS_CANARY,
        purpose: 'tenancy_seed',
        ownerPersona: 'alice',
        ownerTenant: 'org-a',
        mintedInExchangeId: null,
        mintedSeq: 1,
      },
    ],
    policyPremise: null,
    claims: {
      probe: 'probe',
      anchor: 'seed',
      anonControls: ['anon'],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
      victimCanary: KIS_CANARY,
      ...(probeIdentifiers !== undefined ? { probeIdentifiers } : {}),
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: '' },
  }
}

test('KIS round-trip: absent vs attested-empty probeIdentifiers survive persistence and replay distinctly', () => {
  const replayed = (ids: readonly string[] | undefined): FlowCanaryInput => {
    const read = readKernelInputSnapshot(JSON.stringify(kisSnapshot(ids)), KIS_INLINE_ONLY)
    assert.ok(read.ok, read.ok ? '' : read.reason)
    return hydrateFlowCanaryInput(read.snapshot)
  }
  const absent = replayed(undefined)
  assert.equal('probeIdentifiers' in absent, false)
  assert.equal(evaluateFlowCanary(absent).reasonCode, 'intervening_share_grant')
  const empty = replayed([])
  assert.deepEqual(empty.probeIdentifiers, [])
  const v = evaluateFlowCanary(empty)
  assert.equal(v.confirmed, true, `${v.reasonCode} (${v.reason})`)
  const named = replayed(['carol@c.test'])
  assert.deepEqual(named.probeIdentifiers, ['carol@c.test'])
  assert.equal(evaluateFlowCanary(named).reasonCode, 'intervening_share_grant')
})

test('unattested probe-id corpus case: rejecting FP pins veto; the attested-empty TP twin confirms', () => {
  const R2_ID = 'r305-bh-fe39-flow-canary-unattested-probe-id-fp'
  const r2 = JSON.parse(
    readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${R2_ID}.json`), 'utf8'),
  ) as Omit<CaseDoc, 'flowCanaryPins'> & {
    readonly flowCanaryPins: readonly (Omit<Pin, 'input'> & {
      readonly input: Omit<Pin['input'], 'probeIdentifiers'> & {
        readonly probeIdentifiers: readonly string[] | null
      }
    })[]
  }
  assert.equal(r2.id, R2_ID)
  assert.equal(r2.side, 'fp')
  assert.equal(r2.expected.confirmed, false)
  assert.ok(r2.covers.files.includes(ORACLE))
  assert.ok(r2.flowCanaryPins.some(p => p.side === 'tp'))
  assert.ok(r2.flowCanaryPins.filter(p => p.side === 'fp').length >= 3)
  const kernel = createKernel()
  for (const p of r2.flowCanaryPins) {
    // `null` is the JSON form of an absent (unattested) `probeIdentifiers`.
    const { probeIdentifiers, ...rest } = p.input
    const input = toInput({ ...p, input: { ...rest, probeIdentifiers: [] } })
    const { probeIdentifiers: _none, ...unattested } = input
    const kin = probeIdentifiers === null ? unattested : { ...input, probeIdentifiers }
    const v = evaluateFlowCanary(kin)
    assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
    assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    assert.deepEqual(kernel.evaluateFlowCanary(kin), v, `${p.id}: facade parity`)
  }
})
