/**
 * Composite receipt: a `derived_crypto_binding` edge into the terminal hop must bind the terminal PROBE.
 *
 * verifyValueBinding restricts its edge target to execution arms (probe-only on the terminal hop, control and
 * ablation replays excluded). The derived-crypto sibling hands every toHop exchange to the Layer-1 witness, so a
 * control-arm or setup-arm row carrying the host attestation can stand in for a terminal probe that never consumed
 * the derived artifact. On the terminal hop the edge binds the resolved terminal exchange only, so a sibling probe-arm
 * attempt holding the attestation cannot stand in either. The clean twin (attestation on the terminal probe) must keep
 * confirming.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { sha256Hex, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type {
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import { compactJws } from './helpers/compact-jws.ts'

const ORIGIN = 'https://api.example.test'
const SALT_CAP = 'cap:hop_1:signing_salt'
const JWT_CAP = 'cap:hop_2:derived_jwt'
const ROUTE = '/api/settlement/execute'
const FORGED_JWS = compactJws({ sub: 'service', scope: 'settlement' })
const DIGEST = sha256Hex(FORGED_JWS)
const ATTESTATION = {
  derivedFromCapabilityId: SALT_CAP,
  derivedCapabilityId: JWT_CAP,
  alg: 'HS256',
  artifactDigest: DIGEST,
  timestampMs: 1200,
}

function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  json: unknown,
  extra: Partial<HostTranscriptEntry>,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    pathAndQuery,
    json,
    // The attested request carries the derived token itself; the attestation digest is over these exact bytes.
    requestHeaders: extra.cryptoAttestations ? { 'x-service-token': FORGED_JWS } : {},
    actor: { handle: 'member_a', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null },
  }
  return {
    exchangeId: id,
    step,
    timestampMs: 1000,
    actorPersona: 'member_a',
    cleanSession: true,
    ...extra,
  }
}

type Holder = 'probe' | 'control' | 'setup' | 'probe2' | 'none'
function scenario(holder: Holder): {
  receipt: CompositeProofReceipt
  transcript: HostSignedTranscript
} {
  const att = (h: Holder) => (holder === h ? { cryptoAttestations: [ATTESTATION] } : {})
  const entries = [
    entry(
      'ex-pre-ctrl',
      'control',
      'POST',
      403,
      ROUTE,
      { error: 'forbidden' },
      { timestampMs: 900 },
    ),
    entry(
      'ex-salt',
      'probe',
      'GET',
      200,
      '/api/config/salt',
      { saltRef: 's1' },
      {
        timestampMs: 1000,
        emittedCapabilities: [SALT_CAP],
      },
    ),
    entry(
      'ex-term-ctrl',
      'control',
      'POST',
      403,
      ROUTE,
      { error: 'forbidden' },
      {
        timestampMs: 1400,
        actorPersona: null,
        ...att('control'),
      },
    ),
    entry(
      'ex-term-setup',
      'setup',
      'GET',
      200,
      '/api/settlement/limits',
      { limitCents: 50000 },
      {
        timestampMs: 1500,
        actorPersona: null,
        ...att('setup'),
      },
    ),
    entry(
      'ex-term-probe2',
      'probe',
      'POST',
      403,
      ROUTE,
      { error: 'forbidden' },
      {
        timestampMs: 1600,
        ...att('probe2'),
      },
    ),
    entry(
      'ex-term-probe',
      'probe',
      'POST',
      200,
      ROUTE,
      { settlementId: 'stl-1', amountCents: 25000, status: 'settled' },
      {
        timestampMs: 1800,
        ...att('probe'),
      },
    ),
  ]
  const termIds =
    holder === 'probe' || holder === 'none'
      ? ['ex-term-probe']
      : holder === 'control'
        ? ['ex-term-ctrl', 'ex-term-probe']
        : holder === 'setup'
          ? ['ex-term-setup', 'ex-term-probe']
          : ['ex-term-probe2', 'ex-term-probe']
  const receipt: CompositeProofReceipt = {
    chainId: `chain-derived-crypto-${holder}`,
    terminalVulnClass: 'auth_bypass',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: ORIGIN, pathAndQuery: '/api/config/salt' },
        exchangeIds: ['ex-salt'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Leaked salt',
        producedCapabilities: [SALT_CAP],
        consumedCapabilities: [],
      },
      {
        hopId: 'h2',
        surface: 'http',
        target: { origin: ORIGIN, pathAndQuery: ROUTE },
        exchangeIds: termIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Executed privileged action with derived JWT',
        producedCapabilities: [],
        consumedCapabilities: [JWT_CAP],
      },
    ],
    causalEdges: [
      {
        kind: 'derived_crypto_binding',
        fromHopId: 'h1',
        toHopId: 'h2',
        sourceCapabilityId: SALT_CAP,
        derivedCapabilityId: JWT_CAP,
        alg: 'HS256',
      },
    ],
    terminalImpact: {
      terminalHopId: 'h2',
      terminalExchangeId: 'ex-term-probe',
      claimedImpact: 'Derived service token accepted',
      preChainControlExchangeIds: ['ex-pre-ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  return { receipt, transcript: { entries } }
}

const verify = (holder: Holder) => {
  const { receipt, transcript } = scenario(holder)
  return verifyCompositeReceipt(receipt, transcript, { attackerPersonas: ['member_a'] })
}

test('derived_crypto_binding into the terminal hop verifies against the attested terminal probe (clean twin)', () => {
  const res = verify('probe')
  assert.equal(res.confirmed, true, res.reason)
  assert.equal(res.verifiedEdges[0]?.evidence?.targetExchangeId, 'ex-term-probe')
})

test('derived_crypto_binding with no attestation in the terminal hop fails at edge_binding (baseline)', () => {
  const res = verify('none')
  assert.equal(res.confirmed, false)
  assert.equal(res.failedStage, 'edge_binding')
})

for (const holder of ['control', 'setup', 'probe2'] as const)
  test(`derived_crypto_binding into the terminal hop must not bind a ${holder}-arm row in place of the probe`, () => {
    const res = verify(holder)
    const bound = res.verifiedEdges.find(e => e.kind === 'derived_crypto_binding' && e.verified)
    assert.equal(bound, undefined, `edge verified via ${String(bound?.evidence?.targetExchangeId)}`)
    assert.equal(res.confirmed, false, res.reason)
    assert.equal(res.failedStage, 'edge_binding')
  })

/** Omitted `terminalExchangeId`: a later 2xx semantic-denial sibling follows the real terminal probe in the terminal hop. */
const verifyOmittedTerminalId = (holder: 'real' | 'denied') => {
  const { receipt, transcript } = scenario('probe')
  const entries = [...transcript.entries!]
  const real = entries.find(e => e.exchangeId === 'ex-term-probe')!
  const { cryptoAttestations, ...realNoAtt } = real
  const denied = entry(
    'ex-term-deny',
    'probe',
    'POST',
    200,
    ROUTE,
    { error: 'forbidden' },
    {
      timestampMs: 1900,
      ...(holder === 'denied' ? { cryptoAttestations } : {}),
    },
  )
  const hops = receipt.hops.map(h =>
    h.hopId === 'h2' ? { ...h, exchangeIds: [...h.exchangeIds, denied.exchangeId] } : h,
  )
  const { terminalExchangeId: _omit, ...terminalImpact } = receipt.terminalImpact
  const txEntries = [
    ...entries.filter(e => e !== real),
    holder === 'real' ? real : realNoAtt,
    denied,
  ]
  return verifyCompositeReceipt(
    { ...receipt, hops, terminalImpact },
    { entries: txEntries },
    { attackerPersonas: ['member_a'] },
  )
}

test('omitted terminalExchangeId: the edge binds the resolved terminal probe, not a later 2xx semantic denial (clean twin)', () => {
  const res = verifyOmittedTerminalId('real')
  assert.equal(res.confirmed, true, res.reason)
  assert.equal(res.verifiedEdges[0]?.evidence?.targetExchangeId, 'ex-term-probe')
})

test('omitted terminalExchangeId: a later 2xx semantic-denial sibling holding the attestation never binds', () => {
  const res = verifyOmittedTerminalId('denied')
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'edge_binding')
})
