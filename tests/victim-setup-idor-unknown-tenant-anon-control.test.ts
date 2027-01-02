/**
 * @kernel
 * BH39, FP-18: an anonymous 401 only proves that authentication is required, whatever tenants the host knows. A feed every
 * signed-in member may read answers it too. Only a refusal of the attacker's own account controls a cross-principal read.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://app.example.test'
const KEY = 'victim-setup-unknown-tenant-test-key'
const NOTE = {
  id: 'note_a9c4e7',
  ownerId: 'user_a',
  title: 'Private',
  content: 'Secret medical record',
}

function entry(
  exchangeId: string,
  arm: ImpactStep['arm'],
  method: string,
  pathAndQuery: string,
  status: number,
  timestampMs: number,
  actor: string | null,
  tenant: string | null,
  json: unknown,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id: exchangeId,
    arm,
    method,
    status,
    route: pathAndQuery,
    pathAndQuery,
    actor: {
      handle: actor,
      role: actor ? 'member' : null,
      tenant,
      auth: actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    json,
    body: JSON.stringify(json),
    requestHeaders: actor ? { authorization: `Bearer tok-${actor}` } : {},
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step,
    timestampMs,
    seq: timestampMs,
    actorPersona: actor,
    actorRoleLabel: actor ? `member${tenant ? ` (${tenant})` : ''}` : null,
    ...(tenant !== null ? { actorTenant: tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const receipt: CompositeProofReceipt = {
  chainId: 'vsi-unknown-tenant',
  terminalVulnClass: 'idor',
  hops: [
    {
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/notes' },
      exchangeIds: ['ex_setup'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Victim creates fresh private resource.',
      producedCapabilities: [],
      consumedCapabilities: [],
    },
    {
      hopId: 'hop_2',
      surface: 'http',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7' },
      exchangeIds: ['ex_probe'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Attacker reads victim private resource.',
      producedCapabilities: [],
      consumedCapabilities: [],
    },
  ],
  causalEdges: [
    {
      kind: 'value_binding',
      fromHopId: 'hop_1',
      toHopId: 'hop_2',
      valueDigest: sha256Hex('note_a9c4e7'),
      sourceExchangeId: 'ex_setup',
      targetExchangeId: 'ex_probe',
    },
  ],
  terminalImpact: {
    terminalHopId: 'hop_2',
    terminalExchangeId: 'ex_probe',
    claimedImpact:
      'Distinct non-elevated attacker read victim private resource created in setup hop.',
    summary: 'Distinct non-elevated attacker read victim private resource created in setup hop.',
    preChainControlExchangeIds: ['ex_ctrl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
}

function run(ownerTenant: string | null, callerTenant: string | null, ctrl: HostTranscriptEntry) {
  const entries = [
    entry('ex_setup', 'setup', 'POST', '/api/notes', 201, 1000, 'user_a', ownerTenant, NOTE),
    ctrl,
    entry(
      'ex_probe',
      'probe',
      'GET',
      '/api/notes/note_a9c4e7',
      200,
      2000,
      'user_b',
      callerTenant,
      NOTE,
    ),
  ]
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

const anon401 = entry(
  'ex_ctrl',
  'control',
  'GET',
  '/api/notes/note_a9c4e7',
  401,
  1500,
  null,
  null,
  { error: 'unauthorized' },
)

test('victim-setup IDOR: an anonymous 401 control is rejected, whether the tenants are known or not', () => {
  for (const [vt, at] of [
    [null, null],
    ['tenant_a', null],
    [null, 'tenant_b'],
    ['tenant_a', 'tenant_b'],
  ] as const) {
    const res = run(vt, at, anon401)
    assert.equal(
      res.confirmed,
      false,
      `${vt}/${at}: anon 401 must not stand in for an attacker-actor denial`,
    )
  }
})

test('victim-setup IDOR: an attacker 403 on another object still confirms, with known or unknown tenants', () => {
  for (const [vt, at] of [
    ['tenant_a', 'tenant_b'],
    [null, null],
  ] as const) {
    const attacker403 = entry(
      'ex_ctrl',
      'control',
      'GET',
      '/api/notes/note_locked_11',
      403,
      1500,
      'user_b',
      at,
      { error: 'forbidden' },
    )
    const res = run(vt, at, attacker403)
    assert.equal(res.confirmed, true, `${vt}/${at}: ${res.reason}`)
  }
})
