/**
 * @kernel
 * P1 candidate 10 (over-veto proof): pmr-a3ca59f3b06e exhausts the prober request-value walk on any query / form value
 * that opens with `[` or `{` but is not valid JSON, so ordinary prose such as `[Draft] Private diary` on a
 * form-encoded create exhausts the setup walk; the percent-encoded raw body then fails the opaque-text scan and a
 * digest-bound (`valueDigest`) victim-setup IDOR is skipped. 35bb9e7034 pinned only a capability edge.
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
const KEY = 'victim-setup-idor-bracket-prose-digest-test-key'
const NOTE = 'note_9f4c2a'

function ex(
  id: string,
  o: {
    arm: ImpactStep['arm']
    method: string
    pq: string
    status: number
    ts: number
    actor: string | null
    json: unknown
    requestBody?: string
  },
): HostTranscriptEntry {
  const tenant = o.actor === 'user_a' ? 'tenant_a' : o.actor === 'user_b' ? 'tenant_b' : null
  const step: ImpactStep = {
    id,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.pq.split('?')[0]!,
    pathAndQuery: o.pq,
    actor: {
      handle: o.actor,
      role: o.actor ? 'member' : null,
      tenant,
      auth: o.actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    json: o.json,
    body: JSON.stringify(o.json),
    ...(o.requestBody !== undefined ? { requestBody: o.requestBody } : {}),
    requestHeaders: {
      ...(o.actor ? { authorization: `Bearer tok-${o.actor}` } : {}),
      ...(o.requestBody !== undefined
        ? { 'content-type': 'application/x-www-form-urlencoded' }
        : {}),
    },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    step,
    timestampMs: o.ts,
    seq: o.ts,
    actorPersona: o.actor,
    actorRoleLabel: o.actor ? `member (${tenant})` : null,
    ...(tenant ? { actorTenant: tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

/** user_a creates a note with a wire form body; user_b's terminal read returns `probeJson`; user_b is refused another note (FP-18). */
function run(setupBody: string, probeJson: unknown, probeStatus = 200) {
  const termPq = `/api/notes/${NOTE}`
  const entries: HostTranscriptEntry[] = [
    ex('ex_setup', {
      arm: 'setup',
      method: 'POST',
      pq: '/api/notes',
      status: 201,
      ts: 1000,
      actor: 'user_a',
      requestBody: setupBody,
      json: { id: NOTE },
    }),
    ex('ex_ctrl', {
      arm: 'control',
      method: 'GET',
      pq: '/api/notes/note_9f4c2b',
      status: 403,
      ts: 1500,
      actor: 'user_b',
      json: { error: 'forbidden' },
    }),
    ex('ex_probe', {
      arm: 'probe',
      method: 'GET',
      pq: termPq,
      status: probeStatus,
      ts: 2000,
      actor: 'user_b',
      json: probeJson,
    }),
  ]
  const claim =
    'Distinct non-elevated attacker read the victim private note created in the setup hop.'
  const hop = (hopId: string, method: string, pq: string, ids: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery: pq },
    exchangeIds: ids,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: claim,
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'victim-setup-idor-bracket-prose-digest',
    terminalVulnClass: 'idor',
    hops: [
      hop('hop_1', 'POST', '/api/notes', ['ex_setup']),
      hop('hop_2', 'GET', termPq, ['ex_probe']),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex(NOTE),
        sourceExchangeId: 'ex_setup',
        targetExchangeId: 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex_probe',
      claimedImpact: claim,
      summary: claim,
      preChainControlExchangeIds: ['ex_ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

const TITLE = '[Draft] Private diary'
const CONTENT = 'Confidential personal medical notes'
const form = (title: string): string =>
  `title=${encodeURIComponent(title)}&content=${encodeURIComponent(CONTENT)}`
const LEAK = { id: NOTE, title: TITLE, content: CONTENT }

test('control: a plain form setup with a digest-bound id served cross-tenant confirms', () => {
  const r = run(form('Private diary'), { id: NOTE, title: 'Private diary', content: CONTENT })
  assert.equal(r.confirmed, true, r.reason)
})

test('TP twin: a bracket-prefixed prose title on the form setup never vetoes a digest-bound read', () => {
  const r = run(form(TITLE), LEAK)
  assert.equal(r.confirmed, true, r.reason)
})

test('clean twin: the app denies the cross-tenant read (403)', () => {
  const r = run(form(TITLE), { error: 'forbidden' }, 403)
  assert.equal(r.confirmed, false, r.reason)
})

test('clean twin: the bound id rides inside a repeated-key JSON form member (pre-existing, unproven fresh)', () => {
  const r = run(form(`{"ref":"x","ref":"${NOTE}"}`), LEAK)
  assert.equal(r.confirmed, false, r.reason)
})

test('clean twin: a truncated JSON array form member carrying the bound id stays unproven fresh', () => {
  const r = run(form(`["x","${NOTE}"`), LEAK)
  assert.equal(r.confirmed, false, r.reason)
})

test('clean twin: a JSON5 single-quoted array form member carrying the bound id stays unproven fresh', () => {
  const r = run(form(`['x','${NOTE}']`), LEAK)
  assert.equal(r.confirmed, false, r.reason)
})

test('clean twin: a brace-led refused member never reads as prose (JSON5 bare keys)', () => {
  const r = run(form(`{ref: '${NOTE}'}`), LEAK)
  assert.equal(r.confirmed, false, r.reason)
})
