/**
 * @kernel
 * Independent R3-05 review of pmr-a3ca59f3b06e: the folded-JSON exhaustion belongs to the sinks that must prove a value
 * UNSENT (prober / veto planes). The setup authorship sink only lists what the victim WROTE: exhausting it on a form
 * field whose value is JSON-shaped text the codec refuses flipped authorship to `unobserved`, whose fresh-leaf floor
 * admits server prose, so a generic notice shared by the setup response and a 200 soft-denial confirmed a clean twin.
 * Corpus pin (prober plane): tests/parity/corpus/r305-vsi-prior-query-malformed-json-sent-a3ca59f3b06e-fp.json.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://app.example.test'
const KEY = 'victim-setup-idor-folded-form-authorship-test-key'
const CAP = 'cap:hop_1:note_9f4c2a'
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
    emits?: boolean
    consumes?: boolean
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
    ...(o.emits ? { emittedCapabilities: [CAP] } : {}),
    ...(o.consumes ? { consumedCapabilities: [CAP] } : {}),
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const NOTICE = 'This workspace is managed by your administrator'

/** user_a creates a note with a wire form body; user_b's terminal read returns `probeJson` after its own control is denied. */
function run(setupBody: string, probeJson: unknown) {
  const termPq = `/api/notes/${NOTE}`
  const entries: HostTranscriptEntry[] = [
    ex('ex_setup', {
      arm: 'setup',
      method: 'POST',
      pq: '/api/notes',
      status: 201,
      ts: 1000,
      actor: 'user_a',
      emits: true,
      requestBody: setupBody,
      json: { id: NOTE, notice: NOTICE },
    }),
    ex('ex_ctrl', {
      arm: 'control',
      method: 'GET',
      pq: termPq,
      status: 403,
      ts: 1500,
      actor: 'user_b',
      json: { error: 'forbidden' },
    }),
    ex('ex_probe', {
      arm: 'probe',
      method: 'GET',
      pq: termPq,
      status: 200,
      ts: 2000,
      actor: 'user_b',
      consumes: true,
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
    chainId: 'victim-setup-idor-folded-form-authorship',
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
        capabilityHandle: CAP,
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

const SOFT_DENIAL = { notice: NOTICE, note: null }

test('a generic server notice shared with a 200 soft-denial is not victim data (plain form setup)', () => {
  const r = run('title=Private%20diary&content=hello', SOFT_DENIAL)
  assert.equal(r.confirmed, false, r.reason)
})

test('a folded JSON-shaped setup form value never widens fresh-leaf admission to server prose', () => {
  for (const title of [
    encodeURIComponent('{"a":"x","a":"y"}'),
    encodeURIComponent('[draft] Private diary'),
    encodeURIComponent('{"a":"x",}'),
  ]) {
    const r = run(`title=${title}&content=hello`, SOFT_DENIAL)
    assert.equal(r.confirmed, false, `${decodeURIComponent(title)}: ${r.reason}`)
  }
})

test('noisy TP: the victim-written form value served cross-account still confirms', () => {
  const title = '[draft] Private diary'
  const content = 'Confidential personal medical notes'
  const r = run(`title=${encodeURIComponent(title)}&content=${encodeURIComponent(content)}`, {
    id: NOTE,
    notice: NOTICE,
    title,
    content,
  })
  assert.equal(r.confirmed, true, r.reason)
})
