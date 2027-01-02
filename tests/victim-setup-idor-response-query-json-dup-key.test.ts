/**
 * @kernel
 * pmr-a3ca59f3b06e: `jsonText` (`support/response-json.ts`) refuses a repeated-key JSON container through the sealed
 * codec, so a query parameter carrying one decodes to `undefined`. A lenient server still reads its last-wins members,
 * so the request-value walk (`requestValueSink.addParams`) must report the walk exhausted, never a complete walk of
 * the raw parameter text alone: otherwise values the attacker already SENT count as victim-unique served data.
 * Corpus pin: tests/parity/corpus/r305-vsi-prior-query-json-dup-key-sent-a3ca59f3b06e-fp.json.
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
const KEY = 'victim-setup-idor-query-json-dup-key-test-key'
const CAP = 'cap:hop_1:note_9f4c2a'
const NOTE = 'note_9f4c2a'
const SECRET = { title: 'Private diary', content: 'Confidential personal medical notes for user_a' }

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
    requestJson?: unknown
    emits?: boolean
    consumes?: boolean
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
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    requestHeaders: o.actor ? { authorization: `Bearer tok-${o.actor}` } : {},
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

const filterQuery = (filter: string): string => `filter=${encodeURIComponent(filter)}`
/** Last-wins members carry the victim's values; the codec refuses the container (repeated key). */
const DUP_KEY_FILTER = `{"title":"x","title":"${SECRET.title}","content":"x","content":"${SECRET.content}"}`
const READABLE_SENT_FILTER = JSON.stringify(SECRET)
const READABLE_FOREIGN_FILTER = JSON.stringify({ title: 'x', content: 'y' })

/** user_a creates a note; user_b reads it while user_b's own control is denied. `prior` = user_b's earlier search query. */
function run(o: { priorQuery?: string; termQuery?: string }) {
  const termPq = `/api/notes/${NOTE}${o.termQuery ? `?${o.termQuery}` : ''}`
  const entries: HostTranscriptEntry[] = [
    ex('ex_setup', {
      arm: 'setup',
      method: 'POST',
      pq: '/api/notes',
      status: 201,
      ts: 1000,
      actor: 'user_a',
      emits: true,
      requestJson: SECRET,
      json: { id: NOTE, ...SECRET },
    }),
    ...(o.priorQuery
      ? [
          ex('ex_prior', {
            arm: 'control',
            method: 'GET',
            pq: `/api/notes/search?${o.priorQuery}`,
            status: 200,
            ts: 1200,
            actor: 'user_b',
            json: { count: 0, items: [] },
          }),
        ]
      : []),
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
      json: { id: NOTE, ...SECRET },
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
    chainId: 'victim-setup-idor-query-json-dup-key',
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

test('noisy-TP twins: a readable JSON query parameter carrying foreign values still confirms', () => {
  for (const q of [undefined, filterQuery(READABLE_FOREIGN_FILTER)]) {
    const prior = run(q === undefined ? {} : { priorQuery: q })
    assert.equal(prior.confirmed, true, prior.reason)
  }
  const term = run({ termQuery: filterQuery(READABLE_FOREIGN_FILTER) })
  assert.equal(term.confirmed, true, term.reason)
})

test('a readable JSON query parameter that sent the victim values is not victim-unique data', () => {
  const r = run({ priorQuery: filterQuery(READABLE_SENT_FILTER) })
  assert.equal(r.confirmed, false, r.reason)
})

test('pmr-a3ca59f3b06e: a prior repeated-key JSON query parameter leaves the sent-value walk unproven', () => {
  const r = run({ priorQuery: filterQuery(DUP_KEY_FILTER) })
  assert.equal(r.confirmed, false, r.reason)
})

test('pmr-a3ca59f3b06e: a repeated-key JSON query parameter on the terminal request fails closed', () => {
  const r = run({ termQuery: filterQuery(DUP_KEY_FILTER) })
  assert.equal(r.confirmed, false, r.reason)
})
