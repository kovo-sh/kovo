/**
 * @kernel
 * QA recall-d218146650 (over-veto proof): after aa3fda0a53 spared bracket-led prose, a brace-led sparse-fieldset list
 * such as `fields={id,title}` (comma-separated bare identifiers: no `:` member, no quote, no nested container) still
 * read as a refused JSON5 object and exhausted the victim-setup request walk, so a genuine cross-tenant read whose
 * terminal (or form setup) carries the field list was rejected. No JSON / JSON5 reader recovers a member from it; it is
 * an ordinary scalar, exactly like the unbraced `fields=id,title`. Every JSON / JSON5 object form still exhausts.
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
const KEY = 'victim-setup-idor-brace-fieldset-digest-test-key'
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

/** user_a creates a note with a wire form body; user_b's terminal read (plus `termQuery`) returns `probeJson`; user_b is refused another note (FP-18). */
function run(setupBody: string, probeJson: unknown, probeStatus = 200, termQuery = '') {
  const termPq = `/api/notes/${NOTE}${termQuery}`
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
      pq: `/api/notes/note_9f4c2b${termQuery}`,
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
    chainId: 'victim-setup-idor-brace-fieldset-digest',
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

const TITLE = 'Private diary'
const CONTENT = 'Confidential personal medical notes'
const form = (extra: string): string =>
  `title=${encodeURIComponent(TITLE)}&content=${encodeURIComponent(CONTENT)}` +
  (extra ? `&fields=${encodeURIComponent(extra)}` : '')
const q = (v: string): string => `?fields=${encodeURIComponent(v)}`
const LEAK = { id: NOTE, title: TITLE, content: CONTENT }

test('control: a plain form setup and a plain terminal read confirm', () => {
  assert.equal(run(form(''), LEAK).confirmed, true)
})

test('control: the unbraced `fields=id,title` terminal query is an ordinary scalar and confirms', () => {
  const r = run(form(''), LEAK, 200, q('id,title'))
  assert.equal(r.confirmed, true, r.reason)
})

test('TP twin: a brace-led sparse-fieldset terminal query never exhausts the prober walk', () => {
  for (const v of ['{id,title}', '{ id , title , content }', '{title}']) {
    const r = run(form(''), LEAK, 200, q(v))
    assert.equal(r.confirmed, true, `${v}: ${r.reason}`)
  }
})

test('TP twin: a brace-led sparse-fieldset form member on the setup never vetoes a digest-bound read', () => {
  const r = run(form('{id,title}'), LEAK)
  assert.equal(r.confirmed, true, r.reason)
})

test('clean twin: the app denies the cross-tenant read (403)', () => {
  const r = run(form(''), { error: 'forbidden' }, 403, q('{id,title}'))
  assert.equal(r.confirmed, false, r.reason)
})

test('clean twin: a JSON5 bare-key object with `:` members still exhausts (terminal query and setup form)', () => {
  for (const v of ['{id: 1, id: 2}', `{ref: '${NOTE}'}`, `{ref:${NOTE}}`]) {
    assert.equal(run(form(''), LEAK, 200, q(v)).confirmed, false, `terminal ${v}`)
    assert.equal(run(form(v), LEAK).confirmed, false, `setup ${v}`)
  }
})

test('clean twin: repeated-key, truncated and quoted containers still exhaust the terminal walk', () => {
  for (const v of [
    `{"ref":"x","ref":"${NOTE}"}`,
    `["x","${NOTE}"`,
    `['x','${NOTE}']`,
    '{id,title',
    "{'id',title}",
  ])
    assert.equal(run(form(''), LEAK, 200, q(v)).confirmed, false, v)
})

test('clean twin: a brace list that is not flat bare identifiers still exhausts', () => {
  for (const v of [
    '{id,{title}}',
    '{id,[title]}',
    '{id,,title}',
    '{id,id}',
    '{1,2}',
    '{id title}',
    '{}x',
  ])
    assert.equal(run(form(''), LEAK, 200, q(v)).confirmed, false, v)
})

test('clean twin: the bound id riding inside a setup brace field list stays pre-existing (unproven fresh)', () => {
  const r = run(form(`{id,${NOTE}}`), LEAK)
  assert.equal(r.confirmed, false, r.reason)
})
