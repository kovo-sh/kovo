// BH93: victim-setup read proof must come from a fully decoded JSON body (see plans/BH93-*.md).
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
const KEY = 'bh93-victim-read-lossy-decode-key'
const VID = 'note_a9c4e7'
const PROSE = 'Terms agreed with the northern office'
/** What principal_a sends: short words, and the prose that alone proves a read. */
const SENT = { title: 'Q3 plan', priority: 'high', type: 'note', content: PROSE }

function entry(
  id: string,
  o: {
    arm: ImpactStep['arm']
    method: string
    path: string
    status: number
    ts: number
    actor: string | null
    json?: unknown
    body?: string
    requestJson?: unknown
    contentType?: string
  },
): HostTranscriptEntry {
  const tenant = o.actor ? 'ws_shared' : null
  const step: ImpactStep = {
    id,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.path.split('?')[0]!,
    pathAndQuery: o.path,
    actor: {
      handle: o.actor,
      role: o.actor ? 'member' : null,
      tenant,
      auth: o.actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(o.json !== undefined ? { json: o.json } : {}),
    ...(o.json !== undefined && o.body === undefined ? { body: JSON.stringify(o.json) } : {}),
    ...(o.body !== undefined ? { body: o.body } : {}),
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    requestHeaders: o.actor ? { authorization: `Bearer tok-${o.actor}` } : {},
    responseHeaders: { 'content-type': o.contentType ?? 'application/json' },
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

function receipt(): CompositeProofReceipt {
  const hop = (hopId: string, method: string, path: string, ex: string) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery: path },
    exchangeIds: [ex],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'hop',
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  return {
    chainId: 'bh93-chain',
    terminalVulnClass: 'idor',
    hops: [
      hop('hop_1', 'POST', '/notes', 'ex_setup'),
      hop('hop_2', 'GET', `/notes/${VID}`, 'ex_probe'),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex(VID),
        sourceExchangeId: 'ex_setup',
        targetExchangeId: 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex_probe',
      claimedImpact: 'Attacker read victim resource.',
      summary: 'Attacker read victim resource.',
      preChainControlExchangeIds: ['ex_ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
}

function run(
  probe: Partial<Parameters<typeof entry>[1]>,
  prior?: HostTranscriptEntry,
  htmlCtrl = false,
  sent: object = SENT,
) {
  const setup = entry('ex_setup', {
    arm: 'setup',
    method: 'POST',
    path: '/notes',
    status: 201,
    ts: 1000,
    actor: 'user_a',
    requestJson: sent,
    json: { id: VID, ...sent },
  })
  const ctrl = entry('ex_ctrl', {
    arm: 'control',
    method: 'GET',
    path: '/notes/note_private_77',
    status: 403,
    ts: 1500,
    actor: 'user_b',
    ...(htmlCtrl
      ? {
          contentType: 'text/html',
          body: '<html><body><h1>403</h1><p>You do not have access to this note.</p></body></html>',
        }
      : { json: { error: 'forbidden' } }),
  })
  const term = entry('ex_probe', {
    arm: 'probe',
    method: 'GET',
    path: `/notes/${VID}`,
    status: 200,
    ts: 2000,
    actor: 'user_b',
    ...probe,
  })
  const entries = [...(prior ? [prior] : []), setup, ctrl, term]
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt(), transcript, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

const HTML_NOTE =
  `<!doctype html><html><body><nav><a href="/notes">Notes</a></nav><main class="highlight">` +
  `<h1>Q3 plan</h1><p>${PROSE}</p></main></body></html>`

test('BH93 defense in depth: HTML terminal after an HTML listing rejects (spa_html guard also vetoes it on main)', () => {
  const listing = entry('ex_list', {
    arm: 'control',
    method: 'GET',
    path: '/notes',
    status: 200,
    ts: 900,
    actor: 'user_b',
    contentType: 'text/html',
    body: `<!doctype html><html><body><ul><li>Q3 plan</li><li>${PROSE}</li></ul></body></html>`,
  })
  const res = run({ body: HTML_NOTE, contentType: 'text/html' }, listing, true)
  assert.equal(res.confirmed, false, res.reason)
})

test('BH93: an undecodable terminal body is missing evidence, not a substring match', () => {
  for (const body of [
    HTML_NOTE,
    `{"title":"Q3 plan","content":"${PROSE}","priority":"high"`,
    `title=Q3 plan; content=${PROSE}; priority=high`,
  ]) {
    const html = body === HTML_NOTE
    const res = run(
      {
        body,
        contentType: html ? 'text/html' : body.startsWith('{') ? 'application/json' : 'text/plain',
      },
      undefined,
      html,
    )
    assert.equal(res.confirmed, false, `${body.slice(0, 12)}: ${res.reason}`)
  }
})

test('BH93: a victim value already served in a non-JSON prior attacker read is not victim-unique', () => {
  const page = entry('ex_list', {
    arm: 'control',
    method: 'GET',
    path: '/dashboard',
    status: 200,
    ts: 900,
    actor: 'user_b',
    contentType: 'text/html',
    body: `<html><body><li>Q3 plan</li><li>high</li><li>note</li><li>${PROSE}</li></body></html>`,
  })
  const res = run({ json: { id: VID, ...SENT } }, page)
  assert.equal(res.confirmed, false, res.reason)
})

test('BH93 clean twin: a decoded JSON read serving the victim object still confirms (with an unrelated HTML prior read)', () => {
  const unrelated = entry('ex_home', {
    arm: 'control',
    method: 'GET',
    path: '/',
    status: 200,
    ts: 900,
    actor: 'user_b',
    contentType: 'text/html',
    body: '<html><body><h1>Welcome</h1></body></html>',
  })
  const json = { id: VID, ...SENT }
  for (const prior of [undefined, unrelated]) {
    const res = run({ json }, prior)
    assert.equal(res.confirmed, true, res.reason)
    assert.match(res.reason, /victim_setup_idor_read_verified|confirmed/)
  }
  const fromBody = run({ body: JSON.stringify(json) })
  assert.equal(fromBody.confirmed, true, fromBody.reason)
})

test('BH93: short words alone prove no read, even in the whole decoded record', () => {
  const { content: _prose, ...words } = SENT
  const res = run({ json: { id: VID, ...words } }, undefined, false, words)
  assert.equal(res.confirmed, false)
  assert.match(res.reason, /owner_planted_content_not_served/)
})
