/**
 * @kernel
 * C60-S6E: `identity-binding.ts` reads bodies and host order through the C60 EvidenceView seal, and the owner-planted core
 * reads request bodies wire-first through one accessor, so a pre-parsed record never stands in for the raw wire text.
 *   - promoted `identity-binding.ts:248`: the code hand-off guard walked the pre-parsed `requestJson`, which folds a
 *     repeated JSON key last-wins; a victim approval naming the attacker-issued code under a repeated key confirmed.
 *   - promoted (:776): the non-credential request walk read the pre-parsed `requestJson` and never
 *     the raw body beside it; an in-window victim share naming the minted id under a repeated key lifted the veto.
 * TP twins stay green.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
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
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  codesUnwalkable,
  evaluateIdentityBindingOracle,
  handedCode,
  type IdentityBindingClaim,
} from '../src/server/kernel/oracles/identity-binding.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const HERE = dirname(fileURLToPath(import.meta.url))
const PIN_ID = 'r305-c60-s6e-identity-dup-key-code-handoff-fp'
const UNDECODABLE_PIN_ID = 'r305-c60-s6e-identity-undecodable-json-code-handoff-fp'
const BOM_RESPONSE_PIN_ID = 'r305-c60-s6e-identity-bom-response-victim-ident-fp'

interface IbCase {
  id: string
  expected: { confirmed: boolean; rejectedBy?: string }
  claim: IdentityBindingClaim
  mintedCanaries: MintedCanaryInput[]
  exchanges: RawFactExchangeInput[]
}
const pinDoc = JSON.parse(
  readFileSync(join(HERE, 'parity', 'corpus', `${PIN_ID}.json`), 'utf8'),
) as {
  id: string
  side: string
  expected: { confirmed: boolean }
  identityBinding: { cases: IbCase[] }
}
const ib = (c: Pick<IbCase, 'claim' | 'mintedCanaries' | 'exchanges'>) =>
  evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mintedCanaries }),
    claim: c.claim,
  })
const caseById = (id: string): IbCase => {
  const c = pinDoc.identityBinding.cases.find(x => x.id === id)
  assert.ok(c, id)
  return c
}

describe('C60-S6E identity_binding: submitted codes are read from the sealed wire (promoted :248)', () => {
  test(`${PIN_ID}: rejecting cases reject with their pinned code, TP twin confirms`, () => {
    assert.equal(pinDoc.id, PIN_ID)
    assert.equal(pinDoc.side, 'fp')
    assert.equal(pinDoc.expected.confirmed, false)
    assert.ok(pinDoc.identityBinding.cases.some(c => c.expected.confirmed))
    for (const c of pinDoc.identityBinding.cases) {
      const res = ib(c)
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })

  test(`${UNDECODABLE_PIN_ID}: an undecodable JSON approval body is unwalkable (R3-05 review), twins keep their verdicts`, () => {
    const doc = JSON.parse(
      readFileSync(join(HERE, 'parity', 'corpus', `${UNDECODABLE_PIN_ID}.json`), 'utf8'),
    ) as typeof pinDoc
    assert.equal(doc.id, UNDECODABLE_PIN_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.identityBinding.cases.some(c => c.expected.confirmed))
    for (const c of doc.identityBinding.cases) {
      const res = ib(c)
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    }
    const approve = (id: string) => {
      const c = doc.identityBinding.cases.find(x => x.id === id)!
      return buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mintedCanaries })
    }
    const g = approve('device-user-code-trailing-comma-host-record')
    assert.equal(codesUnwalkable(g.exchangesById.get('approve')!), true)
    assert.equal(handedCode(g, g.exchangesById.get('approve')!, 'mallory'), true)
  })

  test(`${BOM_RESPONSE_PIN_ID}: an undecodable JSON victim response is unwalkable (R3-05 review 3), twins keep their verdicts`, () => {
    const doc = JSON.parse(
      readFileSync(join(HERE, 'parity', 'corpus', `${BOM_RESPONSE_PIN_ID}.json`), 'utf8'),
    ) as typeof pinDoc
    assert.equal(doc.id, BOM_RESPONSE_PIN_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.identityBinding.cases.some(c => c.expected.confirmed))
    for (const c of doc.identityBinding.cases) {
      const res = ib(c)
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    }
    // A repeated response key folds an identifier leaf too: same host gap.
    const twin = doc.identityBinding.cases.find(
      c => c.id === 'visible-twin-victim-ident-strict-json',
    )!
    const repeated = twin.exchanges.map(e =>
      e.exchangeId === 'profile'
        ? { ...e, responseBody: '{"email":"w0nderland.ops@corp.test","email":"x","name":"W"}' }
        : e,
    )
    assert.equal(ib({ ...twin, exchanges: repeated }).rejectedBy, 'json_walk_budget_exhausted')
  })

  test('a repeated request key leaves the hand-off unwalkable, so the guard vetoes it', () => {
    const c = caseById('device-user-code-under-repeated-json-key')
    const graph = buildEvidenceFactGraph({
      exchanges: c.exchanges,
      mintedCanaries: c.mintedCanaries,
    })
    const approve = graph.exchangesById.get('approve')!
    assert.equal(codesUnwalkable(approve), true)
    assert.equal(handedCode(graph, approve, 'mallory'), true)
    const visible = caseById('visible-twin-device-user-code')
    const vg = buildEvidenceFactGraph({
      exchanges: visible.exchanges,
      mintedCanaries: visible.mintedCanaries,
    })
    assert.equal(codesUnwalkable(vg.exchangesById.get('approve')!), false)
    assert.equal(handedCode(vg, vg.exchangesById.get('approve')!, 'mallory'), true)
  })

  test('a body the view cannot show whole (pre-parsed record only) fails closed as a host gap', () => {
    const tp = pinDoc.identityBinding.cases.find(c => c.expected.confirmed)!
    assert.equal(ib(tp).confirmed, true)
    const lossy = tp.exchanges.map(e => {
      if (e.exchangeId !== 'bind') return e
      const { requestBody: _wire, ...rest } = e
      return rest
    })
    const res = ib({ ...tp, exchanges: lossy })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'json_walk_budget_exhausted', res.reason)
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// victim-setup-idor (promoted :776)
// ---------------------------------------------------------------------------------------------------------------------
const ORIGIN = 'https://app.example.test'
const SIGNING_KEY = 'kernel-c60-s6e-idor-identity-ev-key'
const NOTE = 'note_a9c4e7'

function entry(
  exchangeId: string,
  o: {
    arm: 'setup' | 'control' | 'probe'
    method: string
    pathAndQuery: string
    status: number
    timestampMs: number
    actor: 'user_a' | 'user_b' | null
    json: unknown
    requestJson?: unknown
    requestBody?: string
  },
): HostTranscriptEntry {
  const tenant = o.actor === 'user_a' ? 'tenant_a' : o.actor === 'user_b' ? 'tenant_b' : null
  const step: ImpactStep = {
    id: exchangeId,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.pathAndQuery.split('?')[0]!,
    pathAndQuery: o.pathAndQuery,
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
    ...(o.requestBody !== undefined ? { requestBody: o.requestBody } : {}),
    requestHeaders: o.actor
      ? { authorization: `Bearer tok-${o.actor}`, 'content-type': 'application/json' }
      : {},
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step,
    timestampMs: o.timestampMs,
    seq: o.timestampMs,
    actorPersona: o.actor,
    actorRoleLabel: o.actor ? `member (${tenant})` : null,
    ...(tenant !== null ? { actorTenant: tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const hop = (hopId: string, method: string, pathAndQuery: string, exchangeIds: string[]) => ({
  hopId,
  surface: 'http' as const,
  target: { origin: ORIGIN, method, pathAndQuery },
  exchangeIds,
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta:
    hopId === 'hop_1' ? 'Victim creates a private note.' : 'Attacker reads it across accounts.',
  producedCapabilities: [],
  consumedCapabilities: [],
})
const RECEIPT: CompositeProofReceipt = {
  chainId: 'c60-s6e-vsi-chain',
  terminalVulnClass: 'idor',
  hops: [
    hop('hop_1', 'POST', '/api/notes', ['ex_setup']),
    hop('hop_2', 'GET', `/api/notes/${NOTE}`, ['ex_probe']),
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
    claimedImpact: 'Distinct non-elevated attacker read the victim private note created in setup.',
    summary: 'Distinct non-elevated attacker read the victim private note created in setup.',
    preChainControlExchangeIds: ['ex_ctrl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
}
const NOTE_JSON = {
  id: NOTE,
  ownerId: 'user_a',
  title: 'Private',
  content: 'Secret medical record',
}
const setup = () =>
  entry('ex_setup', {
    arm: 'setup',
    method: 'POST',
    pathAndQuery: '/api/notes',
    status: 201,
    timestampMs: 1000,
    actor: 'user_a',
    requestJson: { title: 'Private', content: 'Secret medical record' },
    requestBody: '{"title":"Private","content":"Secret medical record"}',
    json: NOTE_JSON,
  })
/** The prober is refused another note: an anonymous refusal says nothing of them (FP-18). */
const ctrl = () =>
  entry('ex_ctrl', {
    arm: 'control',
    method: 'GET',
    pathAndQuery: '/api/notes/note_a9c4e3',
    status: 403,
    timestampMs: 1500,
    actor: 'user_b',
    json: { error: 'forbidden' },
  })
const probe = () =>
  entry('ex_probe', {
    arm: 'probe',
    method: 'GET',
    pathAndQuery: `/api/notes/${NOTE}`,
    status: 200,
    timestampMs: 2000,
    actor: 'user_b',
    json: NOTE_JSON,
  })
/** An in-window victim write whose wire body is `requestBody`; `requestJson` is the host's (last-wins) pre-parsed fold. */
const share = (requestBody: string) =>
  entry('ex_share', {
    arm: 'setup',
    method: 'PATCH',
    pathAndQuery: '/api/shares',
    status: 200,
    timestampMs: 1700,
    actor: 'user_a',
    requestBody,
    requestJson: JSON.parse(requestBody) as unknown,
    json: { ok: true },
  })
const vsi = (entries: HostTranscriptEntry[]) => {
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(RECEIPT, transcript, {
    signingKey: SIGNING_KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

describe('C60-S6E victim-setup-idor: the request walk reads the sealed wire body first (promoted :776)', () => {
  test('TP: the wire-bodied read IDOR confirms, with or without an unrelated in-window victim write', () => {
    const plain = vsi([setup(), ctrl(), probe()])
    assert.equal(plain.confirmed, true, plain.reason)
    const unrelated = vsi([setup(), ctrl(), share('{"note":"note_other_51"}'), probe()])
    assert.equal(unrelated.confirmed, true, unrelated.reason)
  })

  test('FP: an in-window victim share naming the minted id under a repeated key vetoes (plain and escaped key)', () => {
    for (const body of [
      `{"note":"${NOTE}","note":"note_other_51"}`,
      `{"note":"${NOTE}","\\u006eote":"note_other_51"}`,
    ]) {
      const res = vsi([setup(), ctrl(), share(body), probe()])
      assert.equal(res.confirmed, false, `${body}: ${res.reason}`)
    }
  })

  test('visible twin: an in-window victim share naming the minted id vetoes', () => {
    const res = vsi([setup(), ctrl(), share(`{"note":"${NOTE}"}`), probe()])
    assert.equal(res.confirmed, false, res.reason)
  })
})
