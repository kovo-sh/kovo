/**
 * C60-S6D: `baseline-disclosure.ts` and `crypto-forgery.ts` read request custody only through the recorded-body
 * primitive (`stepRequestBody`, raw wire text first) and host order only through a sealed EvidenceView (never raw
 * `requestJson` / `requestBody` / `seq`). Each rejecting case has a clean twin that keeps confirming (strict 0 FP).
 *
 *  1. Held QA P1 bh-proof-0e9146e52-3 (n3): a tenant slug the attacker typed into a URL-encoded form body (a repeated
 *     form key the decoded record folded away, or a form text recorded as a string) is reflected input, never
 *     foreign disclosure. An unreadable (lossy) body fails closed.
 *  2. Promoted `crypto-forgery.ts:214`: a signature carrier in a form / multipart body (or a JSON text body) engages
 *     the signature provenance guard; an unreadable body fails closed.
 *  3. Same-timestamp readback ordering comes from `view.order()` over the sealed transcript.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  analyzeCrossTenantTerminalEvidence,
  mintsNewId,
} from '../src/server/kernel/invariants/baseline-disclosure.ts'
import {
  evaluateSignatureProvenanceGuard,
  hasSignatureCarrier,
  isBoundReadbackDelta,
} from '../src/server/kernel/invariants/crypto-forgery.ts'
import { buildEntry, type PersonaSpec } from './kernel-prop/generators.ts'

const OWN: PersonaSpec = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org_a',
  label: 'member (org_a)',
}
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const ROW = { results: [{ id: 'inv_77', org_id: 'org_b', memo: 'qa canary invoice' }] }

/** A POST search terminal whose recorded request is `body` (raw wire text) and/or `requestJson` (the decoded record). */
function searchTerminal(req: { body?: string; requestJson?: unknown }): HostTranscriptEntry {
  const e = buildEntry({
    id: 'term',
    method: 'POST',
    status: 200,
    path: '/api/v1/invoices/search',
    json: ROW,
    persona: OWN,
    ts: 20,
    headers: FORM,
    ...(req.requestJson !== undefined ? { requestJson: req.requestJson } : {}),
  })
  return req.body === undefined ? e : { ...e, step: { ...e.step, requestBody: req.body } }
}
const disclosure = (termEx: HostTranscriptEntry) =>
  analyzeCrossTenantTerminalEvidence(termEx, new Set(['org_a']), false, true, [], false, false)

test('@kernel n3: a tenant echoed from a repeated form-body key is reflected input, not disclosure', () => {
  // The decoded record folded the repeated key last-wins; the raw wire body carries the attacker's org_b selector.
  const an = disclosure(
    searchTerminal({ body: 'org_id=org_b&org_id=org_a', requestJson: { org_id: 'org_a' } }),
  )
  assert.equal(an.reflectedTenantOnly, true)
  assert.equal(an.crossTenantSatisfied, false)
  // Clean twin: the request never names org_b, so the served org_b row stays foreign evidence.
  const twin = disclosure(
    searchTerminal({ body: 'org_id=org_a&view=compact', requestJson: { org_id: 'org_a' } }),
  )
  assert.equal(twin.hasForeignTenantData, true)
  assert.equal(twin.crossTenantSatisfied, true)
})

test('@kernel n3: a form text recorded as a string is decoded as a form, not one opaque leaf', () => {
  const an = disclosure(searchTerminal({ requestJson: 'view=compact&org_id=org_b' }))
  assert.equal(an.crossTenantSatisfied, false)
  const encoded = disclosure(searchTerminal({ requestJson: 'view=compact&org%5Fid=org%5Fb' }))
  assert.equal(encoded.crossTenantSatisfied, false)
  const twin = disclosure(searchTerminal({ requestJson: 'view=compact&ref=nav' }))
  assert.equal(twin.crossTenantSatisfied, true)
})

test('@kernel R3-05: a tenant named in an opaque request body (JSON string record, plain text) is reflected', () => {
  // A JSON string body recorded as `requestJson` only reads back as raw text no wire grammar decodes.
  assert.equal(disclosure(searchTerminal({ requestJson: 'org_b' })).crossTenantSatisfied, false)
  assert.equal(
    disclosure(searchTerminal({ body: 'tenant org_b please' })).crossTenantSatisfied,
    false,
  )
  // Clean twin: an opaque body that never names org_b keeps the served org_b row as foreign evidence.
  assert.equal(
    disclosure(searchTerminal({ requestJson: 'compact view' })).crossTenantSatisfied,
    true,
  )
})

test('@kernel n3: an unreadable (lossy) request body yields no positive foreign evidence', () => {
  const lossy = disclosure(searchTerminal({ requestJson: { cursor: 2 ** 60, view: 'compact' } }))
  assert.equal(lossy.crossTenantSatisfied, false)
  const twin = disclosure(searchTerminal({ requestJson: { cursor: 7, view: 'compact' } }))
  assert.equal(twin.crossTenantSatisfied, true)
})

test('@kernel mintsNewId: a numeric id the form body supplied reads like a JSON body (echoed)', () => {
  // A numeric id is no server-minted entity id, so only the request-echo reading decides; a lossy body is unechoed.
  const write = (body: string | undefined, requestJson?: unknown) => {
    const e = buildEntry({
      id: 'w',
      method: 'POST',
      status: 200,
      path: '/api/v1/notes',
      json: { id: 77 },
      persona: OWN,
      ts: 5,
      headers: FORM,
      ...(requestJson !== undefined ? { requestJson } : {}),
    })
    return body === undefined ? e : { ...e, step: { ...e.step, requestBody: body } }
  }
  assert.equal(mintsNewId(write(undefined, { id: 77, title: 'qa' })), false)
  assert.equal(mintsNewId(write('id=77&title=qa')), false)
  assert.equal(mintsNewId(write('title=qa')), true)
  assert.equal(mintsNewId(write(undefined, { id: 77, cursor: 2 ** 60 })), true)
})

const sigWrite = (
  body: string | undefined,
  requestJson?: unknown,
  contentType = FORM['content-type'],
) => {
  const e = buildEntry({
    id: 'sig',
    method: 'POST',
    status: 200,
    path: '/api/v1/webhooks/settle',
    json: { ok: true },
    persona: OWN,
    ts: 9,
    headers: { 'content-type': contentType },
    ...(requestJson !== undefined ? { requestJson } : {}),
  })
  return body === undefined ? e : { ...e, step: { ...e.step, requestBody: body } }
}

test('@kernel crypto-forgery:214: form / multipart / JSON-text body signature carriers are detected', () => {
  assert.equal(hasSignatureCarrier(sigWrite('amount=5&signature=qa-canary-sig')), true)
  // A repeated form key the decoded record folded away still carries the signature on the wire.
  assert.equal(hasSignatureCarrier(sigWrite('signature=qa-canary&amount=5', { amount: '5' })), true)
  const multipart =
    '--qaB\r\nContent-Disposition: form-data; name="hmac"\r\n\r\nqa-canary\r\n--qaB--\r\n'
  assert.equal(
    hasSignatureCarrier(sigWrite(multipart, undefined, 'multipart/form-data; boundary=qaB')),
    true,
  )
  assert.equal(hasSignatureCarrier(sigWrite(undefined, '{"signature":"qa-canary"}')), true)
  // Legacy decoded-object reading is kept; reads never consult the body.
  assert.equal(hasSignatureCarrier(sigWrite(undefined, { signature: { alg: 'HS256' } })), true)
  assert.equal(hasSignatureCarrier(sigWrite('amount=5&signature=qa'), false), false)
  // Unreadable (lossy) bodies fail closed.
  assert.equal(hasSignatureCarrier(sigWrite(undefined, { amount: 2 ** 60 })), true)
  // Clean twins: no carrier anywhere.
  assert.equal(hasSignatureCarrier(sigWrite('amount=5&memo=qa')), false)
  assert.equal(hasSignatureCarrier(sigWrite(undefined, { amount: 5 })), false)
})

test('@kernel crypto-forgery:214: a 1-hop form-signature terminal must prove in-DAG provenance', () => {
  const guard = (termEx: HostTranscriptEntry) =>
    evaluateSignatureProvenanceGuard({
      normCls: 'idor',
      hopCount: 1,
      verifiedEdgeCount: 0,
      singleHopProofOk: false,
      termEx,
      terminalCtrl: undefined,
      entriesById: new Map([[termEx.exchangeId, termEx]]),
      preChainControlIds: [],
      hasTermDerivedCrypto: false,
    })
  assert.match(
    guard(sigWrite('amount=5&signature=qa-canary-sig')) ?? '',
    /^forged_signature_unproven/,
  )
  assert.equal(guard(sigWrite('amount=5&memo=qa')), null)
})

test('@kernel readback tie order: same-timestamp readback is after the write only by sealed host order', () => {
  const ex = (
    id: string,
    o: { method?: string; ts: number; seq?: number; json?: unknown },
  ): HostTranscriptEntry =>
    ({
      exchangeId: id,
      origin: 'https://api.example.test',
      timestampMs: o.ts,
      ...(o.seq !== undefined ? { seq: o.seq } : {}),
      actorPersona: 'alice',
      step: {
        arm: 'probe',
        method: o.method ?? 'GET',
        pathAndQuery: '/v1/docs/d1',
        status: 200,
        actor: { handle: 'alice' },
        ...(o.json !== undefined ? { json: o.json } : {}),
      },
    }) as HostTranscriptEntry
  const pre = ex('pre', { ts: 500, seq: 1, json: { title: 'draft' } })
  const term = ex('term', { method: 'PATCH', ts: 1000, seq: 2 })
  const rb = (seq?: number) =>
    ex('rb', { ts: 1000, ...(seq !== undefined ? { seq } : {}), json: { title: 'final' } })
  const ids = (r: HostTranscriptEntry) => new Map([pre, term, r].map(e => [e.exchangeId, e]))
  assert.equal(isBoundReadbackDelta(rb(3), term, ids(rb(3))), true)
  // Rejecting: the readback precedes the write in host order, or carries no host sequence at all.
  assert.equal(isBoundReadbackDelta(rb(1), term, ids(rb(1))), false)
  assert.equal(isBoundReadbackDelta(rb(), term, ids(rb())), false)
  // A non-integer sequence the seal cannot admit orders nothing (fail closed, never a throw).
  assert.equal(isBoundReadbackDelta(rb(2.5), term, ids(rb(2.5))), false)
})
