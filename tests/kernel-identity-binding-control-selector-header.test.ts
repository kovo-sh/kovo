// @kernel
/**
 * QA-5F6F7F95E n7 (<1s, $0): the identity-binding causal control pairs with the self-read R on the full request-header
 * identity (`requestHeaderKey`), not on method + path + body + a private 4-name credential key. A control that differs
 * from R only by an account-selector header outside `CRED_HDRS` may read another object, so its missing canary is no
 * pre-binding witness and must never stand in as the control.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildEvidenceFactGraph,
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'

const C = 'kovo_n7selhdr_8c1e4a7d2f90b3'
const TOK: Readonly<Record<string, string>> = {
  mallory: 'Bearer att-tok-n7sel-6a2e9c4b1d7f',
  alice: 'Bearer vic-tok-n7sel-3d8b2e6f1a9c',
}
type Ex = RawFactExchangeInput
function ex(
  id: string,
  persona: string,
  method: string,
  path: string,
  req: unknown,
  res: unknown,
  headers: Readonly<Record<string, string>> = {},
): Ex {
  return {
    exchangeId: id,
    seq: 0,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status: 200,
    requestHeaders: { authorization: TOK[persona]!, ...headers },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    responseBody: JSON.stringify(res),
    responseJson: res,
  }
}
const MINT: MintedCanaryInput = {
  value: C,
  persona: 'alice',
  mintExchangeId: 'mint',
  mintSeq: 1,
  objectId: 'u_alice_n7',
}
const CLAIM: IdentityBindingClaim = {
  canary: C,
  attackerPrincipal: 'mallory',
  victimPrincipal: 'alice',
  credentialOwner: 'mallory',
  bindingExchangeId: 'bind',
  selfReadExchangeId: 'read',
  idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
  victimIdentifiers: ['u_alice_n7'],
}
const run = (ctlHeaders: Record<string, string>, readHeaders: Record<string, string>) => {
  const exs = [
    ex('mint', 'alice', 'PATCH', '/me', { bio: C }, { id: 'u_alice_n7', bio: C }),
    ex('ctl', 'mallory', 'GET', '/me', undefined, { id: 'u_mallory_n7', bio: 'hi' }, ctlHeaders),
    ex('bind', 'mallory', 'POST', '/v2/ops', { ref: 'or_5b2d8e1f' }, { ok: true }),
    ex('read', 'mallory', 'GET', '/me', undefined, { id: 'u_alice_n7', bio: C }, readHeaders),
  ].map((e, i) => ({ ...e, seq: i + 1 }))
  return evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({ exchanges: exs, mintedCanaries: [MINT] }),
    claim: CLAIM,
  })
}

describe('QA-5F6F7F95E n7 identity_binding control binds the full request-header identity', () => {
  test('TP anchor: control and R on identical headers confirm', () => {
    const res = run({}, {})
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  })
  test('FP: a control reading through an unlisted account-selector header is no control', () => {
    const res = run({ 'x-account-ref': 'acct-sibling-n7' }, {})
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'pre_binding_control_missing', res.reason)
  })
  test('a per-request anti-forgery nonce never splits the control from R', () => {
    const res = run({ 'x-csrf-token': 'nonce-ctl-01' }, { 'x-csrf-token': 'nonce-read-02' })
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  })
})
