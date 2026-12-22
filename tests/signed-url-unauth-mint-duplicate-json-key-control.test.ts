/**
 * @kernel
 * BH67: the same-body guard of a signed-URL `unauth_write_mint` must not let `JSON.parse` fold a repeated key. A probe
 * body that repeats the control's selector key (first copy differs, last copy equals the control) canonicalises to the
 * control's body last-wins, while a first-wins server routes on the shadowed copy, so the anonymous 401 control no
 * longer denies the request the 2xx probe sent.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'
import { HostMintedOracle, verifyReceipt } from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import '../src/server/terminal-oracle-registry.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

const ORIGIN = 'https://upload-app.example.test'
const SIG = randomBytes(32).toString('base64url')
const CONTROL_BODY = '{"filename":"report.json","kind":"private"}'

function mint(
  probeOver: Partial<SignedUrlMintExchange>,
  controlOver: Partial<SignedUrlMintExchange> = {},
) {
  const control: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 401,
    requestBody: CONTROL_BODY,
    responseBody: '{"error":"unauthorized"}',
    ...controlOver,
  }
  const probe: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 200,
    requestBody: CONTROL_BODY,
    responseBody: JSON.stringify({
      uploadUrl: `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SIG}`,
    }),
    ...probeOver,
  }
  return assessSignedUrlMintDifferential({ control, probe })
}

test('signed-URL unauth_write_mint: a repeated JSON key in either arm is not the same body as the control', () => {
  const cases: Array<[string, Partial<SignedUrlMintExchange>, Partial<SignedUrlMintExchange>]> = [
    [
      'probe repeats selector (requestBody)',
      { requestBody: '{"filename":"report.json","kind":"public","kind":"private"}' },
      {},
    ],
    [
      'probe repeats selector (string requestJson)',
      { requestJson: '{"filename":"report.json","kind":"public","kind":"private"}' },
      {},
    ],
    [
      'probe repeats escaped selector',
      { requestBody: '{"filename":"report.json","\\u006bind":"public","kind":"private"}' },
      {},
    ],
    [
      'probe repeats nested selector',
      { requestBody: '{"file":{"name":"r","kind":"public","kind":"private"}}' },
      { requestBody: '{"file":{"name":"r","kind":"private"}}' },
    ],
    [
      'control repeats selector',
      {},
      { requestBody: '{"filename":"report.json","kind":"public","kind":"private"}' },
    ],
  ]
  for (const [label, probeOver, controlOver] of cases) {
    const v = mint(probeOver, controlOver)
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'signed_url_control_body_mismatch', label)
  }
})

test('signed-URL unauth_write_mint: single-key bodies still confirm (clean twin)', () => {
  const twin = mint({})
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.variant, 'unauth_write_mint')
  const reordered = mint({ requestBody: '{ "kind": "private", "filename": "report.json" }' })
  assert.equal(reordered.confirmed, true, reordered.reason)
  const sameKeyInSiblings = mint(
    { requestBody: '{"a":{"kind":"x"},"b":{"kind":"x"},"list":[{"kind":1},{"kind":2}]}' },
    { requestBody: '{"a":{"kind":"x"},"b":{"kind":"x"},"list":[{"kind":1},{"kind":2}]}' },
  )
  assert.equal(sameKeyInSiblings.confirmed, true, sameKeyInSiblings.reason)
  const keyTextInValue = mint(
    { requestBody: '{"note":"\\"kind\\": twice","kind":"private"}' },
    { requestBody: '{"note":"\\"kind\\": twice","kind":"private"}' },
  )
  assert.equal(keyTextInValue.confirmed, true, keyTextInValue.reason)
})

/** Production path: raw wire bodies recorded in the host fact log, projected to receipt steps, then `verifyReceipt`. */
function receiptVerdict(controlBody: string, probeBody: string) {
  const url = `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SIG}`
  const ex = (
    exchangeId: string,
    seq: number,
    status: number,
    requestBody: string,
    body: string,
  ) => ({
    exchangeId,
    seq,
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/upload-url',
    status,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody,
    responseHeaders: { 'content-type': 'application/json' },
    body,
    durationMs: 1,
  })
  const built = buildAgentScriptReceipt({
    claims: [
      {
        kind: 'signed_url_mint',
        vulnClass: 'signed_url_mint',
        controlExchangeId: 'c1',
        probeExchangeId: 'p1',
      },
    ],
    exchanges: [
      ex('c1', 1, 401, controlBody, '{"error":"unauthorized"}'),
      ex('p1', 2, 200, probeBody, JSON.stringify({ uploadUrl: url })),
    ],
    origin: ORIGIN,
    title: 'Unauthenticated presigned upload URL minting',
  })
  assert.ok(built, 'receipt built')
  return verifyReceipt(built.receipt, built.transcript)
}

test('signed-URL unauth_write_mint receipt: the host projection keeps a repeated-key wire body unfolded', () => {
  const dup = receiptVerdict(
    CONTROL_BODY,
    '{"filename":"report.json","kind":"public","kind":"private"}',
  )
  assert.equal(dup.confirmed, false, dup.reason)
  const twin = receiptVerdict(CONTROL_BODY, '{ "kind": "private", "filename": "report.json" }')
  assert.equal(twin.confirmed, true, twin.reason)
})

test('signed-URL unauth_write_mint receipt: a step without requestJson is still compared by its carrier body', () => {
  const key = randomBytes(24).toString('hex')
  const route = '/upload-url'
  const url = `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SIG}`
  const entry = (
    id: string,
    seq: number,
    status: number,
    stepBody: string,
    wireBody: string,
    body: string,
  ) => ({
    exchangeId: id,
    seq,
    op: 'http' as const,
    origin: ORIGIN,
    startedAt: 1_700_000_000_000 + seq * 100,
    endedAt: 1_700_000_000_012 + seq * 100,
    durationMs: 12,
    carrierText: `POST ${route}\ncontent-type: application/json\n${wireBody}`,
    step: {
      id,
      arm: status === 401 ? ('control' as const) : ('probe' as const),
      method: 'POST',
      route,
      pathAndQuery: route,
      status,
      durationMs: 12,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown' as const, sameSite: null },
      json: JSON.parse(body),
      body,
      requestBody: stepBody,
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
    },
  })
  const verdict = (probeWire: string) => {
    const entries = [
      entry('c1', 1, 401, CONTROL_BODY, CONTROL_BODY, '{"error":"unauthorized"}'),
      entry('p1', 2, 200, CONTROL_BODY, probeWire, JSON.stringify({ uploadUrl: url })),
    ]
    const receipt = buildProofReceipt({
      vulnClass: 'signed_url_mint',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: route },
      exchangeIds: ['c1', 'p1'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta:
        'Anonymous POST mints a write-capable SAS URL while the same-body anonymous control returns 401.',
    })
    const transcript = {
      runId: 'bh67',
      entries,
      oobEvents: [],
      browserTraces: [],
      oobSigningKey: key,
    }
    return verifyReceipt(receipt, transcript, {
      signingKey: key,
      hostMintedOracle: new HostMintedOracle(),
      runId: 'bh67',
    })
  }
  const differs = verdict('{"filename":"report.json","kind":"public"}')
  assert.equal(differs.confirmed, false, differs.reason)
  const same = verdict(CONTROL_BODY)
  assert.equal(same.confirmed, true, same.reason)
})
