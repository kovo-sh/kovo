// @kernel
/**
 * C60-TINY-BATCH-4 (<1s, $0): `protocol-state-mass-premise.ts` and `signed-url-exchange.ts` read request / response
 * bodies and host order only through sealed `EvidenceView`s.
 *   - Mass premise order: the cross-tenant mint (a bare completion seq) precedes the probe only by the host-window rule;
 *     a stamped probe is a mixed comparison and never orders (the mint may have landed while the probe was in flight),
 *     and an equal or later mint seq never precedes. Wholly unstamped arms keep the seq-only clean twin.
 *   - Mass premise decode: the raw wire body wins over the folded `requestJson` record (a repeated key is unobserved, a
 *     raw batch is a batch, a lossy record decodes as a batch) and the benign twin binds the probe's operation by view.
 *   - Signed URL: a cut, lossy or repeated-key response envelope fails the arm closed before extraction (a hidden tail
 *     could hold the vetoing control URL); the canonical request body is the sealed wire text, and a disagreeing body
 *     record, a repeated key or a lossy record never canonicalises.
 * Rejecting corpus cases: `r305-c60-tiny-batch-4-signed-url-straddle-fp` (pinned in `kernel-parity-pin.test.ts`) and
 * `r305-c60-tiny-batch-4-mass-premise-straddle-fp` (its r305Pins run here).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  assessMassPremise,
  decodeOp,
  observedOp,
  type MassPremiseFields,
} from '../src/server/kernel/oracles/protocol-state-mass-premise.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import type * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import {
  canonicalExchangeBody,
  containsRedactedRequestPlane,
  extractSignedCloudUrls,
  requestCarrierText,
} from '../src/server/kernel/support/signed-url-exchange.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const CORPUS = resolve(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')
type Arm = H.ProtocolExchange & Record<string, unknown>
interface PinInput extends MassPremiseFields {
  readonly restrictedWritePath: string[]
  readonly restrictedReadPath: string[]
  readonly attackerValue: string
  readonly beforeReadback: Arm
  readonly benignControlWrite: Arm
  readonly cleanTwinReadback: Arm
  readonly probeWrite: Arm
  readonly afterReadback: Arm
}
interface Pin {
  readonly id: string
  readonly side?: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly oracle: string
  readonly input: PinInput
}
const ARM_KEYS = [
  'beforeReadback',
  'benignControlWrite',
  'cleanTwinReadback',
  'probeWrite',
  'afterReadback',
] as const

/** The shared cross-tenant clean twin (r3-05 foreign-ref corpus), cloned per test. */
function foreignRefTwin(): Pin {
  const c = JSON.parse(
    readFileSync(join(CORPUS, 'r3-05-mass-assign-opus-foreign-ref-coercion-fp.json'), 'utf8'),
  ) as { r305Pins: Pin[] }
  return structuredClone(c.r305Pins.find(p => p.id === 'foreign-ref-clean-twin')!)
}
const arms = (i: PinInput): Arm[] => ARM_KEYS.map(k => i[k])
const premise = (i: PinInput, patch: Partial<Record<string, Partial<Arm>>> = {}) => {
  const xs = ARM_KEYS.map(k => ({ ...i[k], ...patch[k] }))
  return assessMassPremise(i, {
    wp: i.restrictedWritePath,
    rp: i.restrictedReadPath,
    value: i.attackerValue,
    arms: xs,
  })
}
/** Every arm stamped `[2s, 2s+1]` in custody order (consistent host event order). */
const stampAll = (i: PinInput): PinInput => {
  const out = { ...i } as Record<string, unknown>
  ARM_KEYS.forEach((k, n) => (out[k] = { ...i[k], sentOrder: 2 * n + 2, doneOrder: 2 * n + 3 }))
  return out as unknown as PinInput
}
const mint = (i: PinInput) => {
  const p = i.restrictedFieldPremise
  assert.ok(p && p.kind === 'cross_tenant_reference')
  return p.mint
}
const withMintSeq = (i: PinInput, mintedSeq: number): PinInput => {
  const p = i.restrictedFieldPremise as Extract<
    NonNullable<PinInput['restrictedFieldPremise']>,
    { kind: 'cross_tenant_reference' }
  >
  return { ...i, restrictedFieldPremise: { ...p, mint: { ...p.mint, mintedSeq } } }
}

describe('C60 tiny batch 4: mass premise mint order through the sealed view', () => {
  it('a wholly unstamped clean twin keeps seq-only order and confirms end to end', () => {
    const t = foreignRefTwin()
    assert.equal(premise(t.input), null)
    assert.equal(arms(t.input)[3]!.seq > mint(t.input).mintedSeq!, true)
    const v = evaluateProtocolStateOracle(t as never)
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  it('a stamped probe never orders against the bare mint seq (straddle fails closed)', () => {
    const t = foreignRefTwin()
    const stamped = stampAll(t.input)
    assert.equal(premise(stamped), 'cross_tenant_unproven')
    const v = evaluateProtocolStateOracle({ ...t, input: stamped } as never)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_cross_tenant_unproven', v.reason)
    // Only the probe stamped (half-stamped pair): still a mixed comparison.
    const probeOnly = { probeWrite: { sentOrder: 9, doneOrder: 10 } }
    assert.equal(premise(t.input, probeOnly), 'cross_tenant_unproven')
  })

  it('corpus r305-c60-tiny-batch-4-mass-premise-straddle-fp: straddle pins reject, the clean twin confirms', () => {
    const c = JSON.parse(
      readFileSync(join(CORPUS, 'r305-c60-tiny-batch-4-mass-premise-straddle-fp.json'), 'utf8'),
    ) as { r305Pins: Pin[] }
    assert.ok(c.r305Pins.some(p => p.side === 'fp') && c.r305Pins.some(p => p.side === 'tp'))
    for (const p of c.r305Pins) {
      const v = evaluateProtocolStateOracle(p as never)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })

  it('an equal, later, fractional or absent mint seq never precedes the probe', () => {
    const t = foreignRefTwin()
    const probeSeq = t.input.probeWrite.seq
    for (const s of [probeSeq, probeSeq + 1, 0.5])
      assert.equal(premise(withMintSeq(t.input, s)), 'cross_tenant_unproven', String(s))
    assert.equal(premise(withMintSeq(t.input, Number.NaN)), 'cross_tenant_unproven')
    // A malformed probe stamp (sent >= done) is no stamp: the pair fails closed, never falls back to seq.
    assert.equal(
      premise(t.input, { probeWrite: { sentOrder: 7, doneOrder: 7 } }),
      'cross_tenant_unproven',
    )
  })
})

const GQL = 'https://app.example.test'
const gqlArm = (body: string, record: unknown): Arm => ({
  exchangeId: 'g',
  seq: 1,
  origin: GQL,
  method: 'POST',
  pathAndQuery: '/graphql',
  status: 200,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: body,
  requestJson: record,
})

describe('C60 tiny batch 4: mass premise request decode over raw wire bodies', () => {
  const one = { query: 'mutation UpdateMe($v: String) { updateMe(v: $v) { id } }', variables: {} }
  const other = { query: 'mutation PromoteMe { promoteMe { id } }', variables: {} }

  it('the raw wire body wins over a folded record (repeated key unobserved, raw batch is a batch)', () => {
    const clean = gqlArm(JSON.stringify(one), one)
    assert.ok(observedOp(clean))
    assert.equal(decodeOp(clean).isBatch, undefined)
    const repeated = `{"query":${JSON.stringify(other.query)},"query":${JSON.stringify(one.query)}}`
    assert.equal(observedOp(gqlArm(repeated, one)), null)
    assert.equal(decodeOp(gqlArm(JSON.stringify([one, other]), one)).isBatch, true)
  })

  it('a lossy record with no wire text decodes as a batch and is never observed', () => {
    const cyclic: Record<string, unknown> = { ...one }
    cyclic.self = cyclic
    const lossy = { ...gqlArm('', cyclic), requestBody: undefined }
    assert.equal(decodeOp(lossy).isBatch, true)
    assert.equal(observedOp(lossy), null)
  })

  it('the benign twin binds the probe operation from its wire body, not its record', () => {
    const t = foreignRefTwin()
    const benign = t.input.benignControlWrite
    const rawOther = { requestBody: '{"name":"Mallory B"', requestJson: benign.requestJson }
    assert.equal(premise(t.input, { benignControlWrite: rawOther }), 'twin_operation_mismatch')
    const rawDup = { requestBody: '{"name":"a","name":"Mallory B"}' }
    assert.equal(premise(t.input, { benignControlWrite: rawDup }), 'twin_operation_mismatch')
  })
})

const ORIGIN = 'https://upload-app.example.test'
const SIG = 'Vt3pQ8nZr1LkYw6XcB0mJ4hGsD9aE2uF7iTo5NqRyHb'
const URL = `https://acct.blob.core.windows.net/uploads/r.json?sv=2022-11-02&se=2026-12-11T00:00:00Z&sp=cw&sig=${SIG}`
const BODY = '{"filename":"report.json","kind":"private"}'
const exchange = (over: Partial<SignedUrlMintExchange>): SignedUrlMintExchange => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/upload-url',
  status: 200,
  requestBody: BODY,
  responseBody: JSON.stringify({ url: URL }),
  ...over,
})
const mintPair = (ctl: Partial<SignedUrlMintExchange>, prb: Partial<SignedUrlMintExchange> = {}) =>
  assessSignedUrlMintDifferential({
    control: exchange({ status: 401, responseBody: '{"error":"unauthorized"}', ...ctl }),
    probe: exchange(prb),
  })

describe('C60 tiny batch 4: signed-URL bodies through the sealed view', () => {
  it('extracts from raw wire text (escaped JSON included) and from a record-only response', () => {
    const escaped = `{"url":"${URL.replaceAll('/', '\\/')}"}`
    assert.equal(extractSignedCloudUrls(exchange({ responseBody: escaped })).urls.length, 1)
    const recordOnly = exchange({ responseBody: undefined, responseJson: { url: URL } })
    assert.equal(extractSignedCloudUrls(recordOnly).urls.length, 1)
    assert.equal(containsRedactedRequestPlane(recordOnly), false)
  })

  it('a cut control envelope fails the arm closed while the clean twin confirms', () => {
    assert.equal(mintPair({}).confirmed, true, mintPair({}).reason)
    const cutBody = '{"error":"unauthorized","retry":{"uploadUrl":"'
    const cut = { responseBody: cutBody, responseHeaders: { 'content-length': '312' } }
    assert.equal(containsRedactedRequestPlane(exchange({ status: 401, ...cut })), true)
    const v = mintPair(cut)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'redacted_request_plane', v.reason)
    // A declared length that matches the captured bytes is a whole envelope.
    const whole = {
      responseHeaders: { 'content-length': String('{"error":"unauthorized"}'.length) },
    }
    assert.equal(mintPair(whole).confirmed, true, mintPair(whole).reason)
  })

  it('a repeated response JSON key or a lossy response record is no single reading', () => {
    const dup = `{"error":"unauthorized","error":"denied"}`
    assert.equal(containsRedactedRequestPlane(exchange({ status: 401, responseBody: dup })), true)
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    const lossy = exchange({ responseBody: undefined, responseJson: cyclic })
    assert.equal(containsRedactedRequestPlane(lossy), true)
    assert.equal(extractSignedCloudUrls(lossy).urls.length, 0)
  })

  it('canonical request bodies read the sealed wire text and fail closed on a second reading', () => {
    assert.equal(
      canonicalExchangeBody(exchange({ requestBody: ' {"b":1,"a":2} ' })),
      '{"a":2,"b":1}',
    )
    assert.equal(canonicalExchangeBody(exchange({ requestBody: ' a=1&b=2 ' })), 'a=1&b=2')
    assert.equal(canonicalExchangeBody(exchange({ requestBody: undefined })), '')
    assert.equal(canonicalExchangeBody(exchange({ requestBody: '{"a":1,"a":2}' })), null)
    // A host record beside the wire text must name that same body (equal canonical JSON), else two readings.
    const agree = exchange({ requestJson: JSON.parse(BODY) as unknown })
    assert.equal(canonicalExchangeBody(agree), canonicalExchangeBody(exchange({})))
    assert.equal(canonicalExchangeBody(exchange({ requestJson: { kind: 'public' } })), null)
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    const lossy = exchange({ requestBody: undefined, requestJson: cyclic })
    assert.equal(canonicalExchangeBody(lossy), null)
    assert.equal(requestCarrierText(lossy), null)
    assert.equal(containsRedactedRequestPlane(lossy), true)
  })

  it('a response record beside the wire text must be that same body, else the arm fails closed', () => {
    // R3-05 review: the record carries the vetoing control URL the wire text lacks (raw-wins would lift the veto).
    const ctl = '{"error":"unauthorized"}'
    const disagree = { responseBody: ctl, responseJson: { error: 'unauthorized', uploadUrl: URL } }
    assert.equal(containsRedactedRequestPlane(exchange({ status: 401, ...disagree })), true)
    assert.equal(mintPair(disagree).rejectedBy, 'redacted_request_plane', mintPair(disagree).reason)
    const emptyWire = { responseBody: '', responseJson: { uploadUrl: URL } }
    assert.equal(mintPair(emptyWire).confirmed, false, mintPair(emptyWire).reason)
    // Clean twin: records that are the parse of their wire text still confirm.
    const agree = mintPair(
      { responseJson: JSON.parse(ctl) as unknown },
      { responseJson: { url: URL } },
    )
    assert.equal(agree.confirmed, true, agree.reason)
  })

  it('a control body record that disagrees with the wire never matches the probe body', () => {
    const v = mintPair({ requestJson: { filename: 'report.json', kind: 'public' } })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'signed_url_control_body_mismatch', v.reason)
  })
})
