// @kernel
/**
 * C60-1FILE-HEADER-CONTRACT: `header_contract` `open_redirect` reads every round order and request body through sealed
 * `EvidenceView`s (no raw `seq` / `requestBody` reads in the oracle).
 *   - Order is `view.order(a, b) === 'before'` on one `legacy_host_window` round view: wholly unstamped rounds keep the
 *     completion-seq order, wholly stamped rounds compare host stamps, and a straddling, half-stamped or one-sided pair
 *     is never ordered, so a control, turned-away retry or stored write that may overlap the variant fails closed.
 *   - Request bodies are the view's raw wire text (`rawBodyText`), decoded once by the canonical leaf codec.
 *   - An arm copy in the transcript must be host-sealed with the arm's id, host seq and request content.
 * The rejecting corpus case `r305-c60-header-contract-ev-straddle-fp` carries the straddle variants and the confirming
 * clean twins; this file is its `c23Pins` runner.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateHeaderContract,
  type HeaderContractInput,
} from '../src/server/kernel/oracles/header-contract.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CASE_ID = 'r305-c60-header-contract-ev-straddle-fp'
const CORPUS = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
  `${CASE_ID}.json`,
)

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

const pinCase = JSON.parse(readFileSync(CORPUS, 'utf8')) as PinCase

describe('C60 header_contract EvidenceView host order (@kernel)', () => {
  it('the corpus case is a rejecting FP case over the oracle with FP variants and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes('src/server/kernel/oracles/header-contract.ts'))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 4)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateHeaderContract(req.input as HeaderContractInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
})

const T = 'https://app.target.test'
const C = 'https://kovo-redirect-3b9e51d2a7c4f088.invalid'
const FORM = { 'content-type': 'text/plain', origin: 'null', 'sec-fetch-site': 'cross-site' }
const xch = (
  id: string,
  seq: number,
  path: string,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(`c60hc-${id}`),
    seq,
    origin: T,
    method: 'GET',
    path,
    status: 302,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })
const run = (v: WitnessedWireExchange, c: WitnessedWireExchange, transcript: unknown[] = [v, c]) =>
  evaluateHeaderContract({
    mode: 'open_redirect',
    canaryOrigin: C,
    variantProbe: v,
    benignControl: c,
    transcript: transcript as WitnessedWireExchange[],
  })
/** Cross-site text/plain form POST whose body names the redirect target (`body(next)` builds both arms). */
const formRound = (body: (next: string) => string, controlNext = '/home') => {
  const post = { method: 'POST', requestHeaders: FORM }
  return [
    xch('v', 1, '/go', {
      ...post,
      requestBody: body(`${C}/x`),
      responseHeaders: { location: `${C}/x` },
    }),
    xch('c', 2, '/go', {
      ...post,
      requestBody: body(controlNext),
      responseHeaders: { location: '/home' },
    }),
  ] as const
}

describe('C60 header_contract EvidenceView request planes (@kernel)', () => {
  it('a JSON-escaped canary in the raw wire body is the variant supplying it (lossless decode)', () => {
    const escaped = (next: string) => JSON.stringify({ next }).replaceAll('/', '\\/')
    const [v, c] = formRound(escaped)
    const out = run(v, c)
    assert.equal(out.confirmed, true, out.reason)
    assert.equal(out.subRule, 'open_redirect')
  })
  it('a control body carrying a different object selector never binds the variant request', () => {
    const [v] = formRound(next => JSON.stringify({ next, id: 'A' }))
    const [, c] = formRound(next => JSON.stringify({ next, id: 'B' }))
    assert.equal(run(v, c).rejectedBy, 'redirect_control_object_mismatch')
  })
  it('an unsealed transcript copy of an arm is scanned, not skipped as the arm', () => {
    const [v, c] = formRound(next => `next=${encodeURIComponent(next)}`)
    assert.equal(run(v, c, [{ ...v }, c]).rejectedBy, 'redirect_transcript_unwitnessed')
    // A separately host-sealed copy of the same record (the prove host's transcript) is the arm.
    assert.equal(run(v, c, [sealWitnessedWireExchange({ ...v }), c]).confirmed, true)
  })
  it('a control with no response status is never ordered after the variant', () => {
    const [v, c] = formRound(next => `next=${encodeURIComponent(next)}`)
    const open = xch('c', 2, c.path, { method: 'POST', requestHeaders: FORM, status: null })
    assert.equal(run(v, open, [v, open]).rejectedBy, 'redirect_control_before_variant')
  })
  it('a confirmed verdict cites host witness ids only, never a raw seq', () => {
    const [v, c] = formRound(next => `next=${encodeURIComponent(next)}`)
    const out = run(v, c)
    assert.equal(out.confirmed, true, out.reason)
    assert.equal(JSON.stringify(out.evidence).includes('seq'), false)
    assert.equal(out.evidence.variantProbeId, 'c60hc-v')
    assert.equal(out.evidence.benignControlId, 'c60hc-c')
  })
})
