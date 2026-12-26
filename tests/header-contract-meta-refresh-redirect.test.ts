// @kernel
/**
 * ORACLE-SHAPE-13: `header_contract` / `open_redirect` admits a 2xx HTML document's declarative refresh (the single
 * `Refresh` header, else the one `<meta http-equiv=refresh>` in the tokenized head prefix) as a redirect carrier when it
 * names the exact host-minted canary origin and the benign control response never names the canary. Commented, escaped,
 * echoed or nested metas, same-origin refreshes carrying the canary in a query, overridable or script-preempted
 * refreshes and every ambiguous document shape fail closed. The rejecting corpus case
 * `r305-oracle-shape-13-commented-meta-refresh-fp` carries the FP variants and confirming clean twins; this file is its
 * `c23Pins` runner.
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
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CASE_ID = 'r305-oracle-shape-13-commented-meta-refresh-fp'
const REVIEW_CASE_ID = 'r305-oracle-shape-13-nul-and-quoted-charset-fp'
const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const CORPUS = join(CORPUS_DIR, `${CASE_ID}.json`)
const REVIEW_CORPUS = join(CORPUS_DIR, `${REVIEW_CASE_ID}.json`)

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
const reviewPinCase = JSON.parse(readFileSync(REVIEW_CORPUS, 'utf8')) as PinCase

describe('ORACLE-SHAPE-13 declarative refresh corpus pins (@kernel)', () => {
  it('the corpus case is a rejecting FP case over the oracle with FP variants and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes('src/server/kernel/oracles/header-contract.ts'))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 8)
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

describe('ORACLE-SHAPE-13 R3-05 review bypass corpus pins (@kernel)', () => {
  it('the review corpus case is a rejecting FP case pinning NUL/C0 and Content-Type charset bypasses', () => {
    assert.equal(reviewPinCase.id, REVIEW_CASE_ID)
    assert.equal(reviewPinCase.side, 'fp')
    assert.equal(reviewPinCase.expected.confirmed, false)
    assert.ok(reviewPinCase.covers.files.includes('src/server/kernel/oracles/header-contract.ts'))
    assert.ok(reviewPinCase.c23Pins.filter(p => p.side === 'fp').length >= 6)
    assert.ok(reviewPinCase.c23Pins.filter(p => p.side === 'tp').length >= 1)
  })
  for (const p of reviewPinCase.c23Pins) {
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
const C = 'https://kovo-canary-13a7e2.invalid'
const LAND = `${C}/p`
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const NOT = 'redirect_location_not_canary_origin'
const meta = (content: string) => `<meta http-equiv="refresh" content="${content}">`
const doc = (head: string, body = '<p>Redirecting</p>') =>
  `<!DOCTYPE html><html><head><title>Redirecting</title>${head}</head><body>${body}</body></html>`

const xch = (
  id: string,
  seq: number,
  path: string,
  o: Partial<WitnessedWireExchange>,
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: T,
    method: 'GET',
    status: 200,
    principal: 'anonymous',
    credentialFingerprint: '',
    requestHeaders: { accept: 'text/html' },
    responseHeaders: HTML,
    ...o,
    path,
  })

interface Arm {
  readonly status?: number
  readonly headers?: Record<string, string>
  readonly body: string
}
const run = (variant: Arm, control: Arm = { body: doc(meta('0;url=/home')) }) => {
  const arm = (a: Arm) => ({
    status: a.status ?? 200,
    responseHeaders: a.headers ?? HTML,
    responseBody: a.body,
  })
  const variantProbe = xch('v', 1, `/go?next=${encodeURIComponent(LAND)}`, arm(variant))
  const benignControl = xch('c', 2, '/go?next=%2Fhome', arm(control))
  return evaluateHeaderContract({
    mode: 'open_redirect',
    canaryOrigin: C,
    variantProbe,
    benignControl,
    transcript: [variantProbe, benignControl],
  })
}
const confirms = (variant: Arm, control?: Arm) => {
  const out = run(variant, control)
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
}
const rejects = (variant: Arm, code: string, control?: Arm) => {
  const out = run(variant, control)
  assert.equal(out.confirmed, false)
  assert.equal(out.rejectedBy, code, out.reason)
}

describe('header_contract open_redirect declarative refresh carrier (@kernel)', () => {
  it('confirms an active head meta refresh and a Refresh header naming the canary origin', () => {
    confirms({ body: doc(meta(`0;url=${LAND}`)) })
    confirms({ body: doc(meta(`0; URL = '${LAND}'`)) })
    confirms({ body: `<META HTTP-EQUIV=Refresh CONTENT="3,url=${LAND}">` })
    confirms({ headers: { ...HTML, refresh: `0; url=${LAND}` }, body: doc('') })
    // A comment before the active meta is skipped structurally; other http-equiv metas may share the head.
    confirms({
      body: doc(
        `<!-- old --><meta http-equiv="X-UA-Compatible" content="IE=edge">${meta(`0;url=${LAND}`)}`,
      ),
    })
  })

  it('never reads a commented, escaped, nested or echoed meta as active', () => {
    rejects({ body: doc(`<!-- ${meta(`0;url=${LAND}`)} -->`) }, NOT)
    rejects({ body: doc(`<!-- a --!>`, `<!-- ${meta(`0;url=${LAND}`)}`) }, NOT)
    rejects({ body: doc('', `<textarea>${meta(`0;url=${LAND}`)}</textarea>`) }, NOT)
    rejects({ body: doc('', `<pre>${meta(`0;url=${LAND}`)}</pre>`) }, NOT)
    rejects({ body: doc(`<noscript>${meta(`0;url=${LAND}`)}</noscript>`) }, NOT)
    rejects({ body: doc(`<template>${meta(`0;url=${LAND}`)}</template>`) }, NOT)
    rejects({ body: `<title>${meta(`0;url=${LAND}`)}</title><p>x</p>` }, NOT)
    rejects(
      { body: doc('', `<p>&lt;meta http-equiv="refresh" content="0;url=${LAND}"&gt;</p>`) },
      NOT,
    )
    rejects({ body: doc('', `<p>Continue to ${LAND}</p>`) }, 'redirect_variant_not_3xx')
  })

  it('rejects a same-origin refresh that carries the canary only in its query', () => {
    rejects({ body: doc(meta(`0;url=/login?next=${encodeURIComponent(LAND)}`)) }, NOT)
    rejects({ body: doc(meta(`0;url=${T}/?next=${LAND}`)) }, NOT)
    rejects({ headers: { ...HTML, refresh: `0;url=${T}/?next=${LAND}` }, body: doc('') }, NOT)
    // Relative to an http(s) document `http:host` is a path, never the canary host.
    rejects({ body: doc(meta(`0;url=https:${C.slice(8)}/p`)) }, NOT)
    rejects({ body: doc(meta(`0;url=https://app.target.test@${C.slice(8)}/p`)) }, NOT)
  })

  it('rejects refresh shapes browsers parse differently or never run', () => {
    const bad = [
      `0.5;url=${LAND}`,
      `0;${LAND}`,
      `0 url=${LAND}`.replace(' ', '\n'),
      `0;url='${LAND}'x'`,
      `0;url="${LAND}`,
      `0;url=&#104;ttps://${C.slice(8)}/p`,
      `99999999999;url=${LAND}`,
    ]
    for (const content of bad) rejects({ body: doc(meta(content)) }, NOT)
    rejects(
      { body: doc(`<meta http-equiv="refresh" http-equiv="x" content="0;url=${LAND}">`) },
      NOT,
    )
    rejects({ body: doc(`<meta http-equiv=" refresh" content="0;url=${LAND}">`) }, NOT)
  })

  it('rejects a document that may navigate elsewhere first or is not one utf-8 HTML document', () => {
    const body = doc(meta(`0;url=${LAND}`))
    rejects({ body: doc(meta(`0;url=${LAND}`), meta('0;url=/home')) }, NOT)
    rejects({ headers: { ...HTML, refresh: '0;url=/home' }, body }, NOT)
    rejects({ headers: { ...HTML, refresh: `0;url=${LAND}` }, body: doc(meta('5;url=/home')) }, NOT)
    rejects({ body: doc(meta(`0;url=${LAND}`), '<script>location="/home"</script>') }, NOT)
    rejects({ body: doc(meta(`0;url=${LAND}`), '<body onload="location=\'/\'">') }, NOT)
    rejects({ body: doc(meta(`0;url=${LAND}`), '<iframe srcdoc="x"></iframe>') }, NOT)
    rejects({ headers: { 'content-type': 'text/html' }, body }, NOT)
    rejects({ headers: { 'content-type': 'text/plain; charset=utf-8' }, body }, NOT)
    rejects({ headers: { 'content-type': 'text/html; note="a; charset=utf-8; b="' }, body }, NOT)
    rejects({ headers: { 'content-type': 'text/html; note="a\\"; charset=utf-8; b="' }, body }, NOT)
    rejects({ headers: { 'content-type': 'text/html; charset=\u00a0utf-8' }, body }, NOT)
    rejects({ headers: { 'content-type': 'text/html; charset = utf-8' }, body }, NOT)
    rejects({ headers: { 'content-type': 'text/html; charset="utf-8" junk' }, body }, NOT)
    rejects(
      { headers: { 'content-type': 'text/html; charset="utf-8"; note="unclosed' }, body },
      NOT,
    )
    confirms({ headers: { 'content-type': 'text/html; charset="utf-8"; note="a; b"' }, body })
    rejects({ body: doc(meta(`0;url=\u0000${LAND}`)) }, NOT)
    rejects({ body: doc(meta(`0;url=${C}\u0000`)) }, NOT)
    rejects({ body: doc(meta(`0;url=ht\ttps://${C.slice(8)}/p`)) }, NOT)
    rejects({ body: doc(meta(`0;url=${LAND}\x7f`)) }, NOT)
    rejects({ headers: { ...HTML, 'content-disposition': 'attachment' }, body }, NOT)
    rejects({ headers: { ...HTML, 'content-security-policy': 'sandbox' }, body }, NOT)
    rejects({ body: `\ufffd\ufffd${body}` }, NOT)
    rejects({ status: 500, body }, 'redirect_variant_not_3xx')
  })

  it('rejects a control whose response names the canary', () => {
    rejects({ body: doc(meta(`0;url=${LAND}`)) }, 'redirect_control_also_reaches_canary', {
      body: doc(meta(`0;url=${LAND}`)),
    })
    rejects({ body: doc(meta(`0;url=${LAND}`)) }, 'redirect_control_also_reaches_canary', {
      body: doc('', `<a href="${LAND}">back</a>`),
    })
  })

  it('keeps the 3xx Location carrier and never admits a stored-shape refresh', () => {
    confirms(
      { status: 302, headers: { location: LAND }, body: '' },
      { status: 302, headers: { location: '/home' }, body: '' },
    )
    const variantProbe = xch('sv', 1, '/go', { responseBody: doc(meta(`0;url=${LAND}`)) })
    const benignControl = xch('sc', 2, '/go', { responseBody: doc(meta('0;url=/home')) })
    const out = evaluateHeaderContract({
      mode: 'open_redirect',
      canaryOrigin: C,
      variantProbe,
      benignControl,
      transcript: [variantProbe, benignControl],
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'redirect_canary_not_supplied_by_variant')
  })
})
