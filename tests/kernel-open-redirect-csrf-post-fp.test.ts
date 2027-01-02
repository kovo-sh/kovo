/**
 * `header_contract` / `open_redirect` cross-site deliverability: an unsafe-method redirect confirms only when it is what a
 * cross-site HTML form submits (credential-free POST, form body, no anti-forgery or custom header). A POST that carried
 * an anti-forgery header, a session able to bind a body anti-forgery token, or a JSON body is a self-redirect. A GET
 * redirect is linkable cross-site only when it sent no request body and no header a followed link never carries.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateHeaderContract } from '../src/server/kernel/oracles/header-contract.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const T = 'https://app.target.test'
const C = 'https://kovo-canary-3c90b1.invalid'
const CANARY_URL = `${C}/landing`
const FORM = 'application/x-www-form-urlencoded'
const CSRF_PROTECTED = 'redirect_unsafe_method_csrf_protected'
const NOT_FORM = 'redirect_unsafe_method_not_form_deliverable'
const NO_LINK_BODY = 'redirect_navigation_body_undeliverable'
const NO_LINK_HEADER = 'redirect_navigation_header_undeliverable'

type Arm = Partial<WitnessedWireExchange> & { path: string }

const xch = (id: string, seq: number, o: Arm): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: T,
    method: 'GET',
    status: 302,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })

/** Variant carries the canary in `next` (query or form body); the control is the same request with `next=/home`. */
const run = (o: {
  method: string
  inBody: boolean
  headers?: Record<string, string>
  extraBody?: string
  principal?: string
  credentialFingerprint?: string
}) => {
  const body = (next: string) =>
    o.inBody ? `${o.extraBody ?? ''}next=${encodeURIComponent(next)}` : (o.extraBody ?? null)
  const path = (next: string) =>
    o.inBody ? '/select-emails-import/request/' : `/export/?next=${encodeURIComponent(next)}`
  const shared = {
    method: o.method,
    requestHeaders: o.headers ?? null,
    principal: o.principal ?? 'anonymous',
    credentialFingerprint: o.credentialFingerprint ?? '',
  }
  const variantProbe = xch('v', 1, {
    ...shared,
    path: path(CANARY_URL),
    requestBody: body(CANARY_URL),
    responseHeaders: { location: CANARY_URL },
  })
  const benignControl = xch('c', 2, {
    ...shared,
    path: path('/home'),
    requestBody: body('/home'),
    responseHeaders: { location: '/home' },
  })
  return evaluateHeaderContract({
    mode: 'open_redirect',
    canaryOrigin: C,
    variantProbe,
    benignControl,
    transcript: [variantProbe, benignControl],
  })
}

const rejects = (out: ReturnType<typeof run>, code: string) => {
  assert.equal(out.confirmed, false)
  assert.equal(out.rejectedBy, code)
}

describe('header_contract open_redirect unsafe-method cross-site deliverability', () => {
  it('rejects a POST redirect that carried an anti-forgery header', () => {
    const headers = { 'content-type': FORM, 'x-csrftoken': 'tok-a1', origin: T }
    rejects(run({ method: 'POST', inBody: true, headers }), CSRF_PROTECTED)
  })

  it('rejects a POST form redirect whose session binds a body anti-forgery token', () => {
    const headers = { 'content-type': FORM, cookie: 'csrftoken=ck-a1', origin: T }
    const extraBody = 'csrfmiddlewaretoken=tok-a1&'
    rejects(run({ method: 'POST', inBody: true, headers, extraBody }), CSRF_PROTECTED)
  })

  it('rejects a POST form redirect sent as an authenticated persona', () => {
    const out = run({
      method: 'POST',
      inBody: true,
      headers: { 'content-type': FORM },
      principal: 'owner',
      credentialFingerprint: 'fp-owner',
    })
    rejects(out, CSRF_PROTECTED)
  })

  it('rejects a JSON POST redirect (no cross-site form can send it)', () => {
    const variantJson = run({
      method: 'POST',
      inBody: false,
      headers: { 'content-type': 'application/json' },
      extraBody: '{}',
    })
    rejects(variantJson, NOT_FORM)
  })

  it('rejects non-POST unsafe methods and custom headers a form never sets', () => {
    rejects(run({ method: 'PUT', inBody: true, headers: { 'content-type': FORM } }), NOT_FORM)
    rejects(run({ method: 'DELETE', inBody: false }), NOT_FORM)
    const custom = { 'content-type': FORM, 'x-requested-with': 'XMLHttpRequest' }
    rejects(run({ method: 'POST', inBody: true, headers: custom }), NOT_FORM)
    rejects(run({ method: 'POST', inBody: true }), NOT_FORM)
  })

  it('rejects a GET ?next= redirect sent with an anti-forgery header; its cookie-only twin confirms', () => {
    const cookie = 'csrftoken=ck-a1; sessionid=s-1'
    const withToken = { 'x-csrftoken': 'tok-a1', cookie }
    rejects(run({ method: 'GET', inBody: false, headers: withToken }), NO_LINK_HEADER)
    const out = run({ method: 'GET', inBody: false, headers: { cookie } })
    assert.equal(out.confirmed, true)
    assert.equal(out.rejectedBy, null)
  })

  it('rejects a GET redirect with a body/body-framing headers and any HEAD redirect (not a link navigation)', () => {
    // Canary rides only in the body of a GET request.
    rejects(run({ method: 'GET', inBody: true, headers: { 'content-type': FORM } }), NO_LINK_BODY)
    // Canary in the query, but a body selector the link cannot send rides along.
    rejects(run({ method: 'GET', inBody: false, extraBody: 'id=B' }), NO_LINK_BODY)
    // HEAD is never a top-level browser navigation, with or without a body.
    rejects(run({ method: 'HEAD', inBody: true, headers: { 'content-type': FORM } }), NOT_FORM)
    rejects(run({ method: 'HEAD', inBody: false }), NOT_FORM)
    // Non-zero Content-Length or Transfer-Encoding on a GET with empty recorded body fails closed.
    rejects(
      run({ method: 'GET', inBody: false, headers: { 'content-length': '12' } }),
      NO_LINK_BODY,
    )
    rejects(
      run({ method: 'GET', inBody: false, headers: { 'transfer-encoding': 'chunked' } }),
      NO_LINK_BODY,
    )
    // Clean twin: explicit Content-Length: 0 on a bodiless GET still confirms.
    const zeroLen = run({ method: 'GET', inBody: false, headers: { 'content-length': '0' } })
    assert.equal(zeroLen.confirmed, true)
    assert.equal(zeroLen.rejectedBy, null)
  })

  it('rejects a bodiless GET variant paired with a leaf-free body or non-zero Content-Length on the control', () => {
    const variantProbe = xch('v-link', 1, {
      method: 'GET',
      path: `/export/?next=${encodeURIComponent(CANARY_URL)}`,
      requestHeaders: null,
      requestBody: '',
      responseHeaders: { location: CANARY_URL },
    })
    for (const controlBody of ['{}', '   ', '{"disable":null}']) {
      const benignControl = xch('c-body', 2, {
        method: 'GET',
        path: '/export/?next=%2Fhome',
        status: 400,
        requestHeaders: null,
        requestBody: controlBody,
        responseHeaders: null,
      })
      rejects(
        evaluateHeaderContract({
          mode: 'open_redirect',
          canaryOrigin: C,
          variantProbe,
          benignControl,
          transcript: [variantProbe, benignControl],
        }),
        'redirect_control_object_mismatch',
      )
    }
    const controlWithLen = xch('c-len', 2, {
      method: 'GET',
      path: '/export/?next=%2Fhome',
      status: 400,
      requestHeaders: { 'content-length': '12' },
      requestBody: '',
      responseHeaders: null,
    })
    rejects(
      evaluateHeaderContract({
        mode: 'open_redirect',
        canaryOrigin: C,
        variantProbe,
        benignControl: controlWithLen,
        transcript: [variantProbe, controlWithLen],
      }),
      NO_LINK_BODY,
    )
  })

  it('rejects a form POST redirect probed without cross-site Origin provenance', () => {
    const post = (h: Record<string, string>) =>
      run({ method: 'POST', inBody: true, headers: { 'content-type': FORM, ...h } })
    const cross = { 'sec-fetch-site': 'cross-site' }
    rejects(post({ ...cross, origin: T, referer: `${T}/` }), NOT_FORM)
    rejects(post(cross), NOT_FORM)
    rejects(post({ ...cross, origin: 'https://evil.target.test' }), NOT_FORM)
    rejects(post({ origin: 'null', 'sec-fetch-site': 'same-origin' }), NOT_FORM)
    rejects(post({ ...cross, origin: 'null', referer: `${T}/start` }), NOT_FORM)
  })

  it('confirms a credential-free form POST redirect', () => {
    const attacker = 'https://attacker.example'
    const provenance: Record<string, string>[] = [
      { origin: 'null', 'sec-fetch-site': 'cross-site' },
      { origin: attacker, referer: `${attacker}/x`, 'sec-fetch-site': 'cross-site' },
    ]
    for (const ct of [FORM, 'multipart/form-data; boundary=x', 'text/plain;charset=UTF-8'])
      for (const p of provenance) {
        const headers = { 'content-type': ct, ...p }
        const inBody = ct === FORM
        const out = run({
          method: 'POST',
          inBody,
          ...(inBody ? {} : { extraBody: 'a=b' }),
          headers,
        })
        assert.equal(out.confirmed, true, ct)
      }
  })

  it('classifies every code as resendable, never a refutation', () => {
    assert.equal(classifyKernelRejectCode(CSRF_PROTECTED), 'flash_suppliable')
    assert.equal(classifyKernelRejectCode(NOT_FORM), 'flash_suppliable')
    assert.equal(classifyKernelRejectCode(NO_LINK_BODY), 'flash_suppliable')
    assert.equal(classifyKernelRejectCode(NO_LINK_HEADER), 'flash_suppliable')
  })
})
