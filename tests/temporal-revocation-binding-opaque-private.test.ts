/**
 * Post-merge P0 kernel-r305-gen10-r4-b1-temp-55f224f07a3d-p0-3e4d2f7b6e (@kernel, <2s, $0): an opaque (binary) response
 * body counts as victim-private retention evidence only under the text arm's exclusions. It needs a decisive 401 / 403
 * anonymous refusal, at least `MIN_PRIVATE_LEAF_CHARS` bytes, and no request-echo form inside the bytes. A stateless
 * endpoint that reflects the presented cookie in a binary frame, or answers with a one-byte flag, never confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Json = Record<string, unknown>
const CORPUS = join(ROOT, 'tests', 'parity', 'corpus')
const readPins = (file: string) =>
  (
    JSON.parse(readFileSync(join(CORPUS, file), 'utf8')) as {
      c23Pins: { id: string; request: { input: Json }; expected: { confirmed: boolean } }[]
    }
  ).c23Pins
const RESET_TP = readPins('gen10-signoff-fresh-login-custody-fp.json').find(
  p => p.id === 'scrubbed-plane-custody-minted-reset',
)!.request.input
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T

const COOKIE_VALUE = 'plain-member-session-a1'
/** Non-UTF-8 private document bytes (`0xff` never decodes as UTF-8 text). */
const DOC = Buffer.from([0x25, 0x50, 0x44, 0x46, 0xff, 0xfe, 0x00, 0x81, 0x9a, 0x42, 0x7f, 0xc3])
/** A binary frame that reflects the presented cookie value between non-UTF-8 framing bytes. */
const ECHO_FRAME = Buffer.concat([
  Buffer.from([0xff, 0x00, 0x17]),
  Buffer.from(COOKIE_VALUE),
  Buffer.from([0xfe]),
])
const UTF16_ECHO_FRAME = Buffer.concat([
  Buffer.from([0xff, 0x00]),
  Buffer.from(COOKIE_VALUE, 'utf16le'),
])
/** UTF-16BE cookie reflections no little-endian alignment matches (non-zero trailer, or the echo ends the body). */
const UTF16BE_ECHO_FRAMES = [
  Buffer.concat([
    Buffer.from([0xff, 0xfe]),
    Buffer.from(COOKIE_VALUE, 'utf16le').swap16(),
    Buffer.from([0xfe]),
  ]),
  Buffer.concat([Buffer.from([0xff, 0x01]), Buffer.from(COOKIE_VALUE, 'utf16le').swap16()]),
]
const FLAG = Buffer.from([0xff])

type Anon = 'refusal_401' | 'empty_200'
/** Witnessed logout of a plaintext session whose surface serves `bytes` before and after the revocation. */
function logoutInput(bytes: Buffer, anon: Anon): Json {
  const i = clone(RESET_TP) as Json & Record<string, Json>
  Object.assign(i, { revocationKind: 'logout' })
  delete i.freshLoginDenied
  i.revocationEvent!.path = '/api/session/logout'
  const effect = i.revocationEffect as Record<string, Json>
  for (const x of [
    i.baselineAuthRead!,
    i.revocationEvent!,
    i.postRevokeReplay!,
    effect.before!,
    effect.after!,
  ]) {
    x.requestHeaders = { cookie: `sid=${COOKIE_VALUE}` }
    delete x.wireAuthCustody
  }
  for (const x of [i.baselineAuthRead!, i.postRevokeReplay!]) {
    delete x.responseBody
    x.responseHeaders = { 'content-type': 'application/octet-stream' }
    x.responseBodyBase64 = bytes.toString('base64')
    x.responseBodyTruncated = false
  }
  if (anon === 'empty_200') Object.assign(i.anonControl!, { status: 200, responseBody: '' })
  return i
}
const evaluate = (raw: Json) =>
  evaluateTemporalRevocation(brandWitnessed(raw) as unknown as TemporalRevocationInput)

describe('opaque retention evidence meets the text arm exclusions (@kernel)', () => {
  it('control TP: identical private bytes behind a 401 anonymous refusal still confirm', () => {
    const v = evaluate(logoutInput(DOC, 'refusal_401'))
    assert.equal(v.confirmed, true, v.reason)
    assert.deepEqual(v.evidence['retainedLeafPaths'], ['opaque:sha256'])
  })
  it('a stateless endpoint echoing the presented cookie in a binary frame (empty 2xx control) rejects', () => {
    const v = evaluate(logoutInput(ECHO_FRAME, 'empty_200'))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'baseline_no_private_leaf_beyond_anonymous_control')
  })
  it('the same rejection holds through the evaluateUniversalImpact facade', () => {
    const request = { oracle: 'temporal_revocation', input: logoutInput(ECHO_FRAME, 'empty_200') }
    const v = evaluateUniversalImpact(brandWitnessed(request) as unknown as UniversalImpactInput)
    assert.equal(v.confirmed, false)
  })
  it('a cookie echo in the bytes rejects even behind a 401 refusal (UTF-8, UTF-16LE and UTF-16BE)', () => {
    for (const frame of [ECHO_FRAME, UTF16_ECHO_FRAME, ...UTF16BE_ECHO_FRAMES]) {
      const v = evaluate(logoutInput(frame, 'refusal_401'))
      assert.equal(v.confirmed, false, frame.toString('hex'))
    }
  })
  it('a one-byte flag-shaped opaque body rejects (below the minimum private length)', () => {
    for (const anon of ['refusal_401', 'empty_200'] as const)
      assert.equal(evaluate(logoutInput(FLAG, anon)).confirmed, false, anon)
  })
  it('echo-free private bytes against a 2xx control are not a refusal-backed witness', () => {
    assert.equal(evaluate(logoutInput(DOC, 'empty_200')).confirmed, false)
  })
})

describe('the rejecting R3-05 corpus pin replays its own verdicts', () => {
  it('every pin in the 6faf94a40b51 and 37d5ed89f64c corpus cases matches its expected verdict', () => {
    const pins = [
      ...readPins('r305-temporal-opaque-echo-6faf94a40b51-fp.json'),
      ...readPins('r305-temporal-opaque-utf16be-echo-37d5ed89f64c-fp.json'),
    ]
    assert.ok(pins.some(p => !p.expected.confirmed))
    for (const p of pins) {
      const v = evaluateUniversalImpact(
        brandWitnessed(p.request) as unknown as UniversalImpactInput,
      )
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reason}`)
    }
  })
})
