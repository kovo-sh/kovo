// @kernel
/**
 * c60-8fd3ef5453 (<1s, $0): the host's response record is sealed alone as compact JSON, so the wire `Content-Length` of
 * a pretty-printed or escaped body must not measure it. The wire text itself stays measured against that header: a cut
 * body, or a record-only arm whose declared length does not match, still fails closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  containsRedactedRequestPlane,
  extractSignedCloudUrls,
} from '../src/server/kernel/support/signed-url-exchange.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const SIG = 'Vt3pQ8nZr1LkYw6XcB0mJ4hGsD9aE2uF7iTo5NqRyHb'
const SIGNED_URL = `https://acct.blob.core.windows.net/uploads/r.json?sv=2022-11-02&se=2026-12-11T00:00:00Z&sp=cw&sig=${SIG}`
const DENIED = { error: 'unauthorized', hint: 'café' }
const MINTED = { url: SIGNED_URL, label: 'café' }

const pretty = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`
const escaped = (value: unknown): string =>
  JSON.stringify(value).replaceAll('/', '\\/').replaceAll('é', '\\u00e9')

const exchange = (over: Partial<SignedUrlMintExchange>): SignedUrlMintExchange => ({
  origin: 'https://upload-app.example.test',
  method: 'POST',
  pathAndQuery: '/upload-url',
  status: 200,
  requestBody: '{"filename":"report.json","kind":"private"}',
  ...over,
})
/** One response as the host records it: wire text, its parse, and the length the server declared. */
const response = (
  text: string,
  declared = Buffer.byteLength(text, 'utf8'),
): Partial<SignedUrlMintExchange> => ({
  responseBody: text,
  responseJson: JSON.parse(text) as unknown,
  responseHeaders: { 'Content-Length': String(declared) },
})
const assess = (
  control: Partial<SignedUrlMintExchange>,
  probe: Partial<SignedUrlMintExchange> = response(pretty(MINTED)),
) =>
  assessSignedUrlMintDifferential({
    control: exchange({ status: 401, ...control }),
    probe: exchange(probe),
  })

describe('signed-URL response record beside a longer wire JSON body', () => {
  for (const [name, encode] of [
    ['pretty-printed', pretty],
    ['escaped', escaped],
  ] as const) {
    it(`a whole ${name} body with a true Content-Length is one reading and confirms`, () => {
      const minted = response(encode(MINTED))
      const compactBytes = Buffer.byteLength(JSON.stringify(MINTED), 'utf8')
      assert.ok(Buffer.byteLength(encode(MINTED), 'utf8') > compactBytes)
      assert.equal(containsRedactedRequestPlane(exchange(minted)), false)
      assert.equal(extractSignedCloudUrls(exchange(minted)).urls.length, 1)
      const verdict = assess(response(encode(DENIED)), minted)
      assert.equal(verdict.confirmed, true, `${verdict.rejectedBy} ${verdict.reason}`)
    })
  }

  it('a wire body shorter than its Content-Length still fails closed on either arm', () => {
    for (const encode of [pretty, escaped]) {
      const cut = (value: unknown) =>
        response(encode(value), Buffer.byteLength(encode(value), 'utf8') + 1)
      assert.equal(containsRedactedRequestPlane(exchange(cut(DENIED))), true)
      for (const verdict of [assess(cut(DENIED)), assess(response(pretty(DENIED)), cut(MINTED))]) {
        assert.equal(verdict.confirmed, false)
        assert.equal(verdict.rejectedBy, 'redacted_request_plane', verdict.reason)
      }
    }
  })

  it('a cut wire body never borrows completeness from a compact record of the declared length', () => {
    // The declared length fits the record exactly; only the wire text shows the cut.
    const declared = Buffer.byteLength(JSON.stringify(DENIED), 'utf8')
    const cut = {
      responseBody: '{"error":"unauthorized"',
      responseJson: DENIED,
      responseHeaders: { 'content-length': String(declared) },
    }
    assert.equal(assess(cut).rejectedBy, 'redacted_request_plane')
  })

  it('a record with no wire text still fails closed on a Content-Length it does not match', () => {
    const recordOnly = { ...response(pretty(DENIED)), responseBody: null }
    assert.equal(containsRedactedRequestPlane(exchange(recordOnly)), true)
    assert.equal(assess(recordOnly).rejectedBy, 'redacted_request_plane')
  })

  it('a record that holds more than the whole wire body is still two readings', () => {
    const disagree = {
      ...response(pretty(DENIED)),
      responseJson: { ...DENIED, uploadUrl: SIGNED_URL },
    }
    assert.equal(assess(disagree).rejectedBy, 'redacted_request_plane')
  })
})
