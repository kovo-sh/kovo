/**
 * Rung-1 (<1s, $0, pure) inline `<script>` issuance decodes through the token-carrier file's one strict JSON decoder
 * (never a bare `JSON.parse` + `catch {}` that erases every error class):
 *   a. a JSON data block keeps EVERY repeated key's value (`JSON.parse` kept only the last, so a token issued first
 *      under a repeated key vanished and the control's carrier was a custody gap);
 *   b. an undecodable data block issues nothing (custody gap, never a partial leaf set);
 *   c. a script literal with a JSON escape attests the decoded value; a non-JSON escape attests its raw text.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'

const TOKEN = 'c93e0a7f15d2b4e8a6+Yq/3='
const CANARY = 'cnry_4d2a9e'

interface ExOpts {
  readonly html?: string
  readonly body?: string
  readonly headers?: Readonly<Record<string, string>>
}
const ex = (seq: number, o: ExOpts) => ({
  exchangeId: `ex-${seq}`,
  seq,
  method: o.body === undefined ? 'GET' : 'POST',
  pathAndQuery: '/settings',
  query: {},
  requestHeaders: {
    cookie: 'sid=s1',
    ...(o.body === undefined ? {} : { 'content-type': 'application/json' }),
    ...o.headers,
  },
  requestBody: o.body ?? '',
  requestJson: undefined,
  status: 200,
  responseHeaders: o.html === undefined ? {} : { 'content-type': 'text/html' },
  responseBody: o.html ?? '',
  responseJson: undefined,
  actorPersona: 'alice',
  wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
})

/** The label of a probe that drops the control's `x-anti-forgery` header carrying `presented`. */
const droppedLabel = (page: string, presented: string) => {
  const issuer = ex(1, { html: page })
  const control = ex(2, { body: '{"bio":"hello"}', headers: { 'x-anti-forgery': presented } })
  const probe = ex(3, { body: `{"bio":"${CANARY}"}` })
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges: [issuer, control, probe] } as never,
    control: control as never,
    probe: probe as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}
const dataBlock = (json: string) =>
  `<html><script type="application/json" id="boot">${json}</script></html>`

describe('a) JSON data block: repeated keys keep every issued value', () => {
  it('a token issued first under a repeated key still attests (the dropping probe is missing)', () => {
    const page = dataBlock(`{"session":{"anti":"${TOKEN}","anti":"rotated-placeholder"}}`)
    assert.equal(droppedLabel(page, TOKEN), 'missing')
  })
})

describe('b) undecodable data block issues nothing', () => {
  it('a truncated block is a custody gap (null), never a partial leaf set', () => {
    assert.equal(droppedLabel(dataBlock(`{"session":{"anti":"${TOKEN}"`), TOKEN), null)
  })
})

describe('c) script literal escapes', () => {
  it('a JSON escape attests the decoded value a JS client presents', () => {
    const page = `<html><script>window.cfg = { anti: "${TOKEN.replace('+', '\\u002B')}" };</script></html>`
    assert.equal(droppedLabel(page, TOKEN), 'missing')
  })
  it('a non-JSON escape attests the raw literal text', () => {
    const raw = 'tok\\x41b7e2c9d0f3'
    const page = `<html><script>window.cfg = { anti: "${raw}" };</script></html>`
    assert.equal(droppedLabel(page, raw), 'missing')
  })
})
