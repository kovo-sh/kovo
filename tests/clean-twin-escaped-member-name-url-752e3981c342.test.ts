// @kernel @fixes kernel-r305-qa-c60-8fd3ef545-a465c6a9933c-p0-4778537949
/**
 * R3-05 closed loop: a signed URL a 401/403 control holds as an escaped JSON member name is a minted URL. Family
 * `r305_da_escaped_member_name_url` writes one; the same member names without a signed URL still confirm.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DA_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-da-escaped-member-name-url-752e3981c342.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { extractSignedCloudUrls } from '../src/server/kernel/support/signed-url-exchange.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const found = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-signed-url-escaped-member-name-752e3981c342-fp',
)
assert.ok(found)
const PINNED: CorpusCase = found

const url = (sig: string): string =>
  `https://acct.blob.core.windows.net/uploads/r.json?sv=2022-11-02&se=2026-12-11T00:00:00Z&sp=cw&sig=${sig}`
const PROBE_URL = url('Vt3pQ8nZr1LkYw6XcB0mJ4hGsD9aE2uF7iTo5NqRyHb')
const CONTROL_URL = url('Hq3ZpV8rT2mKx7Lw0cYb5NdJ4fGs9AeU1iRoW6tXyBk')

/** One presign round trip: escaped wire text, its parse, and the true length. */
const exchange = (status: number, body: unknown): SignedUrlMintExchange => {
  const responseBody = JSON.stringify(body).replaceAll('/', '\\/')
  return {
    origin: 'https://upload-app.example.test',
    method: 'POST',
    pathAndQuery: '/upload-url',
    status,
    requestBody: '{"filename":"report.json"}',
    responseBody,
    responseJson: JSON.parse(responseBody) as unknown,
    responseHeaders: { 'content-length': String(Buffer.byteLength(responseBody, 'utf8')) },
  }
}
const pair = (denied: unknown, minted: unknown = { url: PROBE_URL }) => ({
  control: exchange(401, denied),
  probe: exchange(200, minted),
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_da_escaped_member_name_url',
)

test('FP: a denied control that mints a signed URL as an escaped member name rejects', () => {
  assert.equal(replayCase(PINNED).confirmed, false)
  for (const denied of [
    { error: 'unauthorized', [CONTROL_URL]: 'pending' },
    { error: 'unauthorized', uploads: [{ [CONTROL_URL]: { method: 'PUT' } }] },
    { error: 'unauthorized', uploads: { [`retry at ${CONTROL_URL}`]: null } },
  ])
    assert.equal(
      assessSignedUrlMintDifferential(pair(denied)).rejectedBy,
      'signed_url_control_minted',
    )
})

test('TP twin: a denied control whose member names hold no signed URL still confirms', () => {
  for (const denied of [
    { error: 'unauthorized' },
    { error: 'unauthorized', 'https://docs.example.test/errors/unauthorized': 'see also' },
    { error: 'unauthorized', links: [{ 'https://acct.blob.core.windows.net/public/a.css': 1 }] },
  ]) {
    const input = pair(denied)
    assert.deepEqual(extractSignedCloudUrls(input.control).urls, [])
    const verdict = assessSignedUrlMintDifferential(input)
    assert.equal(verdict.confirmed, true, `${verdict.rejectedBy} ${verdict.reason}`)
  }
})

/** One arm whose wire text is `text` as sent, with the parse a host records for whole JSON. */
const textArm = (status: number, text: string): SignedUrlMintExchange => {
  let parsed: { responseJson?: unknown } = {}
  try {
    parsed = { responseJson: JSON.parse(text) as unknown }
  } catch {
    // not one JSON document: no record
  }
  const { responseJson: _json, ...base } = exchange(status, null)
  const responseHeaders = { 'content-length': String(Buffer.byteLength(text, 'utf8')) }
  return { ...base, ...parsed, responseBody: text, responseHeaders }
}
const slashed = (value: unknown): string => JSON.stringify(value).replaceAll('/', '\\/')
/** Response texts that hold `held` only under a second encoding. */
const encodedTexts = (held: string): string[] => [
  JSON.stringify({ detail: slashed({ url: held }) }),
  slashed({ detail: slashed({ url: held }) }),
  slashed({ detail: slashed({ inner: slashed({ url: held }) }) }),
  JSON.stringify({ [slashed({ url: held })]: 1 }),
  `${slashed({ error: 'unauthorized' })}\n${slashed({ url: held })}\n`,
  `<script>window.state=${slashed({ url: held }).replaceAll('&', '\\u0026')}</script>`,
  `<a href="${held.replaceAll('&', '&amp;')}">upload</a>`,
]

test('FP: a denied control holding a signed URL under a second encoding fails closed', () => {
  for (const text of encodedTexts(CONTROL_URL)) {
    const verdict = assessSignedUrlMintDifferential({
      ...pair(null),
      control: textArm(401, text),
    })
    assert.equal(verdict.rejectedBy, 'signed_url_ambiguous_key', text)
  }
})

test('TP twin: encoded unsigned links, or a second encoding of the minted URL, still confirm', () => {
  for (const text of encodedTexts('https://docs.example.test/errors?code=401&lang=en')) {
    const verdict = assessSignedUrlMintDifferential({ ...pair(null), control: textArm(401, text) })
    assert.equal(verdict.confirmed, true, `${verdict.rejectedBy} ${text}`)
  }
  const probe = { url: PROBE_URL, raw: slashed({ url: PROBE_URL }) }
  assert.equal(assessSignedUrlMintDifferential(pair({ error: 'x' }, probe)).confirmed, true)
})

test('FP: a denied control with a signed URL in any response header, or with an apostrophe in its key, fails closed', () => {
  const denied = exchange(401, { error: 'unauthorized' })
  const withHeader = (name: string, value: string): SignedUrlMintExchange => ({
    ...denied,
    responseHeaders: { ...denied.responseHeaders, [name]: value },
  })
  const apostrophe = CONTROL_URL.replace('r.json', "bob's.json")
  for (const control of [
    withHeader('link', `<${CONTROL_URL}>; rel="upload"`),
    withHeader('X-Upload-Url', CONTROL_URL),
    exchange(401, { detail: `pending ${apostrophe}` }),
    ...encodedTexts(apostrophe).map(text => textArm(401, text)),
  ])
    assert.equal(
      assessSignedUrlMintDifferential({ ...pair(null), control }).rejectedBy,
      'signed_url_ambiguous_key',
    )
})

test('TP twin: unsigned header links, single-quoted text and a header copy of the minted URL still confirm', () => {
  const { control, probe } = pair({
    error: "it's 'unauthorized'",
    see: "'https://docs.example.test/a'",
  })
  const link = '<https://acct.blob.core.windows.net/public/a.css>; rel=preload'
  const verdict = assessSignedUrlMintDifferential({
    control: { ...control, responseHeaders: { ...control.responseHeaders, link } },
    probe: { ...probe, responseHeaders: { ...probe.responseHeaders, 'x-upload-url': PROBE_URL } },
  })
  assert.equal(verdict.confirmed, true, `${verdict.rejectedBy} ${verdict.reason}`)
})

test('a signed URL only a second encoding shows is never probe evidence', () => {
  for (const text of encodedTexts(PROBE_URL)) {
    const input = { ...pair({ error: 'unauthorized' }), probe: textArm(200, text) }
    assert.deepEqual(extractSignedCloudUrls(input.probe).urls, [])
    assert.equal(assessSignedUrlMintDifferential(input).confirmed, false, text)
  }
})

test('every variant is registered, and turns a confirming pair into one that rejects', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DA_VARIANTS.mintControlUrlAsMemberName],
  )
  const input = pair({ error: 'unauthorized' })
  assert.equal(assessSignedUrlMintDifferential(input).confirmed, true)
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'signed_url_mint', input })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', `${p.variant} applies`)
    const verdict = assessSignedUrlMintDifferential(r.mutated.input as typeof input)
    assert.equal(verdict.rejectedBy, 'signed_url_control_minted', p.variant)
    assert.equal(p.mutate(r.mutated).applied, false, `${p.variant} never mutates twice`)
  }
})
