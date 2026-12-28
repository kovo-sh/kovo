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
