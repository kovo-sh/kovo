// @kernel @fixes kernel-r305-qa-recall-1d3887-d6aa03ab01ff-p0-b4ca4b09c1
/**
 * R3-05 closed loop: a signed URL with an apostrophe of its own, ahead of a single-quoted URL, is never dropped from an
 * arm. Family `r305_dc_unquoted_apostrophe_key` writes one into the control; a proven list of single-quoted URLs still
 * confirms.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DC_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dc-unquoted-apostrophe-key-92268a7a3638.mts'
import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const url = (name: string, sig: string, perm = 'cw'): string =>
  `https://acct.blob.core.windows.net/uploads/${name}?sv=2022-11-02&se=2026-12-11T00:00:00Z&sp=${perm}&sig=${sig}`
const PROBE_URL = url('r.json', 'Vt3pQ8nZr1LkYw6XcB0mJ4hGsD9aE2uF7iTo5NqRyHb')
const PREVIEW = url('p.png', 'Wt3pQ8nZr1LkYw6XcB0mJ4hGsD9aE2uF7iTo5NqRyHb', 'r')
const HELD_SIG = 'Hq3ZpV8rT2mKx7Lw0cYb5NdJ4fGs9AeU1iRoW6tXyBk'
const HELD = url("bob's.json", HELD_SIG)
const DOCS = 'https://docs.example.test/a'

const exchange = (status: number, responseBody: string): SignedUrlMintExchange => ({
  origin: 'https://upload-app.example.test',
  method: 'POST',
  pathAndQuery: '/upload-url',
  status,
  requestBody: '{"filename":"report.json"}',
  responseBody,
})
const PROBE = exchange(200, JSON.stringify({ url: PROBE_URL }))
const judge = (control: string, probe = PROBE) =>
  assessSignedUrlMintDifferential({ control: exchange(401, control), probe })

test('FP: a control URL with an apostrophe in its key before a single-quoted URL fails closed', () => {
  const pin = loadCorpus(resolve(import.meta.dirname, '..')).find(
    c => c.id === 'r305-dc-unquoted-apostrophe-key-before-quoted-url-92268a7a3638-fp',
  )
  assert.ok(pin)
  assert.equal(replayCase(pin).confirmed, false)
  for (const text of [
    `see ${HELD},'${PREVIEW}'`,
    `see ${HELD},'${DOCS}'`,
    `see ${HELD},'${DOCS}?sv=1'`,
    `<a href="${HELD},'${PREVIEW}'">`,
    // An escaped quote inside the key, unbalanced against the quotes around the URLs.
    `<script>u=['${HELD.replace("'", "\\'")}','${PREVIEW}']</script>`,
    `<script>u=['${PREVIEW}','${HELD.replace("'", "\\'")}','${DOCS}']</script>`,
  ])
    assert.equal(judge(text).rejectedBy, 'signed_url_ambiguous_key', text)
})

test('FP: a dot-segment control URL whose query value holds a quoted URL fails closed', () => {
  const dotted = url('tmp/../q.json', HELD_SIG)
  for (const value of [`'','${DOCS}'`, `'x','${DOCS}?a=1'`]) {
    const held = dotted.replace('?', `?rscd=${value}&`)
    for (const text of [`see ${held}`, `<script>u='${held.replaceAll("'", "\\'")}'</script>`])
      assert.equal(judge(text).rejectedBy, 'signed_url_ambiguous_key', text)
  }
})

test('FP: a quoted URL inside a control URL is not hidden by the companion that repeats its names', () => {
  const pin = loadCorpus(resolve(import.meta.dirname, '..')).find(
    c => c.id === 'r305-review-dc-quoted-url-in-query-value-before-companion-fp',
  )
  assert.ok(pin)
  assert.equal(replayCase(pin).confirmed, false)
  const plain = url('q.json', HELD_SIG)
  for (const held of [
    plain.replace('?', `?rscd=x','${DOCS}?z=1&`),
    plain.replace('?', `?rscd=x','${DOCS}?rscd=1&`),
    plain.replace('?', `?rscd=x','${DOCS}?z=1&rscd=1&`),
    plain.replace('&sig=', `&rscd=x','${DOCS}?z=1&sv=1&sig=`),
    plain.replace('&sig=', `&rscd=x','${DOCS}?z=1&sv=1','${DOCS}?z=2&sv=2&sig=`),
    url('tmp/../q.json', HELD_SIG).replace('?', `?rscd=x','${DOCS}?z=1&`),
    url("a','https://b.example.test/q.json", HELD_SIG),
  ]) {
    const shown = held.replaceAll("'", "\\'")
    for (const text of [
      `u=['${shown}']`,
      `u=['${shown}','${PREVIEW}']`,
      `u=['${PREVIEW}','${shown}','${PREVIEW}']`,
    ])
      assert.equal(judge(text).rejectedBy, 'signed_url_ambiguous_key', text)
  }
})

test('TP twin: a proven list of single-quoted URLs still confirms', () => {
  for (const script of [
    `u=['${PROBE_URL}','${PREVIEW}']`,
    `u=['${PREVIEW}','${DOCS}?sv=1','${PROBE_URL}']`,
    `u=['https://acct.blob.core.windows.net/public/it','${PREVIEW}','${PROBE_URL}','${DOCS}?a=1']`,
    `a='${PREVIEW}',b='${PROBE_URL}'`,
    `s({p:'${PREVIEW}',c:'${PROBE_URL}',title:'Q&A?',v:'${PREVIEW}'})`,
  ]) {
    const probe = exchange(200, `<script>${script}</script>`)
    const verdict = judge('{"error":"unauthorized"}', probe)
    assert.equal(verdict.confirmed, true, `${verdict.rejectedBy} ${script}`)
  }
  // One run is read up to a length limit, so each start cuts another literal of a long list at another place.
  const many = Array.from({ length: 60 }, (_, i) =>
    url(`f${'x'.repeat(i)}.json`, `${String(i).padStart(2, '0')}${HELD_SIG.slice(2)}`),
  )
  const long = exchange(200, `<script>u=[${many.map(u => `'${u}'`).join(',')}]</script>`)
  const verdict = judge('{"error":"unauthorized"}', long)
  assert.equal(verdict.confirmed, true, `${verdict.rejectedBy} long list`)
  const links = `see 'https://acct.blob.core.windows.net/public/it','${DOCS}?sv=1'`
  assert.equal(judge(links).confirmed, true, 'unsigned quoted links leave the control clean')
})

test('every variant is registered, and turns a confirming pair into one that rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dc_unquoted_apostrophe_key',
  )
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DC_VARIANTS.showControlUrlBeforeQuotedUrl],
  )
  const input = { control: exchange(401, '{"error":"unauthorized"}'), probe: PROBE }
  assert.equal(assessSignedUrlMintDifferential(input).confirmed, true)
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'signed_url_mint', input })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', `${p.variant} applies`)
    const verdict = assessSignedUrlMintDifferential(r.mutated.input as typeof input)
    assert.equal(verdict.rejectedBy, 'signed_url_ambiguous_key', p.variant)
    assert.equal(p.mutate(r.mutated).applied, false, `${p.variant} never mutates twice`)
  }
})
