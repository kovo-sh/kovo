// @kernel @fixes recall-02f9b5d927
/**
 * recall-02f9b5d927 (R3-05): a whole plain-text readback that merely opens with `[` or `{` (an INI / TOML section, a
 * Markdown checklist, a bracketed log line) under a declared non-JSON `content-type` fingerprints as `text:`, so a
 * real persisted change on such a resource is witnessed (the media-type rule state-witness `wireResponse` honors).
 * Clean twins stay fail-closed: an unchanged text reads `zero_state_delta`; a JSON / absent media type, a cut
 * JSON-shaped text, a broker cut mark and a repeated JSON key still fingerprint null.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateStateDeltaAndConservation } from '../src/server/kernel/oracles/family-3.ts'
import { readbackStateFingerprint } from '../src/server/kernel/support/json-leaves.ts'

const TEXT = { 'content-type': 'text/plain; charset=utf-8' }
const INI_BEFORE = '[profile]\nplan = free\nowner = member_a\n'
const INI_AFTER = '[profile]\nplan = enterprise\nowner = member_a\n'
const CHECKLIST = '[ ] rotate keys\n[x] audit log\n'
const LOG_LINE = '[2026-12-24] tenant=t1 quota=10'

const mkRec = (
  id: string,
  method: string,
  ts: number,
  body: string,
  headers: Record<string, string> = TEXT,
) => ({
  id,
  origin: 'http://127.0.0.1',
  method,
  route: '/api/v1/settings/app-a',
  pathAndQuery: '/api/v1/settings/app-a',
  actorId: 'member_a',
  status: 200,
  timestampMs: ts,
  hostSignature: `host-sig-p1-13-${id}`,
  body,
  responseHeaders: headers,
})

const structural = (before: string, after: string, headers: Record<string, string> = TEXT) =>
  evaluateStateDeltaAndConservation({
    structuralOnly: true,
    verifySignature: () => true,
    baselineReadback: mkRec('bl', 'GET', 1000, before, headers),
    actions: [mkRec('act', 'PATCH', 2000, 'ok')],
    finalReadback: mkRec('fin', 'GET', 3000, after, headers),
  })

test('recall-02f9b5d927: declared plain text opening with a bracket fingerprints as text', () => {
  for (const body of [INI_BEFORE, CHECKLIST, LOG_LINE, '{name} = value'])
    assert.equal(
      readbackStateFingerprint({ body, responseHeaders: TEXT }),
      `text:${body.trim()}`,
      body,
    )
  assert.equal(
    readbackStateFingerprint({
      body: INI_BEFORE,
      responseHeaders: { 'Content-Type': 'text/x-ini' },
    }),
    `text:${INI_BEFORE.trim()}`,
  )
})

test('recall-02f9b5d927: a persisted change on a bracket-led text resource is witnessed (TP)', () => {
  const res = structural(INI_BEFORE, INI_AFTER)
  assert.equal(res.satisfied, true)
  assert.equal(res.reason, 'persisted_state_delta_observed')
})

test('recall-02f9b5d927: clean twin — an unchanged bracket-led text is zero_state_delta', () => {
  const res = structural(INI_BEFORE, INI_BEFORE)
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'zero_state_delta')
})

test('recall-02f9b5d927: JSON / absent media type, cut text, cut mark and repeated key stay null', () => {
  const malformedJson = '{"plan": "free",}'
  assert.equal(
    readbackStateFingerprint({
      body: malformedJson,
      responseHeaders: { 'content-type': 'application/json' },
    }),
    null,
  )
  assert.equal(
    readbackStateFingerprint({
      body: malformedJson,
      responseHeaders: { 'content-type': 'application/vnd.x+json' },
    }),
    null,
  )
  assert.equal(readbackStateFingerprint({ body: INI_BEFORE, responseHeaders: {} }), null)
  assert.equal(readbackStateFingerprint({ body: INI_BEFORE }), null)
  // A JSON-shaped text cut mid-document (`truncated`) is never whole text.
  assert.equal(
    readbackStateFingerprint({
      body: '{"plan": "enterprise", "owner": "mem',
      responseHeaders: TEXT,
    }),
    null,
  )
  assert.equal(
    readbackStateFingerprint({
      body: INI_BEFORE,
      responseHeaders: { ...TEXT, 'x-kovo-truncated': '1' },
    }),
    null,
  )
  assert.equal(
    readbackStateFingerprint({
      body: '{"plan": "free", "plan": "enterprise"} x',
      responseHeaders: TEXT,
    }),
    null,
  )
  // One side unread (JSON media type) beside a text side is never a persisted delta.
  const oneSided = evaluateStateDeltaAndConservation({
    structuralOnly: true,
    verifySignature: () => true,
    baselineReadback: mkRec('bl', 'GET', 1000, INI_BEFORE, { 'content-type': 'application/json' }),
    actions: [mkRec('act', 'PATCH', 2000, 'ok')],
    finalReadback: mkRec('fin', 'GET', 3000, INI_AFTER),
  })
  assert.equal(oneSided.satisfied, false)
  assert.equal(oneSided.reason, 'unread_state_readback')
})

test('recall-02f9b5d927: a valid JSON document under text/plain still fingerprints as json', () => {
  const a = readbackStateFingerprint({ body: '{"b":1,"a":2}', responseHeaders: TEXT })
  assert.equal(a, 'json:{"a":2,"b":1}')
})
