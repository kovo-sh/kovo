// @kernel
/**
 * Proof for P1 candidate 17 (fail-open): a cut NDJSON / JSON Lines readback under a declared NDJSON media type must
 * fingerprint null (the server ended the stream inside the last frame; no one state), never `text:<cut text>`, so an
 * unchanged resource whose post-probe read is cut never reads as a persisted state change. Clean twin: two whole
 * NDJSON frames still fingerprint as `text:`, an unchanged pair reads zero delta and a real change is witnessed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateStateDeltaAndConservation } from '../src/server/kernel/oracles/family-3.ts'
import { readbackStateFingerprint } from '../src/server/kernel/support/json-leaves.ts'

const WHOLE = '{"id":"r1","plan":"free"}\n{"id":"r2","plan":"free"}\n'
const CUT = '{"id":"r1","plan":"free"}\n{"id":"r2","pl'
const MEDIA = ['application/x-ndjson', 'application/jsonl', 'application/x-jsonlines']

const mkRec = (
  id: string,
  method: string,
  ts: number,
  body: string,
  headers: Record<string, string>,
) => ({
  id,
  origin: 'http://127.0.0.1',
  method,
  route: '/api/v1/records/app-a',
  pathAndQuery: '/api/v1/records/app-a',
  actorId: 'member_a',
  status: 200,
  timestampMs: ts,
  hostSignature: `host-sig-p1-17-${id}`,
  body,
  responseHeaders: headers,
})

const structural = (before: string, after: string, headers: Record<string, string>) =>
  evaluateStateDeltaAndConservation({
    structuralOnly: true,
    verifySignature: () => true,
    baselineReadback: mkRec('bl', 'GET', 1000, before, headers),
    actions: [mkRec('act', 'PATCH', 2000, 'ok', { 'content-type': 'text/plain' })],
    finalReadback: mkRec('fin', 'GET', 3000, after, headers),
  })

test('clean twin: whole NDJSON frames fingerprint as text and an unchanged pair reads no delta', () => {
  for (const mime of MEDIA) {
    const headers = { 'content-type': mime }
    assert.equal(
      readbackStateFingerprint({ body: WHOLE, responseHeaders: headers }),
      `text:${WHOLE.trim()}`,
      mime,
    )
    assert.equal(structural(WHOLE, WHOLE, headers).reason, 'zero_state_delta', mime)
    const changed = WHOLE.replace('"r2","plan":"free"', '"r2","plan":"enterprise"')
    assert.equal(structural(WHOLE, changed, headers).reason, 'persisted_state_delta_observed', mime)
  }
})

test('P1-17: a cut last NDJSON frame under a declared NDJSON media type fingerprints null', () => {
  for (const mime of MEDIA) {
    const headers = { 'content-type': mime }
    assert.equal(readbackStateFingerprint({ body: CUT, responseHeaders: headers }), null, mime)
  }
})

test('P1-17: an unchanged NDJSON resource read back cut never credits a persisted state delta', () => {
  for (const mime of MEDIA) {
    const d = structural(WHOLE, CUT, { 'content-type': mime })
    assert.notEqual(d.reason, 'persisted_state_delta_observed', `${mime}: ${JSON.stringify(d)}`)
  }
})
