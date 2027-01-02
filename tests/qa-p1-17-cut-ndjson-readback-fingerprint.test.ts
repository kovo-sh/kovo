// @kernel
/**
 * Proof for P1 candidate 17 (fail-open): a cut NDJSON / JSON Lines readback under a declared NDJSON media type must
 * fingerprint null (the server ended the stream inside the last frame; no one state), never `text:<cut text>`, so an
 * unchanged resource whose post-probe read is cut never reads as a persisted state change. Clean twin: two whole
 * NDJSON frames still fingerprint as `text:` and a real change reads another fingerprint.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { readbackStateFingerprint } from '../src/server/kernel/support/json-leaves.ts'

const WHOLE = '{"id":"r1","plan":"free"}\n{"id":"r2","plan":"free"}\n'
const CUT = '{"id":"r1","plan":"free"}\n{"id":"r2","pl'
const MEDIA = ['application/x-ndjson', 'application/jsonl', 'application/x-jsonlines']

test('clean twin: whole NDJSON frames fingerprint as text and a changed frame reads another state', () => {
  for (const mime of MEDIA) {
    const headers = { 'content-type': mime }
    assert.equal(
      readbackStateFingerprint({ body: WHOLE, responseHeaders: headers }),
      `text:${WHOLE.trim()}`,
      mime,
    )
    const changed = WHOLE.replace('"r2","plan":"free"', '"r2","plan":"enterprise"')
    assert.equal(
      readbackStateFingerprint({ body: changed, responseHeaders: headers }),
      `text:${changed.trim()}`,
      mime,
    )
  }
})

test('P1-17: a cut last NDJSON frame under a declared NDJSON media type fingerprints null', () => {
  for (const mime of MEDIA) {
    const headers = { 'content-type': mime }
    assert.equal(readbackStateFingerprint({ body: CUT, responseHeaders: headers }), null, mime)
  }
})
