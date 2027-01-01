/**
 * c60-f9cc4931f7: `parseSignedCloudUrl` / `readSignedCloudUrl` read whole JSON members and `Location` headers, so their
 * trailing-punctuation trim must be one linear backward scan, with the same output as the regex it replaced.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { stripTrailingRun } from '../src/server/core/http/auth-denial-codes.ts'
import {
  parseSignedCloudUrl,
  readSignedCloudUrl,
} from '../src/server/kernel/support/signed-url-parse.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const SIGNED =
  'https://bucket-a.s3.amazonaws.com/uploads/u1/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
  '&X-Amz-SignedHeaders=host&X-Amz-Signature=3f9a1c7be2d4086f5a9b1c3d7e8f20416b5a9c8d7e6f1023a4b5c6d7e8f90a1b'

test('trailing sentence punctuation and whitespace still trim off a signed URL', () => {
  const plain = parseSignedCloudUrl(SIGNED)
  assert.ok(plain)
  assert.equal(plain.rawUrl, SIGNED)
  assert.deepEqual(parseSignedCloudUrl(` ${SIGNED}).;,\n`), plain)
})

test('the linear strip equals the regex it replaced on every short string over the class', () => {
  let layer = ['']
  for (let length = 0; length <= 5; length += 1) {
    for (const s of layer) assert.equal(stripTrailingRun(s, '),.;'), s.replace(/[),.;]+$/, ''), s)
    layer = layer.flatMap(s => [...'),.;x '].map(c => s + c))
  }
})

test('a long interior punctuation run settles quickly and is not a signed URL', () => {
  const raw = `${'.'.repeat(262_144)}x`
  const started = performance.now()
  const reading = readSignedCloudUrl(raw)
  const ms = performance.now() - started
  assert.deepEqual(reading, { kind: 'not_signed' })
  checkPerfBudget({
    file: import.meta.filename,
    name: 'signed-cloud-url-interior-punct-run',
    ms,
    budgetMs: 50,
  })
})
