/**
 * R2-10: single browser-safe `src/finding-keys.ts` shared by the fingerprint and report layers.
 * (The V8 submission-dedupe LLM veto this file once covered was deleted as dead code in BL-R2-C3.)
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'

import { ORIGIN_WIDE_CWE_KEYS, isOriginWideCwe, normalizeCwe } from '../src/finding-keys.ts'
import * as reportSummary from '../src/report-summary.ts'
import * as findingFingerprint from '../src/server/core/dedup/finding-fingerprint.ts'

describe('R2-10: shared browser-safe ORIGIN_WIDE_CWE_KEYS module', () => {
  test('finding-fingerprint.ts and report-summary.ts share the exact same ORIGIN_WIDE_CWE_KEYS reference', () => {
    assert.strictEqual(findingFingerprint.ORIGIN_WIDE_CWE_KEYS, ORIGIN_WIDE_CWE_KEYS)
    assert.strictEqual(reportSummary.ORIGIN_WIDE_CWE_KEYS, ORIGIN_WIDE_CWE_KEYS)

    assert.strictEqual(findingFingerprint.isOriginWideCwe, isOriginWideCwe)
    assert.strictEqual(findingFingerprint.normalizeCwe, normalizeCwe)

    assert.equal(ORIGIN_WIDE_CWE_KEYS.has('CWE-942'), true)
    assert.equal(ORIGIN_WIDE_CWE_KEYS.has('CWE-639'), false)
    assert.equal(isOriginWideCwe('cwe-942'), true)
    assert.equal(isOriginWideCwe('CWE-639'), false)
  })

  test('src/finding-keys.ts is browser-safe with zero node:* or server imports', () => {
    const src = readFileSync(resolve('src/finding-keys.ts'), 'utf8')
    assert.doesNotMatch(src, /from\s+['"]node:/, 'src/finding-keys.ts must not import node:* builtins')
    assert.doesNotMatch(src, /from\s+['"][^'"]*server\//, 'src/finding-keys.ts must not import src/server/* modules')
  })
})
