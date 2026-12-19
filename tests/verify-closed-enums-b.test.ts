/**
 * Closed internal enums in the coding-prove sandbox / dialect / mint-format modules are union-keyed
 * `Record<Union, true>` tables (exhaustive at compile time), not literal `new Set([...])` wordlists: the bl-audit scan
 * counts zero wordlistSets in these files, and the runtime vocabularies they admit are unchanged.
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { describe, it } from 'node:test'
import { scanBlHeuristicFiles } from '../scripts/lib/bl-audit-debt.mts'
import { ALLOWED_BOOLEAN_STYLES } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import { canaryMintFormatOf } from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import {
  KOVO_HTTP_OPTION_KEYS,
  normalizeBooleanOperandsMintOpts,
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const DIR = 'src/server/verify/coding-prove'
const FILES = ['prove-dialects-catalog.ts', 'prove-mint-formats.ts', 'prove-sandbox-api.ts']

describe('closed internal enums (c81 W1-H b)', () => {
  it('the bl-audit scan counts zero frozen wordlist Sets in the three modules', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-closed-enums-b-'))
    try {
      for (const f of FILES) copyFileSync(join(DIR, f), join(root, f))
      const scans = scanBlHeuristicFiles(root)
      assert.deepEqual(scans.map(s => basename(s.file)).sort(), [...FILES].sort())
      for (const s of scans) assert.equal(s.wordlistSets, 0, s.file)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('boolean pair styles stay exactly the kernel union', () => {
    assert.deepEqual([...ALLOWED_BOOLEAN_STYLES].sort(), [
      'double_quote',
      'numeric',
      'single_quote',
    ])
  })

  it('only victimCanary / mutationCanary take a strict-field format', () => {
    assert.equal(canaryMintFormatOf('victimCanary', 'uuid', []), 'uuid')
    assert.equal(canaryMintFormatOf('mutationCanary', 'email', []), 'email')
    assert.equal(canaryMintFormatOf('oobCanary', undefined, []), undefined)
    assert.throws(() => canaryMintFormatOf('oobCanary', 'uuid', []), ProveSandboxApiMisuseError)
    assert.throws(() => canaryMintFormatOf('toString', 'uuid', []), ProveSandboxApiMisuseError)
  })

  it('booleanOperands formats admit numeric / alphanumeric only (no prototype keys)', () => {
    assert.deepEqual(normalizeBooleanOperandsMintOpts(), { format: 'numeric' })
    assert.deepEqual(normalizeBooleanOperandsMintOpts({ format: 'alphanumeric' }), {
      format: 'alphanumeric',
    })
    for (const format of ['hex', 'constructor', 7])
      assert.throws(() => normalizeBooleanOperandsMintOpts({ format }), ProveSandboxApiMisuseError)
  })

  it('kovo.http option keys are unchanged and unknown keys still fail closed', () => {
    assert.deepEqual([...KOVO_HTTP_OPTION_KEYS].sort(), [
      'body',
      'bodyBase64',
      'cookies',
      'csrf',
      'followRedirects',
      'form',
      'headers',
      'json',
      'method',
      'multipart',
      'query',
      'role',
      'skipOrigin',
      'url',
    ])
    assert.throws(
      () => normalizeProveHttpCall('a', { url: 'http://127.0.0.1/x', hasOwnProperty: 1 }),
      /unknown option key/,
    )
  })
})
