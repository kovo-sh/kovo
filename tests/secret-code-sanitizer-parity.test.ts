/**
 * One secret-free code sanitizer across the read-only forensics scripts: `scripts/lib/secret-code-sanitizer.mts` is the
 * single credential-token rule that `sqlite-funnel-reader.sanitizeCode`, `recall-factory.sanitizeCode` and
 * `kovo-why.safeCode` all apply, pinned directly and through a real `recall-death-map.mjs` process over a real sqlite.
 *
 * Credential-shaped values are assembled at runtime from synthetic parts so repository secret scanners never see them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { safeCode } from '../scripts/kovo-why.ts'
import {
  isCredentialShapedCode,
  sanitizeSecretFreeCode,
} from '../scripts/lib/secret-code-sanitizer.mts'

type CodeFn = (value: unknown) => string | null

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const importScript = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as { sanitizeCode: CodeFn }
const reader = await importScript('scripts/lib/sqlite-funnel-reader.mjs')
const factory = await importScript('scripts/recall-factory.mjs')

const CREDENTIAL_CODES: ReadonlyArray<readonly [string, string]> = [
  [
    'GitHub classic token (ghp_ + 36 alphanumerics)',
    `${'gh'}p_${'a1B2c3D4e5'.repeat(3)}${'F6g7H8'}`,
  ],
  ['AWS access key id', `${'AK'}IA${'ABCDEFGHIJKLMNOP'}`],
  ['JWT header segment', `${'ey'}JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`],
  ['compact JWT', `${'ey'}JhbGciOiJIUzI1NiJ9.${'ey'}JzdWIiOiJrb3ZvVEVTVCJ9.c2lnbmF0dXJl`],
]

describe('secret-free code sanitizer parity across forensics scripts', () => {
  const surfaces: ReadonlyArray<readonly [string, CodeFn]> = [
    ['secret-code-sanitizer.sanitizeSecretFreeCode', v => sanitizeSecretFreeCode(v, null)],
    ['sqlite-funnel-reader.sanitizeCode', reader.sanitizeCode],
    ['recall-factory.sanitizeCode', factory.sanitizeCode],
    ['kovo-why.safeCode', safeCode],
  ]

  it('every surface rejects credential tokens identically', () => {
    for (const [label, token] of CREDENTIAL_CODES) {
      assert.equal(token.length >= 20, true, label)
      assert.equal(isCredentialShapedCode(token), true, label)
      for (const [surface, fn] of surfaces)
        assert.equal(fn(token), 'redacted', `${surface} leaked ${label}`)
    }
    assert.equal(CREDENTIAL_CODES[0]![1].length, 40)
  })

  it('identifier-shaped codes stay readable on every surface', () => {
    for (const code of [
      'kernel_verdict_rejected',
      'missing_premise',
      'tenant_read',
      'v9.option7',
    ]) {
      assert.equal(isCredentialShapedCode(code), false, code)
      for (const [surface, fn] of surfaces)
        assert.equal(fn(code), code, `${surface} over-redacted ${code}`)
    }
  })

  it('recall-factory keeps its absent-value fallback through the shared wrapper', () => {
    const wrapped = factory.sanitizeCode as (
      value: unknown,
      fallback?: string | null,
    ) => string | null
    assert.equal(wrapped(undefined), 'unknown')
    assert.equal(wrapped('', null), null)
    assert.equal(sanitizeSecretFreeCode(undefined, 'fallback'), 'fallback')
  })
})

describe('recall-death-map real process: credential-shaped lead codes never reach stdout', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-secret-code-sanitizer-'))
  after(() => rmSync(root, { recursive: true, force: true }))

  it('folds a credential-shaped reject code to `redacted`', () => {
    const dbPath = join(root, 'kovo.sqlite')
    const db = new DatabaseSync(dbPath)
    db.exec(`CREATE TABLE verification_leads (id TEXT PRIMARY KEY, oracle TEXT NOT NULL, reject_code TEXT,
      superseded_by_finding_id TEXT, operator_disposition TEXT NOT NULL DEFAULT 'open')`)
    const lead = db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?, ?, ?)')
    CREDENTIAL_CODES.forEach(([, token], i) =>
      lead.run(`l${i}`, 'tenant_read', token, null, 'open'),
    )
    db.close()

    const manifest = writeRecallCorpusManifest(root, { app: 'train' })
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts/recall-death-map.mjs'),
        '--sqlite',
        `app=${dbPath}`,
        '--corpus-manifest',
        manifest,
        '--json',
      ],
      { encoding: 'utf8', timeout: 5000 },
    )
    assert.equal(r.status, 0, r.stderr)
    for (const [label, token] of CREDENTIAL_CODES)
      assert.equal(r.stdout.includes(token), false, label)
    const leads = (
      JSON.parse(r.stdout).targets[0].rejectionHistogram as Array<Record<string, unknown>>
    ).filter(x => x.stage === 'lead')
    assert.deepEqual(
      leads.map(x => [x.oracle, x.reasonCode, x.count]),
      [['tenant_read', 'redacted', 4]],
    )
  })
})
