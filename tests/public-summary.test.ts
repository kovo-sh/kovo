import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type CaseRecord,
  isInsideRepo,
  parseCaseRecords,
  privateReport,
  publicSummary,
  writePrivateReport,
} from '../scripts/lib/public-summary.mts'

const REPO = resolve(fileURLToPath(import.meta.url), '..', '..')
const SCRIPT = join(REPO, 'scripts', 'lib', 'public-summary.mts')

const STRING_SENTINELS = [
  'zz-sentinel-app-slug-7f3a',
  '/zz-sentinel-route/7f3a/items',
  'zz-sentinel-host-7f3a.example.internal',
  'zz-sentinel-case-id-7f3a',
  'zz sentinel raw error string 7f3a',
  'zz_sentinel_family_7f3a',
  'zz_sentinel_kernel_token_7f3a',
] as const
const NUMERIC_SENTINELS = [48151623, 42424242, 31337077] as const

function rec(over: Partial<CaseRecord>): CaseRecord {
  return {
    caseId: STRING_SENTINELS[3],
    appSlug: STRING_SENTINELS[0],
    host: STRING_SENTINELS[2],
    route: STRING_SENTINELS[1],
    oracleFamily: 'impact',
    arm: 'provable',
    outcome: { kind: 'confirmed' },
    durationMs: NUMERIC_SENTINELS[0],
    seed: NUMERIC_SENTINELS[1],
    ...over,
  }
}

const RECORDS: readonly CaseRecord[] = [
  rec({}),
  rec({
    arm: 'decoy',
    outcome: { kind: 'rejected', reasonCode: 'probe_not_2xx', error: STRING_SENTINELS[4] },
  }),
  rec({
    arm: 'decoy',
    oracleFamily: 'dual_tenant_abac',
    outcome: { kind: 'confirmed' },
    seed: NUMERIC_SENTINELS[2],
  }),
  rec({ oracleFamily: STRING_SENTINELS[5], outcome: { kind: 'open', error: STRING_SENTINELS[4] } }),
  rec({
    outcome: { kind: 'rejected', reasonCode: STRING_SENTINELS[6], error: STRING_SENTINELS[4] },
    durationMs: 12,
  }),
]

function assertNoSentinels(label: string, text: string): void {
  for (const s of STRING_SENTINELS)
    assert.equal(text.split(s).length - 1, 0, `${label} leaked ${s}`)
  for (const n of NUMERIC_SENTINELS)
    assert.equal(text.split(String(n)).length - 1, 0, `${label} leaked ${n}`)
}

const scratch = mkdtempSync(join(tmpdir(), 'public-summary-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('publicSummary aggregate-only boundary', () => {
  it('emits 0 string/numeric sentinels across JSON, Markdown, and stdout', () => {
    const out = publicSummary(RECORDS)
    assertNoSentinels('json', out.json)
    assertNoSentinels('markdown', out.markdown)
    assertNoSentinels('stdout', out.stdout)
    assertNoSentinels('adt', JSON.stringify(out.summary))
  })

  it('counts by family, reject bucket, FP arm, and timing bucket', () => {
    const { summary } = publicSummary(RECORDS)
    assert.deepEqual(summary.totals, { records: 5, provable: 3, decoy: 2 })
    assert.deepEqual(summary.fp, {
      provableConfirmed: 1,
      provableMissed: 2,
      decoyFalsePositives: 1,
      decoyRejected: 1,
      decoyOpen: 0,
    })
    assert.deepEqual(
      summary.byOracleFamily.map(([k]) => k),
      ['impact', 'dual_tenant_abac'],
    )
    assert.deepEqual(summary.unregisteredFamily.provable, { confirmed: 0, rejected: 0, open: 1 })
    assert.deepEqual(summary.rejectBuckets, [['probe_not_2xx', 1]])
    assert.equal(summary.unregisteredRejectReasons, 1)
    assert.deepEqual(Object.fromEntries(summary.timing), {
      lt_1s: 1,
      lt_10s: 0,
      lt_60s: 0,
      lt_600s: 0,
      ge_600s: 4,
    })
    const json = JSON.parse(publicSummary(RECORDS).json)
    assert.equal(json.schema, 'kovo.public-summary/v1')
    assert.equal(json.fp.decoyFalsePositives, 1)
  })

  it('fails closed on malformed records without echoing values', () => {
    assert.throws(
      () => parseCaseRecords([{ ...rec({}), extra: STRING_SENTINELS[0] }]),
      (err: unknown) => err instanceof Error && !err.message.includes(STRING_SENTINELS[0]),
    )
    assert.throws(() => parseCaseRecords([{ ...rec({}), arm: STRING_SENTINELS[0] }]))
  })
})

describe('PrivateReport off-git sink', () => {
  it('refuses in-repo paths and writes off-git reports mode 0600 with full diagnostics', () => {
    assert.equal(isInsideRepo(join(REPO, 'reports', 'x.json')), true)
    assert.equal(isInsideRepo(join(scratch, 'x.json')), false)
    assert.throws(
      () => writePrivateReport(join(REPO, 'private-report.json'), privateReport(RECORDS)),
      /outside/,
    )
    const target = join(scratch, 'private.json')
    writePrivateReport(target, privateReport(RECORDS))
    assert.equal(statSync(target).mode & 0o777, 0o600)
    assert.ok(readFileSync(target, 'utf8').includes(STRING_SENTINELS[0]))
  })
})

describe('public-summary CLI (real process)', () => {
  const recordsPath = join(scratch, 'records.json')
  writeFileSync(recordsPath, JSON.stringify(RECORDS))

  for (const format of ['json', 'md', 'stdout'] as const) {
    it(`--format ${format} emits no sentinels`, () => {
      const r = spawnSync(
        process.execPath,
        [SCRIPT, '--records', recordsPath, '--format', format],
        {
          encoding: 'utf8',
          timeout: 5_000,
        },
      )
      assert.equal(r.status, 0, r.stderr)
      assert.ok(r.stdout.includes('kovo.public-summary/v1'))
      assertNoSentinels(`cli ${format}`, r.stdout)
      assertNoSentinels(`cli ${format} stderr`, r.stderr)
    })
  }

  it('writes --private-report off-git and rejects an in-repo path with exit 2', () => {
    const priv = join(scratch, 'cli-private.json')
    const ok = spawnSync(
      process.execPath,
      [SCRIPT, '--records', recordsPath, '--private-report', priv],
      {
        encoding: 'utf8',
        timeout: 5_000,
      },
    )
    assert.equal(ok.status, 0, ok.stderr)
    assert.ok(readFileSync(priv, 'utf8').includes(STRING_SENTINELS[2]))
    const bad = spawnSync(
      process.execPath,
      [SCRIPT, '--records', recordsPath, '--private-report', join(REPO, 'leak.json')],
      { encoding: 'utf8', timeout: 5_000 },
    )
    assert.equal(bad.status, 2)
    assert.equal(bad.stdout, '')
    assertNoSentinels('cli rejected', bad.stdout + bad.stderr)
  })
})
