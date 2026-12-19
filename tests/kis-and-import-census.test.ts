/**
 * c111 W0-D `G0` census: the REAL `scripts/c111-kis-and-import-census.mts` process over a tiny hermetic cassette bundle
 * (one confirming ground-truth capsule + its paired, rejecting clean twin) prints all five sections, writes the
 * `--json` report, keeps target slugs off stdout, and fails closed (exit 2) on a missing bundle.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import { cassette, MEMBER_FP, OWNER_FP } from './helpers/proof-gt-rbac-cassette.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'c111-kis-and-import-census.mts')

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c111-census-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const run = (t: TestContext, args: readonly string[]) =>
  spawnAsync(t, process.execPath, [SCRIPT, ...args], { cwd: REPO_ROOT, signal: t.signal })

test('census prints all five G0 sections and writes a deterministic --json report', async t => {
  const dir = scratch(t)
  const bundle = join(dir, 'bundle.jsonl.gz')
  const records = [
    cassette('case-tp', false, OWNER_FP),
    cassette('case-decoy', true, MEMBER_FP, { pairedFindingIds: ['finding-1'] }),
  ]
  writeFileSync(bundle, gzipSync(records.map(r => JSON.stringify(r)).join('\n') + '\n'))
  const out = join(dir, 'census.json')
  const res = await run(t, ['--cassettes', bundle, '--json', out])
  assert.equal(res.status, 0, res.stderr)
  for (const heading of [
    '1. KIS v2->v3 upcast',
    '2. Cassette reconciliation',
    '3. victim_object_binding_missing',
    '4. Off-wire RBAC Tier 1a',
    '5. Frozen authz monolith imports',
  ]) {
    assert.ok(res.stdout.includes(heading), heading)
  }
  assert.ok(!res.stdout.includes('app-alpha'), 'target slugs never reach stdout')

  const report = JSON.parse(readFileSync(out, 'utf8'))
  assert.equal(report.schema, 'kovo.c111-g0-census/v1')
  assert.deepEqual(
    [
      report.upcastParity.upcast,
      report.upcastParity.sha256Errors,
      report.upcastParity.digestMismatches,
      report.upcastParity.verdictDiffs,
      report.upcastParity.parity,
    ],
    [2, 0, 0, 0, true],
  )
  const rec = report.reconciliation
  assert.equal(rec.targetCount, 1)
  assert.equal(rec.reconciled, true)
  assert.deepEqual(rec.dispositions, { 'decoy:rejected': 1, 'gt:eligible': 1 })
  assert.equal(rec.provable0fp, 1)
  assert.equal(rec.decoyConfirmed, 0)
  assert.equal(rec.targets[0].app, 'app-alpha', 'slugs only in an out-of-repo --json report')
  assert.deepEqual(report.bindingPartition.partition, { B1: 0, B2: 0, B3: 0, B4: 0 })
  assert.equal(report.offWireRbacTier1a.cassettes.confirmedGroundTruth, 0)
  assert.equal(report.offWireRbacTier1a.parityCorpus.authority, 'kernel-parity-pin')

  const freeze = JSON.parse(
    readFileSync(join(REPO_ROOT, 'scripts', 'legacy-oracle-freeze.json'), 'utf8'),
  ) as {
    files: Array<{ file: string; replacement: string }>
  }
  const authz = freeze.files
    .filter(f => f.replacement.includes('settleCausalAuthz'))
    .map(f => f.file)
    .sort()
  const imports = report.monolithImports
  assert.deepEqual(
    imports.perMonolith.map((m: { file: string }) => m.file),
    authz,
  )
  assert.ok(
    imports.totals['src/server/kernel/'].sites > 0,
    'the kernel still imports its frozen monoliths',
  )

  // Deterministic: a second run over the same inputs yields a byte-identical report.
  const again = join(dir, 'again.json')
  assert.equal((await run(t, ['--cassettes', bundle, '--json', again])).status, 0)
  assert.equal(readFileSync(again, 'utf8'), readFileSync(out, 'utf8'))
})

test('census fails closed with exit 2 on a missing bundle or an unknown flag', async t => {
  const dir = scratch(t)
  const missing = await run(t, ['--cassettes', join(dir, 'absent.jsonl.gz')])
  assert.equal(missing.status, 2)
  assert.match(missing.stderr, /cassette bundle not found/)
  const bad = await run(t, ['--bogus'])
  assert.equal(bad.status, 2)
  assert.match(bad.stderr, /usage:/)
})
