/**
 * Proof-GT live accounting contract (PROOF-GT-LIVE-ACCOUNTING a+b+c): Foundry-shaped `VULN-NNN` findings join their
 * `DECOY-NNN` clean twins through `pairedFindingIds` (either spelling); a confirming twin is `twin_confirmed` and
 * credits 0 under `--fail-on-fp`; a legacy bundle whose decoys carry no joinable id raises `ZERO_TWIN_KEY_OVERLAP`
 * (stdout + `ACCOUNTING_BROKEN` live-doc banner; exit 1 only under `--fail-on-accounting-broken`); self-twinned
 * oracles are `eligible_self_twin`, credited only while the decoy gate passes; and stale / undatable archives get a
 * `STALE CASSETTE ARCHIVE` banner. Real `proof-gt-replay` processes over loopback-free temp cassette files.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { cassette, MEMBER_FP, OWNER_FP } from './helpers/proof-gt-rbac-cassette.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { bundleProvenance, staleness } from '../scripts/lib/proof-gt-bundle-provenance.mts'
import { parseProofGtCassette } from '../scripts/lib/proof-gt-cassette.mts'
import { pairAccounting, type PairRow } from '../scripts/lib/proof-gt-pair-accounting.mts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts')
const HOUR = 3_600_000
const FRESH = new Date(Date.now() - HOUR).toISOString()

const vuln = (extra: Record<string, unknown> = {}) =>
  cassette('foundry-case-001', false, OWNER_FP, {
    findingId: 'CASE-001',
    recordedAt: FRESH,
    ...extra,
  })
const decoy = (ownerSibFp: string, extra: Record<string, unknown> = {}) =>
  cassette('foundry-twin-001', true, ownerSibFp, {
    findingId: 'TWIN-001',
    recordedAt: FRESH,
    ...extra,
  })

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'proof-gt-contract-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Replay `rows` through the real CLI; returns exit status, stdout/stderr, the JSON report, and the live doc. */
async function replay(t: TestContext, rows: readonly object[], flags: readonly string[] = []) {
  const dir = scratch(t)
  const path = join(dir, 'cassettes.jsonl')
  writeFileSync(path, `${rows.map(r => JSON.stringify(r)).join('\n')}\n`)
  const json = join(dir, 'report.json')
  const md = join(dir, 'live.md')
  const r = await spawnAsync(
    t,
    process.execPath,
    [CLI, '--cassettes', path, '--json', json, '--write-live-md', md, ...flags],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  assert.notEqual(r.status, 2, r.stderr)
  return { ...r, rep: JSON.parse(readFileSync(json, 'utf8')), md: readFileSync(md, 'utf8') }
}

/** Real CLI replays are independent processes: run them concurrently to stay a fast worker-gate canary. */
describe('proof-gt-replay CLI accounting contract', { concurrency: true }, () => {
  it('Foundry CASE-001 + TWIN-001 (pairedFindingIds) -> eligible, provable 1, fresh stamped bundle', async t => {
    const camel = await replay(
      t,
      [vuln(), decoy(MEMBER_FP, { pairedFindingIds: ['CASE-001'] })],
      ['--fail-on-fp'],
    )
    const snake = await replay(t, [vuln(), decoy(MEMBER_FP, { paired_finding_ids: ['CASE-001'] })])
    for (const r of [camel, snake]) {
      assert.equal(r.status, 0, r.stderr)
      assert.equal(r.rep.pairs.eligible, 1)
      assert.equal(r.rep.provable0fp, 1)
      assert.deepEqual(r.rep.provableBreakdown, { externalPaired: 1, selfTwinned: 0 })
      assert.equal(r.rep.accountingHealth.status, 'ok')
      assert.equal(r.rep.accountingHealth.externalKeyOverlap, 1)
      assert.equal(r.rep.provenance.recorded.kind, 'stamped')
      assert.doesNotMatch(r.md, /STALE CASSETTE ARCHIVE|ACCOUNTING_BROKEN/)
      assert.match(
        r.md,
        /Provable at 0 FP: \*\*1 \/ 1\*\* \(100%\) = 1 external-paired \+ 0 self-twinned/,
      )
      assert.match(r.md, /- Bundle provenance: Cohort unstamped; Recorded /)
    }
  })

  it('a confirming TWIN-001 is twin_confirmed: fpP0 1, provable 0, --fail-on-fp exits 1', async t => {
    const r = await replay(
      t,
      [vuln(), decoy(OWNER_FP, { pairedFindingIds: ['CASE-001'] })],
      ['--fail-on-fp'],
    )
    assert.equal(r.status, 1, r.stdout)
    assert.equal(r.rep.pairs.twin_confirmed, 1)
    assert.equal(r.rep.fpP0, 1)
    assert.equal(r.rep.provable0fp, 0)
    assert.match(r.stderr, /0\.0% FP gate failed/)
  })

  it('legacy TWIN-001 without pairedFindingIds -> ZERO_TWIN_KEY_OVERLAP banner; exit 1 only when asked', async t => {
    const rows = [vuln(), decoy(MEMBER_FP)]
    const warn = await replay(t, rows, ['--fail-on-fp'])
    assert.equal(warn.status, 0, warn.stderr)
    assert.equal(warn.rep.accountingHealth.status, 'zero_twin_key_overlap')
    assert.equal(warn.rep.accountingHealth.externalKeyOverlap, 0)
    assert.equal(warn.rep.pairs.twin_absent, 1)
    assert.match(warn.stdout, /^ACCOUNTING_BROKEN: ZERO_TWIN_KEY_OVERLAP/m)
    assert.match(warn.md, /^> \[!CAUTION\] ACCOUNTING_BROKEN: ZERO_TWIN_KEY_OVERLAP/m)
    const fail = await replay(t, rows, ['--fail-on-accounting-broken'])
    assert.equal(fail.status, 1, fail.stdout)
    assert.match(fail.stderr, /ACCOUNTING_BROKEN: ZERO_TWIN_KEY_OVERLAP/)
  })

  it('a 12h-old archive renders the STALE banner; --max-age-hours widens the window', async t => {
    const old = new Date(Date.now() - 12 * HOUR).toISOString()
    const rows = [
      vuln({ recordedAt: old }),
      decoy(MEMBER_FP, { pairedFindingIds: ['CASE-001'], recordedAt: old }),
    ]
    const stale = await replay(t, rows)
    assert.match(
      stale.md,
      /^> \[!WARNING\] STALE CASSETTE ARCHIVE: the replayed bundle is 12(\.\d)?h old \(max 6h\)/m,
    )
    const widened = await replay(t, rows, ['--max-age-hours', '24'])
    assert.doesNotMatch(widened.md, /STALE CASSETTE ARCHIVE/)
  })
})

const row = (
  o: Partial<PairRow> & Pick<PairRow, 'caseId' | 'kernelOracle' | 'isDecoy'>,
): PairRow => ({
  app: 'app-alpha',
  findingId: o.caseId,
  pairedFindingIds: [],
  verdictKind: o.isDecoy ? 'rejected' : 'confirmed',
  ...o,
})

test('self-twinned browser_exec / header_contract / terminal: eligible_self_twin, credited only at fpP0 0', () => {
  const selfTwins = (['browser_exec', 'header_contract', 'terminal'] as const).map(kernelOracle =>
    row({ caseId: `HE-${kernelOracle}`, kernelOracle, isDecoy: false }),
  )
  const ok = pairAccounting(selfTwins)
  assert.deepEqual(
    ok.dispositions.map(d => d?.kind),
    ['eligible_self_twin', 'eligible_self_twin', 'eligible_self_twin'],
  )
  assert.equal(ok.provable0fp, 3)
  assert.deepEqual(ok.provableBreakdown, { externalPaired: 0, selfTwinned: 3 })
  assert.equal(ok.accountingHealth.status, 'ok')
  assert.equal(ok.accountingHealth.selfTwinnedEligible, 3)

  const fpDecoy = row({
    caseId: 'TWIN-009',
    kernelOracle: 'tenancy_canary',
    isDecoy: true,
    verdictKind: 'confirmed',
  })
  const fp = pairAccounting([...selfTwins, fpDecoy])
  assert.equal(fp.gate.fpP0, 1)
  assert.equal(fp.accountingHealth.selfTwinnedEligible, 3)
  assert.equal(fp.provable0fp, 0)
  assert.deepEqual(fp.credited, [false, false, false, false])

  // A self-twinned oracle WITH a linked external decoy is judged by that decoy, never by its in-snapshot twin.
  const linked = pairAccounting([
    selfTwins[0]!,
    row({
      caseId: 'TWIN-010',
      kernelOracle: 'browser_exec',
      isDecoy: true,
      verdictKind: 'unreplayable',
      pairedFindingIds: ['HE-browser_exec'],
    }),
  ])
  assert.deepEqual(linked.dispositions[0], { kind: 'twin_unreplayable', unreplayableTwins: 1 })
  assert.equal(linked.provable0fp, 0)
})

test('one decoy pairing several findings credits each; an intra-tenant finding without a twin is twin_absent', () => {
  const acct = pairAccounting([
    row({ caseId: 'CASE-001', kernelOracle: 'access_control', isDecoy: false }),
    row({ caseId: 'CASE-002', kernelOracle: 'access_control', isDecoy: false }),
    row({ caseId: 'CASE-003', kernelOracle: 'intra_tenant_rbac_bfla', isDecoy: false }),
    row({
      caseId: 'TWIN-001',
      kernelOracle: 'access_control',
      isDecoy: true,
      pairedFindingIds: ['CASE-001', 'CASE-002'],
    }),
  ])
  assert.deepEqual(
    acct.dispositions.map(d => d?.kind ?? null),
    ['eligible', 'eligible', 'twin_absent', null],
  )
  assert.equal(acct.accountingHealth.externalKeyOverlap, 2)
  assert.equal(acct.provable0fp, 2)
})

test('cassette ingest: snake/camel paired ids normalize, disagreement and bad stamps fail closed', () => {
  const base = { ...vuln(), isDecoy: true }
  assert.deepEqual(
    parseProofGtCassette({ ...base, paired_finding_ids: ['CASE-001'] }, 'x').pairedFindingIds,
    ['CASE-001'],
  )
  assert.throws(
    () =>
      parseProofGtCassette(
        { ...base, pairedFindingIds: ['CASE-001'], paired_finding_ids: ['CASE-002'] },
        'x',
      ),
    /disagree/,
  )
  assert.throws(
    () => parseProofGtCassette({ ...base, paired_finding_ids: [''] }, 'x'),
    /array of non-empty strings/,
  )
  assert.throws(
    () => parseProofGtCassette({ ...base, recordedAt: 'yesterday-ish' }, 'x'),
    /parseable timestamp/,
  )
  const legacy = parseProofGtCassette({ ...base, recordedAt: undefined }, 'x')
  assert.equal(legacy.recordedAt, undefined)
  assert.equal(legacy.pairedFindingIds, undefined)
})

test('bundle provenance: HTTP Date fallback, undatable rows are stale, distinct stamps listed', () => {
  const at = Date.parse('2026-12-16T00:00:00Z')
  const p = bundleProvenance([
    {
      guardianSha: 'g1',
      foundrySha: 'f1',
      cohort: 'heldout',
      recorded: { kind: 'stamped', atMs: at },
    },
    {
      guardianSha: 'g1',
      foundrySha: null,
      cohort: null,
      recorded: { kind: 'http_date', oldestMs: at - HOUR, newestMs: at },
    },
  ])
  assert.deepEqual(p, {
    guardianShas: ['g1'],
    foundryShas: ['f1'],
    cohorts: ['heldout'],
    recorded: {
      kind: 'http_date',
      oldest: '2026-12-15T23:00:00.000Z',
      newest: '2026-12-16T00:00:00.000Z',
    },
  })
  assert.deepEqual(staleness(p, at + 6 * HOUR, 6), { stale: true, ageHours: 7, maxAgeHours: 6 })
  const undatable = bundleProvenance([
    { guardianSha: null, foundrySha: null, cohort: null, recorded: { kind: 'unknown' } },
  ])
  assert.deepEqual(staleness(undatable, at, 6), { stale: true, ageHours: null, maxAgeHours: 6 })
})
