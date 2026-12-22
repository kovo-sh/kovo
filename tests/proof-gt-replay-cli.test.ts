/**
 * `scripts/proof-gt-replay.mts` real-process contract: recorded Proof-GT cassettes (plain `.jsonl` and gzipped
 * `.jsonl.gz`) replay through the untouched `createKernel()` replay path; a TP finding confirms, its clean-twin decoy
 * rejects (`fpP0: 0`), `--fail-on-fp` exits 1 on a confirming decoy, and `--bucket` / `--baseline` / `--write-live-md`
 * behave end to end; the retired raw `--export-parity` flag is refused (recall seeds enter git only as
 * closed-vocabulary TP scenarios: `scripts/proof-gt-distill.mts`); `--jobs N` forked replay is byte-identical to
 * `--jobs 1`; `--write-live-md` defaults to one streamed, heap-bounded replay process (and, when the real bundle is synced, stays under its memory cap); and
 * `scripts/sync-proof-gt-cassettes.sh` rsyncs the bundle to every non-local pool node (ssh/rsync PATH shims).
 * `--compare-tenancy-causal` replays recorded v1 tenancy cassettes through legacy AND the causal effect side by side.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { spawnAsync } from './helpers/spawn-async.ts'
import { cassette, MEMBER_FP, OWNER_FP, rbacInput } from './helpers/proof-gt-rbac-cassette.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  anonAllowedTwin,
  corpusTenancyV1Input,
  missingControlTwin,
  TENANCY_READ_TP,
  TENANCY_WRITE_TP,
  tenancyV1Cassette,
} from './helpers/legacy-tenancy-v1-cassette.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts')
const TP = cassette('alpha-tp', false, OWNER_FP, {
  baselineVerdict: 'rejected',
  baselineRejectReason: 'old_veto',
})
const DECOY = cassette('alpha-decoy', true, MEMBER_FP, {
  baselineVerdict: 'rejected',
  baselineRejectReason: 'x',
})
const FP_DECOY = { ...cassette('alpha-fp-decoy', true, OWNER_FP), findingId: 'finding-2' }

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'proof-gt-replay-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const jsonl = (rows: readonly object[]): string =>
  `${rows.map(r => JSON.stringify(r)).join('\n')}\n`
const run = (t: TestContext, args: readonly string[], env: NodeJS.ProcessEnv = process.env) =>
  spawnAsync(t, process.execPath, [CLI, ...args], { cwd: REPO_ROOT, signal: t.signal, env })
const readJson = (p: string): Record<string, any> => JSON.parse(readFileSync(p, 'utf8'))

/**
 * Every case below owns its own `mkdtemp` dir and only reads the shared fixtures, so cases (and the independent CLI runs
 * inside a case) run concurrently; the 160 MB memory-cap case stays serial after this group.
 */
describe('proof-gt-replay CLI (independent cases)', { concurrency: true }, () => {
  test('fixtures: the TP capsule confirms and its clean twin rejects under the live kernel', () => {
    assert.equal(evaluateIntraTenantRbac(rbacInput(OWNER_FP)).confirmed, true)
    assert.equal(evaluateIntraTenantRbac(rbacInput(MEMBER_FP)).confirmed, false)
  })

  test('gzipped jsonl: TP confirms, decoy rejects, fpP0 0, exit 0, live md written atomically', async t => {
    const dir = scratch(t)
    const path = join(dir, 'cassettes.jsonl.gz')
    writeFileSync(path, gzipSync(jsonl([TP, DECOY])))
    const out = join(dir, 'report.json')
    const md = join(dir, 'md', 'proof-gt-loop.md')
    const r = await run(t, [
      '--cassettes',
      path,
      '--json',
      out,
      '--write-live-md',
      md,
      '--fail-on-fp',
    ])
    assert.equal(r.status, 0, r.stderr)
    const rep = readJson(out)
    assert.equal(rep.schema, 'proof_gt_replay_report_v2')
    assert.equal(rep.provable0fp, 1)
    assert.equal(rep.totalFindings, 1)
    assert.equal(rep.ceilingPct, 100)
    assert.equal(rep.decoysChecked, 1)
    assert.equal(rep.fpP0, 0)
    assert.equal(rep.explicitlyRejectedTwins, 1)
    assert.equal(rep.gatePassed, true)
    assert.equal(rep.pairs.eligible, 1)
    assert.equal(typeof rep.elapsedMs, 'number')
    assert.deepEqual(rep.byVulnClass.bfla, { findings: 1, provable: 1, passRatePct: 100 })
    // C105 M7: informational arm demand via the production auto-armer plan resolver (never a gate).
    assert.equal(rep.armDemandCoverage.informational, true)
    assert.deepEqual(rep.armDemandCoverage.arms.intra_tenant_rbac, {
      findings: 1,
      confirmedFindings: 1,
      rejectedFindings: 0,
      decoys: 1,
      anonControlArmed: 2,
    })
    assert.equal(rep.armDemandCoverage.planCounters['coding_prove.auto_armer.plan_resolved'], 2)
    assert.match(r.stdout, /armDemand \(informational, findings\/twins\): intra_tenant_rbac=1\/1 /)
    const decoyRow = rep.cases.find((c: { caseId: string }) => c.caseId === 'alpha-decoy')
    assert.equal(decoyRow.confirmed, false)
    assert.equal(typeof decoyRow.rejectReason, 'string')
    const text = readFileSync(md, 'utf8')
    assert.match(text, /Proof-GT Ceiling Burn-Down/)
    assert.match(text, /fpP0 = 0/)
    assert.match(text, /## Auto-armer demand \(informational\)/)
    assert.deepEqual(readdirSync(join(dir, 'md')), ['proof-gt-loop.md'])
  })

  test('--fail-on-fp exits 1 and lists every confirming decoy', async t => {
    const dir = scratch(t)
    const path = join(dir, 'cassettes.jsonl')
    writeFileSync(path, jsonl([TP, DECOY, FP_DECOY]))
    const r = await run(t, ['--cassettes', path, '--fail-on-fp'])
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stdout, /FP_DECOY alpha-fp-decoy oracle=intra_tenant_rbac_bfla/)
    assert.match(r.stdout, /fpP0=1/)
  })

  test('a confirmed TP with no clean twin is never provable at 0 FP (twin_absent)', async t => {
    const dir = scratch(t)
    const path = join(dir, 'tp-only.jsonl')
    writeFileSync(path, jsonl([TP]))
    const out = join(dir, 'report.json')
    const r = await run(t, ['--cassettes', path, '--json', out, '--fail-on-fp'])
    assert.equal(r.status, 0, r.stderr)
    const rep = readJson(out)
    assert.equal(rep.provable0fp, 0)
    assert.equal(rep.pairs.twin_absent, 1)
    assert.equal(rep.pairs.eligible, 0)
    assert.equal(rep.cases[0].verdictKind, 'confirmed')
  })

  test('ACCOUNTING_BROKEN (no finding joins any decoy) exits 1 with no opt-in flag; the opt-in flag is gone', async t => {
    const dir = scratch(t)
    const path = join(dir, 'unjoined.jsonl')
    writeFileSync(path, jsonl([TP, { ...DECOY, findingId: 'finding-unjoined' }]))
    for (const args of [
      ['--cassettes', path],
      ['--cassettes', path, '--fail-on-fp'],
    ]) {
      const r = await run(t, args)
      assert.equal(r.status, 1, `${args.join(' ')}: ${r.stderr}`)
      assert.match(r.stdout, /ACCOUNTING_BROKEN: ZERO_TWIN_KEY_OVERLAP/)
      assert.match(r.stderr, /proof-gt-replay: ACCOUNTING_BROKEN/)
    }
    const retired = await run(t, ['--cassettes', path, '--fail-on-accounting-broken'])
    assert.equal(retired.status, 64, retired.stderr)
  })

  test('fails closed (host-fault exit 75, no verdict) on malformed JSON and unsupported schema', async t => {
    const dir = scratch(t)
    const bad = join(dir, 'bad.jsonl')
    writeFileSync(bad, `${JSON.stringify(TP)}\n{not json\n`)
    const v2 = join(dir, 'v2.jsonl')
    writeFileSync(v2, jsonl([{ ...TP, schema: 'proof_gt_cassette_v2' }]))
    const [r1, r2] = await Promise.all([run(t, ['--cassettes', bad]), run(t, ['--cassettes', v2])])
    assert.equal(r1.status, 75)
    assert.match(r1.stderr, /malformed JSON/)
    assert.equal(r2.status, 75)
    assert.match(r2.stderr, /unsupported cassette schema/)
  })

  test('--bucket filter and --baseline delta over a .json directory; raw --export-parity is refused', async t => {
    const dir = scratch(t)
    const cdir = join(dir, 'cassettes')
    mkdirSync(cdir)
    writeFileSync(join(cdir, 'a-tp.json'), JSON.stringify(TP))
    writeFileSync(join(cdir, 'b-decoy.json.gz'), gzipSync(JSON.stringify(DECOY)))
    const bucketed = join(dir, 'bucket.json')
    const baseline = join(dir, 'baseline.json')
    writeFileSync(
      baseline,
      JSON.stringify({
        schema: 'proof_gt_replay_report_v2',
        cases: [{ caseId: 'alpha-tp', confirmed: false }],
      }),
    )
    const out = join(dir, 'report.json')
    const parity = join(dir, 'parity')
    const [rb, r, raw] = await Promise.all([
      run(t, ['--cassettes', cdir, '--bucket', 'old_veto', '--json', bucketed]),
      run(t, ['--cassettes', cdir, '--baseline', baseline, '--json', out]),
      run(t, ['--cassettes', cdir, '--baseline', baseline, '--export-parity', parity]),
    ])
    assert.equal(rb.status, 0, rb.stderr)
    assert.equal(readJson(bucketed).replayed, 1)
    assert.equal(readJson(bucketed).cassettesLoaded, 2)

    assert.equal(r.status, 0, r.stderr)
    const rep = readJson(out)
    assert.deepEqual(rep.delta.newlyUnlocked, ['alpha-tp'])
    assert.deepEqual(rep.delta.regressed, [])
    assert.deepEqual(rep.delta.newFpDecoys, [])
    assert.equal(rep.parityExport, undefined)

    assert.equal(raw.status, 64, raw.stdout)
    assert.match(raw.stderr, /Unknown option '--export-parity'/)
    assert.equal(existsSync(parity), false)
  })

  test('zero-flag default resolves $KOVO_PROOF_GT_CASSETTES_DIR/latest.jsonl.gz', async t => {
    const dir = scratch(t)
    writeFileSync(join(dir, 'latest.jsonl.gz'), gzipSync(jsonl([TP, DECOY])))
    const out = join(dir, 'report.json')
    const env = { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: dir }
    const r = await run(t, ['--fail-on-fp', '--json', out], env)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(readJson(out).cassettes, join(dir, 'latest.jsonl.gz'))
    assert.equal(readJson(out).replayed, 2)
  })

  test('--target matches an app or a reject bucket; 0 matches warns on stderr', async t => {
    const dir = scratch(t)
    const path = join(dir, 'c.jsonl')
    const other = { ...TP, caseId: 'beta-tp', app: 'app-b', baselineRejectReason: 'other' }
    writeFileSync(path, jsonl([TP, DECOY, other]))
    const [byApp, byBucket, none] = await Promise.all(
      [['app-b'], ['old_veto'], ['no-such-target']].map(([target]) =>
        run(t, ['--cassettes', path, '--target', target!, '--json', join(dir, `${target}.json`)]),
      ),
    )
    assert.equal(byApp!.status, 0, byApp!.stderr)
    assert.deepEqual(
      readJson(join(dir, 'app-b.json')).cases.map((c: { caseId: string }) => c.caseId),
      ['beta-tp'],
    )
    assert.doesNotMatch(byApp!.stderr, /WARNING/)
    assert.equal(byBucket!.status, 0, byBucket!.stderr)
    assert.deepEqual(
      readJson(join(dir, 'old_veto.json')).cases.map((c: { caseId: string }) => c.caseId),
      ['alpha-tp'],
    )
    assert.equal(none!.status, 0, none!.stderr)
    assert.match(none!.stderr, /WARNING: --target "no-such-target" matched 0 of 3 cassette\(s\)/)
  })

  test('--summary keeps headline, pairs, delta and FP_DECOY lines; drops histogram lines', async t => {
    const dir = scratch(t)
    const path = join(dir, 'c.jsonl')
    writeFileSync(path, jsonl([TP, DECOY, FP_DECOY]))
    const baseline = join(dir, 'baseline.json')
    writeFileSync(baseline, JSON.stringify({ schema: 'proof_gt_replay_report_v2', cases: [] }))
    const r = await run(t, ['--cassettes', path, '--summary', '--baseline', baseline])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^proof-gt-replay: provable0fp=/)
    assert.match(r.stdout, /\npairs: /)
    assert.match(r.stdout, /\ndelta: newlyUnlocked=/)
    assert.match(r.stdout, /FP_DECOY alpha-fp-decoy oracle=/)
    assert.doesNotMatch(r.stdout, /bucket |provable0fp breakdown|armDemand/)
  })

  test('usage (64) / host-fault (75) stderr: Usage line only on CLI argument errors, never after a runtime/cassette error', async t => {
    const dir = scratch(t)
    const bad = join(dir, 'bad.jsonl')
    writeFileSync(bad, '{not json\n')
    const [missing, unknown, invalid, unreadable] = await Promise.all([
      run(t, [], { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: join(dir, 'empty-default') }),
      run(t, ['--cassettes', dir, '--bogus']),
      run(t, ['--cassettes', bad]),
      run(t, ['--cassettes', join(dir, 'absent.jsonl')]),
    ])
    assert.equal(missing.status, 64, missing.stdout)
    assert.match(
      missing.stderr,
      /^proof-gt-replay: no --cassettes given and default bundle .*empty-default\/latest\.jsonl\.gz does not exist .*sync-proof-gt-cassettes\.sh.*\nUsage: /,
    )
    assert.equal(unknown.status, 64, unknown.stdout)
    assert.match(
      unknown.stderr,
      /Unknown option '--bogus'[^]*\nUsage: node scripts\/proof-gt-replay\.mts /,
    )
    assert.equal(invalid.status, 75, invalid.stdout)
    assert.match(invalid.stderr, /^proof-gt-replay: .*malformed JSON.*\n$/)
    assert.doesNotMatch(invalid.stderr, /Usage:/)
    assert.equal(unreadable.status, 75, unreadable.stdout)
    assert.match(unreadable.stderr, /^proof-gt-replay: /)
    assert.doesNotMatch(unreadable.stderr, /Usage:/)
  })

  /** Report JSON minus the only non-deterministic field (walltime). */
  const stableReport = (p: string): string => {
    const { elapsedMs: _elapsed, ...rest } = readJson(p)
    return JSON.stringify(rest)
  }

  /** >= 16 records (the in-process threshold), so replay runs in forked heap-bounded replay processes. */
  function bundle(): object[] {
    const out: object[] = [TP, DECOY, FP_DECOY]
    for (let i = 0; out.length < 18; i++) out.push({ ...DECOY, caseId: `alpha-decoy-${i}` })
    return out
  }

  test('--jobs 2 replay processes: byte-identical scorecard and --fail-on-fp exit vs --jobs 1', async t => {
    const dir = scratch(t)
    const path = join(dir, 'cassettes.jsonl')
    writeFileSync(path, jsonl(bundle()))
    const reports = await Promise.all(
      ['1', '2'].map(async jobs => {
        const out = join(dir, `report-${jobs}.json`)
        const r = await run(t, ['--cassettes', path, '--jobs', jobs, '--json', out, '--fail-on-fp'])
        assert.equal(r.status, 1, r.stderr)
        assert.match(r.stdout, /fpP0=1/)
        assert.match(r.stdout, /FP_DECOY alpha-fp-decoy oracle=intra_tenant_rbac_bfla/)
        assert.match(
          r.stdout,
          new RegExp(`^proof-gt-replay: jobs=${jobs} replayProcesses=${jobs} `, 'm'),
        )
        return stableReport(out)
      }),
    )
    assert.equal(reports[1], reports[0])
    const cases = (JSON.parse(reports[0]!) as { cases: { caseId: string }[] }).cases
    assert.deepEqual(
      cases.map(c => c.caseId),
      bundle().map(c => (c as { caseId: string }).caseId),
    )
  })

  test('--write-live-md defaults to ONE streamed replay process with counts identical to multi-process', async t => {
    const dir = scratch(t)
    const path = join(dir, 'cassettes.jsonl.gz')
    writeFileSync(path, gzipSync(jsonl(bundle())))
    const live = join(dir, 'live.json')
    const md = join(dir, 'proof-gt-loop.md')
    const multi = join(dir, 'multi.json')
    const [r1, r2] = await Promise.all([
      run(t, ['--cassettes', path, '--write-live-md', md, '--json', live]),
      run(t, ['--cassettes', path, '--jobs', '3', '--json', multi]),
    ])
    assert.equal(r1.status, 0, r1.stderr)
    assert.match(
      r1.stdout,
      /^proof-gt-replay: jobs=1 replayProcesses=1 replayPeakRssMiB=\d+ treePeakRssMiB=\d+$/m,
    )
    assert.match(
      readFileSync(md, 'utf8'),
      /Provable at 0 FP: \*\*0 \/ 1\*\* \(0%\) = 0 external-paired \+ 0 self-twinned \(0 credited: fpP0 > 0\)/,
    )
    assert.equal(r2.status, 0, r2.stderr)
    assert.match(r2.stdout, /^proof-gt-replay: jobs=3 replayProcesses=3 /m)
    assert.equal(stableReport(live), stableReport(multi))
    const rep = readJson(live)
    assert.equal(rep.replayed, 18)
    assert.equal(rep.fpP0, 1)
  })

  test('--compare-tenancy-causal: legacy vs causal parity summary over v1 tenancy cassettes', async t => {
    const dir = scratch(t)
    const read = corpusTenancyV1Input(TENANCY_READ_TP)
    const rows = [
      tenancyV1Cassette('app-b-vuln-read', false, read),
      tenancyV1Cassette('app-b-vuln-write', false, corpusTenancyV1Input(TENANCY_WRITE_TP)),
      // Legacy-confirmed finding with no recorded anonymous control: a legacy TP the causal effect cannot reach.
      tenancyV1Cassette('app-b-vuln-nocontrol', false, missingControlTwin(read)),
      tenancyV1Cassette('app-b-decoy-public', true, anonAllowedTwin(read)),
      TP,
    ]
    const path = join(dir, 'cassettes.jsonl')
    writeFileSync(path, jsonl(rows))
    const out = join(dir, 'compare.json')
    const r = await run(t, [
      '--cassettes',
      path,
      '--compare-tenancy-causal',
      '--json',
      out,
      '--fail-on-fp',
    ])
    assert.equal(r.status, 0, r.stderr)
    const rep = readJson(out)
    assert.equal(rep.schema, 'proof_gt_tenancy_causal_compare_v1')
    assert.equal(rep.cassettesLoaded, 5)
    assert.equal(rep.tenancyCases, 4, 'the RBAC cassette is not a tenancy case')
    assert.deepEqual([rep.findings, rep.decoys], [3, 1])
    assert.deepEqual(rep.causal, { confirmedTp: 2, confirmedDecoys: 0 })
    assert.equal(rep.legacy.confirmedDecoys, 0)
    assert.equal(rep.gatePassed, true)
    assert.deepEqual(
      rep.cases.find((c: { caseId: string }) => c.caseId === 'app-b-vuln-nocontrol'),
      {
        caseId: 'app-b-vuln-nocontrol',
        app: 'app-b',
        isDecoy: false,
        legacyConfirmed: true,
        causalConfirmed: false,
        causal: 'unmapped:no_anon_control',
      },
    )
    assert.equal(rep.legacy.confirmedTp, 3)
    assert.deepEqual(rep.legacyTpNotCausal, { 'unmapped:no_anon_control': 1 })
    assert.match(r.stdout, /legacy-tp-not-causal unmapped:no_anon_control: 1/)
    assert.match(r.stdout, /tenancyCases=4 findings=3 decoys=1 .*causalTp=2 .*causalFp=0 gate=pass/)
    assert.doesNotMatch(r.stdout, /FP_DECOY/)
    // A confirming decoy (the read TP replayed as a decoy) fails --fail-on-fp and is listed.
    const fpPath = join(dir, 'fp.jsonl')
    writeFileSync(fpPath, jsonl([...rows, tenancyV1Cassette('app-b-decoy-fp', true, read)]))
    const fp = await run(t, ['--cassettes', fpPath, '--compare-tenancy-causal', '--fail-on-fp'])
    assert.equal(fp.status, 1, fp.stdout)
    assert.match(fp.stdout, /FP_DECOY app-b-decoy-fp legacy=true causal=true/)
    assert.match(fp.stderr, /0\.0% FP gate failed: 1 tenancy decoy/)
    // --apps selection applies; the compare mode refuses report-only flags (usage exit 64).
    const none = await run(t, ['--cassettes', path, '--compare-tenancy-causal', '--apps', 'app-z'])
    assert.equal(none.status, 0, none.stderr)
    assert.match(none.stdout, /tenancyCases=0 /)
    const bad = await run(t, ['--cassettes', path, '--compare-tenancy-causal', '--baseline', out])
    assert.equal(bad.status, 64, bad.stderr)
    assert.match(bad.stderr, /does not take --baseline/)
  })

  test('fails closed (64 usage, 75 host fault): bad --jobs, replay-process snapshot error, duplicate caseId, truncated gzip', async t => {
    const dir = scratch(t)
    const path = join(dir, 'cassettes.jsonl')
    const broken = { ...DECOY, caseId: 'broken-snapshot', snapshot: { bogus: 1 } }
    writeFileSync(path, jsonl([...bundle(), broken]))
    const dup = join(dir, 'dup.jsonl')
    writeFileSync(dup, jsonl([...bundle(), TP]))
    const gz = gzipSync(jsonl(bundle()))
    const cut = join(dir, 'cut.jsonl.gz')
    writeFileSync(cut, gz.subarray(0, gz.length - 12))
    const [r0, r, rd, rc] = await Promise.all([
      run(t, ['--cassettes', path, '--jobs', '0']),
      run(t, ['--cassettes', path, '--jobs', '2']),
      run(t, ['--cassettes', dup, '--jobs', '2']),
      run(t, ['--cassettes', cut, '--write-live-md', join(dir, 'cut.md')]),
    ])
    assert.equal(r0.status, 64)
    assert.match(r0.stderr, /--jobs must be a positive integer/)
    assert.equal(r.status, 75, r.stdout)
    assert.match(r.stderr, /broken-snapshot: snapshot is not a valid kernel-input snapshot/)
    assert.equal(rd.status, 75, rd.stdout)
    assert.match(rd.stderr, /duplicate cassette caseId alpha-tp/)
    assert.equal(rc.status, 75, rc.stdout)
    assert.match(rc.stderr, /cut\.jsonl\.gz: read failed/)
    assert.equal(existsSync(join(dir, 'cut.md')), false)
  })
})

const LIVE_LINE =
  /^proof-gt-replay: jobs=1 replayProcesses=1 replayPeakRssMiB=(\d+) treePeakRssMiB=(\d+)$/m

/**
 * `--write-live-md` on `bundle` under an inherited fleet heap flag (which must not lift the replay process's own bound):
 * exit 0, fpP0 0, one replay process under 600 MiB, and the process tree under `treeCapMiB` (live-doc cap: 1 GiB).
 */
async function assertLiveMdUnderCap(
  t: TestContext,
  bundlePath: string,
  dir: string,
  treeCapMiB: number,
): Promise<void> {
  const md = join(dir, 'proof-gt-loop.md')
  const r = await spawnAsync(
    t,
    process.execPath,
    [CLI, '--cassettes', bundlePath, '--write-live-md', md],
    {
      cwd: REPO_ROOT,
      signal: t.signal,
      env: { ...process.env, NODE_OPTIONS: '--max-old-space-size=7372' },
    },
  )
  assert.equal(r.status, 0, r.stderr)
  const m = LIVE_LINE.exec(r.stdout)
  assert.ok(m, r.stdout)
  assert.ok(Number(m[1]) < 600, `replay process peak ${m[1]} MiB`)
  assert.ok(Number(m[2]) < treeCapMiB, `process tree peak ${m[2]} MiB`)
  assert.ok(process.memoryUsage().rss < 600 * 1024 * 1024)
  assert.match(readFileSync(md, 'utf8'), /fpP0 = 0/)
}

/**
 * argv: <out.jsonl.gz> <cassette json> <copies> <pad bytes> -> a gzip-streamed bundle of padded cassette copies. Built
 * in a throwaway process: `ru_maxrss` survives exec, so a test runner holding the bundle would inflate the CLI's peak.
 */
const WRITE_PADDED_BUNDLE = `
const { createWriteStream } = require('node:fs')
const { createGzip } = require('node:zlib')
const [out, json, copies, pad] = process.argv.slice(1)
const base = JSON.parse(json)
const gz = createGzip()
gz.pipe(createWriteStream(out))
const filler = 'p'.repeat(Number(pad))
let i = 0
const write = () => {
  while (i < Number(copies)) {
    const line = JSON.stringify({ ...base, caseId: base.caseId + '-' + i, padding: filler }) + '\\n'
    i++
    if (!gz.write(line)) return gz.once('drain', write)
  }
  gz.end()
}
write()
`

test('--write-live-md streams a 160 MB bundle: replay process and process tree stay under 600 MiB', async t => {
  const dir = scratch(t)
  const big = join(dir, 'big.jsonl.gz')
  const w = await spawnAsync(
    t,
    process.execPath,
    ['-e', WRITE_PADDED_BUNDLE, big, JSON.stringify(DECOY), '40', String(4 * 1024 * 1024)],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  assert.equal(w.status, 0, w.stderr)
  await assertLiveMdUnderCap(t, big, dir, 600)
})

/** The real recorded bundle (synced to every pool node by `scripts/sync-proof-gt-cassettes.sh`). */
const REAL_BUNDLE = join(homedir(), '.cache', 'kovo', 'proof-gt-cassettes', 'latest.jsonl.gz')
/** Opt-in: one-process replay of the real bundle takes ~20 s, past the fast-test per-case and pre-enqueue budgets. */
const REAL_BUNDLE_OPT_IN = 'KOVO_PROOF_GT_REAL_BUNDLE_TEST'

test(
  'real bundle --write-live-md: exit 0, one replay process under 600 MiB, tree well under the 1 GiB cap',
  {
    skip: !existsSync(REAL_BUNDLE)
      ? `no ${REAL_BUNDLE}`
      : process.env[REAL_BUNDLE_OPT_IN] !== '1'
        ? `set ${REAL_BUNDLE_OPT_IN}=1 (~20 s)`
        : false,
    timeout: 300_000,
  },
  async t => assertLiveMdUnderCap(t, REAL_BUNDLE, scratch(t), 800),
)

const SYNC = join(REPO_ROOT, 'scripts', 'sync-proof-gt-cassettes.sh')

test('sync-proof-gt-cassettes.sh: bash -n clean', async t => {
  const r = await spawnAsync(t, 'bash', ['-n', SYNC], { cwd: REPO_ROOT, signal: t.signal })
  assert.equal(r.status, 0, r.stderr)
})

test('sync-proof-gt-cassettes.sh: rsyncs to every non-local pool node, SYNC_OK/SYNC_FAIL summary', async t => {
  const dir = scratch(t)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const log = join(dir, 'calls.log')
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\necho "ssh $*" >> '${log}'\n`, { mode: 0o755 })
  writeFileSync(
    join(bin, 'rsync'),
    `#!/bin/sh\necho "rsync $*" >> '${log}'\ncase "$*" in *w-bad:*) exit 12;; esac\n`,
    { mode: 0o755 },
  )
  const pool = join(dir, 'compute-pool.json')
  writeFileSync(
    pool,
    JSON.stringify([
      { name: 'local' },
      { name: 'w-ok', host: 'w-ok' },
      { name: 'w-bad', host: 'w-bad' },
    ]),
  )
  const src = join(dir, 'latest.jsonl.gz')
  writeFileSync(src, gzipSync(jsonl([TP])))
  const r = await spawnAsync(t, 'bash', [SYNC, src], {
    cwd: REPO_ROOT,
    signal: t.signal,
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, KOVO_POOL_CONFIG: pool },
  })
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stdout, /^SYNC_OK w-ok$/m)
  assert.match(r.stdout, /^SYNC_FAIL w-bad step=rsync exit=12$/m)
  assert.match(r.stdout, /^SYNC_SUMMARY ok=1 fail=1$/m)
  const calls = readFileSync(log, 'utf8')
  assert.match(calls, /ssh .* w-ok mkdir -p ~\/\.cache\/kovo\/proof-gt-cassettes/)
  assert.ok(
    calls.includes(`rsync -az --timeout=30 -e ssh -o BatchMode=yes -o ConnectTimeout=10`) &&
      calls.includes('-o ServerAliveInterval=15 -o ServerAliveCountMax=2') &&
      calls.includes(`${src} w-ok:.cache/kovo/proof-gt-cassettes/`),
  )
  assert.doesNotMatch(calls, / local mkdir| local:/)
})
