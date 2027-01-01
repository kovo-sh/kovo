/**
 * `scripts/proof-gt-replay.mts` contract, its `main` called in this process and the real script started once for each exit
 * code it can end with here and for the memory cap: recorded Proof-GT cassettes (plain `.jsonl` and gzipped
 * `.jsonl.gz`) replay through the untouched `createKernel()` replay path; a TP finding confirms, its clean-twin decoy
 * rejects (`fpP0: 0`), `--fail-on-fp` exits 1 on a confirming decoy, and `--bucket` / `--baseline` / `--write-live-md`
 * behave end to end; the retired raw `--export-parity` flag is refused (recall seeds enter git only as
 * closed-vocabulary TP scenarios: `scripts/proof-gt-distill.mts`); `--jobs N` forked replay is byte-identical to
 * `--jobs 1`; `--write-live-md` defaults to one streamed, heap-bounded replay process (and, when the real bundle is synced, stays under its memory cap); and
 * `scripts/sync-proof-gt-cassettes.sh` rsyncs the bundle to every non-local pool node (tests/helpers/loopback-pool.ts).
 * The retired `--compare-tenancy-causal` flag (its causal effect was deleted unwired) is refused as a usage error.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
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
import { loopbackPool } from './helpers/loopback-pool.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { cassette, MEMBER_FP, OWNER_FP, roleRound } from './helpers/proof-gt-rbac-cassette.ts'
import { judgeRecordedRoleRound } from './helpers/recorded-role-round.ts'
import {
  decoyGate,
  pairAccounting,
  type PairRow,
} from '../scripts/lib/proof-gt-pair-accounting.mts'
import { evaluateProveFlipGate } from '../scripts/lib/prove-flip-gate.mts'
import { main } from '../scripts/proof-gt-replay.mts'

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
/** The environment of a real start: an in-process run elsewhere in this file swaps `process.env` while it runs. */
const HOST_ENV: NodeJS.ProcessEnv = { ...process.env }
/** The script's `main` in this process: what it replays, writes, prints and returns. */
const run = (args: readonly string[], env: Readonly<Record<string, string>> = {}) =>
  runCliInProcess(main, args, { cwd: REPO_ROOT, env })
/** The real script, for what only a process shows: one case for each exit code it can end with here (0, 1, 64, 75). */
const start = (
  t: TestContext,
  args: readonly string[],
  env: Readonly<Record<string, string>> = {},
) =>
  spawnAsync(t, process.execPath, [CLI, ...args], {
    cwd: REPO_ROOT,
    signal: t.signal,
    env: { ...HOST_ENV, ...env },
  })
const readJson = (p: string): Record<string, any> => JSON.parse(readFileSync(p, 'utf8'))

/**
 * Every case below owns its own `mkdtemp` dir and only reads the shared fixtures, so cases run concurrently:
 * real starts beside each other, in-process runs in turn (`runCliInProcess`). The 160 MB memory-cap case stays serial after
 * this group.
 */
describe('proof-gt-replay CLI (independent cases)', { concurrency: true }, () => {
  test('fixtures: the TP capsule confirms and its clean twin rejects under the live kernel', () => {
    assert.equal(judgeRecordedRoleRound(roleRound(OWNER_FP)).confirmed, true)
    assert.equal(judgeRecordedRoleRound(roleRound(MEMBER_FP)).confirmed, false)
  })

  test('gzipped jsonl: TP confirms, decoy rejects, fpP0 0, exit 0, live md written atomically', async t => {
    const dir = scratch(t)
    const path = join(dir, 'cassettes.jsonl.gz')
    writeFileSync(path, gzipSync(jsonl([TP, DECOY])))
    const out = join(dir, 'report.json')
    const md = join(dir, 'md', 'proof-gt-loop.md')
    const r = await start(t, [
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
    const r = await start(t, ['--cassettes', path, '--fail-on-fp'])
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stdout, /FP_DECOY alpha-fp-decoy oracle=intra_tenant_rbac_bfla/)
    assert.match(r.stdout, /fpP0=1/)
  })

  test('--fail-on-stale gates on the structural verdict only; age alone warns; a gate failure outranks it', async t => {
    const dir = scratch(t)
    const write = (name: string, rows: readonly object[]): string => {
      const path = join(dir, name)
      writeFileSync(path, jsonl(rows))
      return path
    }
    const stamp = { recordedAt: '2020-01-01T00:00:00.000Z', cohort: 'pulse-a' }
    const old = write('old.jsonl', [
      { ...TP, ...stamp },
      { ...DECOY, ...stamp },
    ])
    const mixed = write('mixed.jsonl', [
      { ...TP, ...stamp },
      { ...DECOY, recordedAt: stamp.recordedAt },
    ])
    const undated = write('undated.jsonl', [TP, DECOY])
    const failing = write('failing.jsonl', [TP, DECOY, FP_DECOY])
    const sha = createHash('sha256').update(readFileSync(old)).digest('hex')
    const stale = (path: string, ...args: string[]) =>
      run(['--cassettes', path, '--summary', '--fail-on-fp', '--fail-on-stale', ...args])
    const [aged, matching, wrongPulse, partial, wrongSha, noDate, lenient, fp, badSha] =
      await Promise.all([
        stale(old),
        stale(old, '--expect-pulse', 'pulse-a', '--expect-sha', sha.slice(0, 16)),
        stale(old, '--expect-pulse', 'pulse-b'),
        stale(mixed, '--expect-pulse', 'pulse-a'),
        stale(old, '--expect-sha', '0'.repeat(64)),
        stale(undated),
        run(['--cassettes', undated, '--fail-on-fp']),
        stale(failing),
        stale(old, '--expect-sha', 'zz'),
      ])
    assert.equal(aged.status, 0, aged.stderr)
    assert.match(aged.stdout, new RegExp(`freshness bundleSha256=${sha.slice(0, 16)} `))
    assert.match(aged.stdout, / ageWarning=1 .* stale=0 verdict=fresh$/m)
    assert.equal(matching.status, 0, matching.stderr)
    for (const [r, reason] of [
      [wrongPulse, 'pulse_mismatch'],
      [partial, 'pulse_mismatch'],
      [wrongSha, 'sha_mismatch'],
      [noDate, 'undatable'],
    ] as const) {
      assert.equal(r.status, 75, r.stdout)
      assert.ok(r.stderr.includes(`STALE BUNDLE (${reason})`), r.stderr)
    }
    assert.equal(lenient.status, 0, 'without the flag a stale bundle is telemetry only')
    assert.match(lenient.stdout, / stale=1 verdict=stale:undatable$/m)
    assert.equal(fp.status, 1, 'a clean-twin FP is a verdict on the tree, stale bundle or not')
    assert.equal(badSha.status, 64)
  })

  test('the live doc never spells a bundle-supplied cohort, stamp, or case id', async t => {
    const dir = scratch(t)
    const path = join(dir, 'cassettes.jsonl')
    const named = { cohort: 'quuxly-rep1', foundrySha: 'quuxly-build' }
    const rows = [TP, DECOY, { ...FP_DECOY, caseId: 'quuxly-decoy-1' }]
    writeFileSync(path, jsonl(rows.map(r => ({ ...r, ...named }))))
    const md = join(dir, 'live.md')
    const r = await run(['--cassettes', path, '--write-live-md', md])
    assert.equal(r.status, 0, r.stderr)
    const text = readFileSync(md, 'utf8')
    assert.doesNotMatch(text, /quuxly/)
    assert.match(text, /Cohort cohort-[0-9a-f]{12};/)
    assert.match(text, /FP decoy `case-[0-9a-f]{12}`/)
  })

  test('a confirmed TP with no clean twin is never provable at 0 FP (twin_absent)', async t => {
    const dir = scratch(t)
    const path = join(dir, 'tp-only.jsonl')
    writeFileSync(path, jsonl([TP]))
    const out = join(dir, 'report.json')
    const md = join(dir, 'live.md')
    const [r, look] = await Promise.all([
      run(['--cassettes', path, '--json', out, '--write-live-md', md, '--fail-on-fp']),
      run(['--cassettes', path]),
    ])
    // Zero replayed decoys is no evidence: the gate fails with its own reason, never `gate=pass` / exit 0.
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stdout, /decoys=0 fpP0=0 rejectedTwins=0 gate=FAIL /)
    assert.match(r.stderr, /0\.0% FP gate failed: NO_DECOYS_REPLAYED/)
    assert.match(readFileSync(md, 'utf8'), /0-FP status: \*\*UNPROVEN \(no decoys replayed\)\*\*/)
    // Without the gate flag a findings-only look still exits 0, but says that 0 FP is unproven.
    assert.equal(look.status, 0, look.stderr)
    assert.match(look.stdout, /NO_DECOYS_REPLAYED/)
    const rep = readJson(out)
    assert.equal(rep.gatePassed, false)
    assert.equal(rep.accountingHealth.status, 'no_decoys_replayed')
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
      const r = await run(args)
      assert.equal(r.status, 1, `${args.join(' ')}: ${r.stderr}`)
      assert.match(r.stdout, /ACCOUNTING_BROKEN: ZERO_TWIN_KEY_OVERLAP/)
      assert.match(r.stderr, /proof-gt-replay: ACCOUNTING_BROKEN/)
    }
    const retired = await run(['--cassettes', path, '--fail-on-accounting-broken'])
    assert.equal(retired.status, 64, retired.stderr)
  })

  test('fails closed (host-fault exit 75, no verdict) on malformed JSON and unsupported schema', async t => {
    const dir = scratch(t)
    const bad = join(dir, 'bad.jsonl')
    writeFileSync(bad, `${JSON.stringify(TP)}\n{not json\n`)
    const v2 = join(dir, 'v2.jsonl')
    writeFileSync(v2, jsonl([{ ...TP, schema: 'proof_gt_cassette_v2' }]))
    const [r1, r2] = await Promise.all([run(['--cassettes', bad]), run(['--cassettes', v2])])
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
      run(['--cassettes', cdir, '--bucket', 'old_veto', '--json', bucketed]),
      run(['--cassettes', cdir, '--baseline', baseline, '--json', out]),
      run(['--cassettes', cdir, '--baseline', baseline, '--export-parity', parity]),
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
    const r = await run(['--fail-on-fp', '--json', out], { KOVO_PROOF_GT_CASSETTES_DIR: dir })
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
        run(['--cassettes', path, '--target', target!, '--json', join(dir, `${target}.json`)]),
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
    const r = await run(['--cassettes', path, '--summary', '--baseline', baseline])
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
      start(t, [], { KOVO_PROOF_GT_CASSETTES_DIR: join(dir, 'empty-default') }),
      run(['--cassettes', dir, '--bogus']),
      start(t, ['--cassettes', bad]),
      run(['--cassettes', join(dir, 'absent.jsonl')]),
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
        const r = await run(['--cassettes', path, '--jobs', jobs, '--json', out, '--fail-on-fp'])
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
      run(['--cassettes', path, '--write-live-md', md, '--json', live]),
      run(['--cassettes', path, '--jobs', '3', '--json', multi]),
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

  test('the retired --compare-tenancy-causal flag is refused (usage exit 64)', async t => {
    const dir = scratch(t)
    const path = join(dir, 'cassettes.jsonl')
    writeFileSync(path, jsonl([TP]))
    const r = await run(['--cassettes', path, '--compare-tenancy-causal'])
    assert.equal(r.status, 64, r.stderr)
    assert.match(r.stderr, /compare-tenancy-causal/)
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
      run(['--cassettes', path, '--jobs', '0']),
      run(['--cassettes', path, '--jobs', '2']),
      run(['--cassettes', dup, '--jobs', '2']),
      run(['--cassettes', cut, '--write-live-md', join(dir, 'cut.md')]),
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

const pairRow = (over: Partial<PairRow>): PairRow => ({
  caseId: 'tp',
  app: 'app-a',
  findingId: 'finding-1',
  pairedFindingIds: [],
  isDecoy: false,
  kernelOracle: 'header_contract',
  verdictKind: 'confirmed',
  ...over,
})
const SELF_TWINS = ['browser_exec', 'header_contract', 'terminal'].map(kernelOracle =>
  pairRow({ caseId: kernelOracle, findingId: kernelOracle, kernelOracle }),
)
const REJECTED_DECOY = pairRow({
  caseId: 'decoy',
  findingId: 'decoy-1',
  isDecoy: true,
  kernelOracle: 'intra_tenant_rbac',
  verdictKind: 'rejected',
})
/** The external finding `REJECTED_DECOY` is the clean twin of, so the bundle's accounting joins. */
const PAIRED = pairRow({
  caseId: 'paired',
  findingId: 'decoy-1',
  kernelOracle: 'intra_tenant_rbac',
})

test('no decoys: the gate fails, no self-twin is credited, and health names the reason', () => {
  assert.equal(decoyGate([]).passed, false)
  const acct = pairAccounting(SELF_TWINS)
  assert.equal(acct.gate.passed, false)
  assert.equal(acct.provable0fp, 0)
  assert.equal(acct.accountingHealth.status, 'no_decoys_replayed')
  assert.equal(acct.accountingHealth.selfTwinnedEligible, 3)
})

test('one explicitly rejected decoy: the gate passes and every self-twin is credited', () => {
  const acct = pairAccounting([...SELF_TWINS, PAIRED, REJECTED_DECOY])
  assert.equal(acct.gate.passed, true)
  assert.deepEqual(acct.provableBreakdown, { externalPaired: 1, selfTwinned: 3 })
  assert.equal(acct.accountingHealth.status, 'ok')
})

test('the prove-flip gate names the missing decoys, not "0/0 twins"', () => {
  const v = evaluateProveFlipGate(
    {
      ...decoyGate([]),
      gatePassed: decoyGate([]).passed,
      totalFindings: 1,
      cases: [{ caseId: 'tp', isDecoy: false, confirmed: true, rejectReason: null }],
    },
    ['tp'],
  )
  assert.ok(v.kind === 'not-met')
  assert.deepEqual(v.reasons, ['no decoys replayed'])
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
  const r = await start(t, ['--cassettes', bundlePath, '--write-live-md', md], {
    NODE_OPTIONS: '--max-old-space-size=7372',
  })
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
  const pool = loopbackPool(dir, ['w-ok', 'w-bad'])
  const src = join(dir, 'latest.jsonl.gz')
  writeFileSync(src, gzipSync(jsonl([TP])))
  const r = await spawnAsync(t, 'bash', [SYNC, src], {
    cwd: REPO_ROOT,
    signal: t.signal,
    env: { ...process.env, ...pool.env, SHIM_RSYNC_DIE: 'w-bad' },
  })
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stdout, /^SYNC_OK w-ok manifest=[0-9a-f]{16}$/m)
  assert.match(r.stdout, /^SYNC_FAIL w-bad step=rsync exit=12$/m)
  assert.match(r.stdout, /^SYNC_SUMMARY ok=1 fail=1$/m)
  const calls = readFileSync(pool.callsLog, 'utf8')
  assert.match(calls, /ssh .* w-ok mkdir -p ~\/\.cache\/kovo\/proof-gt-cassettes/)
  assert.ok(
    calls.includes(
      `rsync -az --timeout=30 -e ${pool.env.KOVO_SSH_BIN} -o BatchMode=yes -o ConnectTimeout=10`,
    ) &&
      calls.includes('-o ServerAliveInterval=15 -o ServerAliveCountMax=2') &&
      calls.includes(`${src} w-ok:.cache/kovo/proof-gt-cassettes/`),
  )
  assert.doesNotMatch(calls, / local mkdir| local:/)
})
