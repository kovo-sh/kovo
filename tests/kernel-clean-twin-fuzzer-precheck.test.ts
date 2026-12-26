/**
 * Clean-twin fuzzer entries and the dispatcher pre-check, real processes (split from
 * `tests/kernel-clean-twin-fuzzer.test.ts`; the TP-invariance rejections are in
 * `tests/kernel-clean-twin-fuzzer-tp-precheck.test.ts`).
 *
 * - Entries (real process): the `--fast` CLI refuses a full run and names the full entry; both reject bad flags (exit 2).
 * - Pre-check (real process): the dispatcher helper turns a fuzzer counterexample into a persisted structured
 *   rejection, and spawns the real fuzzer script on this worktree end to end with its production argv
 *   (`--fast`), pinning the real CLI's summary: all seven BMC families, no unrealized cell, no retired-grid lane. The
 *   same pre-check then runs the real TP-invariance fuzzer: clean HEAD passes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  CLEAN_TWIN_FUZZER_REL,
  TP_INVARIANCE_FUZZER_REL,
} from '../scripts/lib/kernel-clean-twin-precheck.mts'
import { cleanTwinPrecheckHarness, REPO } from './helpers/clean-twin-precheck-harness.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-precheck-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('fuzzer entries (real process)', () => {
  const spawnEntry = (entry: string, ...args: string[]) =>
    spawnSync(process.execPath, [join('scripts', entry), ...args], { cwd: REPO, encoding: 'utf8' })
  test('the --fast CLI refuses a full run and names the twin-cell scenario entry', () => {
    const r = spawnEntry('kernel-clean-twin-fuzzer.mts', '--json')
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /full run .*node scripts\/kernel-clean-twin-scenario-fuzzer\.mts/)
  })
  test('both entries reject an unknown flag, the retired property-world one included, with exit 2', () => {
    for (const entry of ['kernel-clean-twin-fuzzer.mts', 'kernel-clean-twin-scenario-fuzzer.mts'])
      for (const flag of ['--worlds', '--chains']) {
        const r = spawnEntry(entry, '--fast', flag, '0')
        assert.equal(r.status, 2, `${entry}: ${r.stderr}`)
        assert.match(r.stderr, new RegExp(`unknown argument ${flag}`))
      }
  })
})

describe('cleanTwinFuzzPrecheck (dispatcher pre-R3-05 hook, real spawn)', () => {
  const { stubWorktree, run } = cleanTwinPrecheckHarness(scratch)
  test('a confirming mutant becomes a persisted structured rejection (auto-revise input)', () => {
    const cx =
      '{"fixture":"tests/parity/tp-scenarios/x.json#tenancy_canary.0","mutator":"markBodyCut","confirmed":true}'
    const wt = stubWorktree(
      'wt-reject',
      `process.stderr.write('CLEAN_TWIN_FP ${cx}\\n'); process.exitCode = 1\n`,
    )
    const state = join(scratch, 'state-reject')
    const { out, lines } = run(wt, state)
    assert.ok(out && out.rejection, JSON.stringify(out))
    assert.match(out.rejection, /^KERNEL_REVIEW_REJECT pre-R3-05 clean-twin fuzzer: 1 adversarial/)
    assert.ok(out.rejection.includes(`CLEAN_TWIN_FP ${cx}`))
    assert.match(out.detail, /reject_path=/)
    const files = readdirSync(join(state, 'review-rejects'))
    assert.equal(files.length, 1)
    assert.ok(
      readFileSync(join(state, 'review-rejects', files[0]!), 'utf8').includes(
        '"mutator":"markBodyCut"',
      ),
    )
    assert.ok(
      lines.some(l =>
        l.includes('KERNEL_CLEAN_TWIN_FUZZ_REJECT job=fuzz-stream counterexamples=1'),
      ),
    )
  })
  test('a crashing fuzzer fails closed without a rejection; an absent fuzzer is logged and skipped', () => {
    const crashed = run(
      stubWorktree('wt-crash', 'process.exitCode = 3\n'),
      join(scratch, 'state-crash'),
    )
    assert.equal(crashed.out?.rejection, null)
    assert.match(crashed.out?.detail ?? '', /clean-twin fuzzer failed closed \(exit=3\)/)
    const absentWt = join(scratch, 'wt-absent')
    mkdirSync(absentWt, { recursive: true })
    const absent = run(absentWt, join(scratch, 'state-absent'))
    assert.equal(absent.out, null)
    assert.ok(absent.lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_SKIP')))
    assert.equal(existsSync(join(scratch, 'state-absent', 'review-rejects')), false)
  })
  test('an uncaught fuzzer throw (exit 1, no CLEAN_TWIN_FP lines) fails closed, never a rejection', () => {
    const state = join(scratch, 'state-throw')
    const thrown = run(
      stubWorktree('wt-throw', "throw new TypeError('hydration exploded')\n"),
      state,
    )
    assert.equal(thrown.out?.rejection, null, JSON.stringify(thrown.out))
    assert.match(
      thrown.out?.detail ?? '',
      /failed closed \(exit=1 without CLEAN_TWIN_FP counterexamples\)/,
    )
    assert.ok(thrown.lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_FAILED job=fuzz-stream')))
    assert.equal(existsSync(join(state, 'review-rejects')), false)
  })
  test('a hung fuzzer is killed at the check timeout, fails closed and releases the kernel-check lock', () => {
    const state = join(scratch, 'state-hang')
    // Ignores SIGTERM and would pass if it were ever left to finish, so an unapplied timeout reads as a PASS.
    const hung = stubWorktree(
      'wt-hang',
      "process.on('SIGTERM', () => {})\nsetTimeout(() => process.exit(0), 4000)\n",
    )
    const { out, lines } = run(hung, state, spawnSync, 1000)
    assert.equal(out?.rejection, null, JSON.stringify({ out, lines }))
    assert.match(out?.detail ?? '', /clean-twin fuzzer failed closed \(.*ETIMEDOUT\)/)
    assert.equal(existsSync(join(state, 'review-rejects')), false)
    // Twin: the next check on the same host lock runs, and a fuzzer that finishes in time still passes.
    const next = run(stubWorktree('wt-in-time', 'process.exitCode = 0\n'), state)
    assert.equal(next.out, null, JSON.stringify(next))
    assert.ok(next.lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_PASS job=fuzz-stream')))
  })
  test('the real fuzzer on this worktree passes the pre-check (the --fast summary)', () => {
    const spawned: { args: string[]; ms: number; stdout: string; stderr: string }[] = []
    const timed = ((cmd: string, args: readonly string[], opts: object) => {
      const started = performance.now()
      const r = spawnSync(cmd, args, opts)
      const ms = performance.now() - started
      spawned.push({ args: [...args], ms, stdout: String(r.stdout), stderr: String(r.stderr) })
      return r
    }) as typeof spawnSync
    const { out, lines } = run(REPO, join(scratch, 'state-real'), timed)
    assert.deepEqual(
      spawned.map(s => s.args),
      [[CLEAN_TWIN_FUZZER_REL, '--fast'], [TP_INVARIANCE_FUZZER_REL]],
    )
    const [cleanTwin, tpInvariance] = spawned as [(typeof spawned)[0], (typeof spawned)[0]]
    const { stderr } = cleanTwin
    for (const [name, ms] of [
      ['clean-twin-fuzzer-fast-cli', cleanTwin.ms],
      ['tp-invariance-fuzzer-cli', tpInvariance.ms],
    ] as const)
      checkPerfBudget({ file: import.meta.filename, name, ms, budgetMs: 5000 })
    assert.equal(out, null, JSON.stringify(out))
    const pass = lines.find(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_PASS job=fuzz-stream '))
    assert.match(
      pass ?? lines.join('\n'),
      /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0 tierb_anchors=[1-9]\d* tierb_checked=[1-9]\d* tierb_recall_flips=\d+ bmc_families=7 bmc_checked=[1-9]\d* bmc_unrealized=0 bmc_tp=[1-9]\d* bmc_missing_guards=0 bmc_tp_cells=[1-9]\d* bmc_indeterminate=\d+ bmc_known_live=\d+ persisted_capsules=[1-9]\d* persisted_mutants=[1-9]\d* persisted_fp=0 persisted_fn=0 persisted_known_drift=\d+ elapsedMs=\d+/,
    )
    assert.doesNotMatch(stderr, /CLEAN_TWIN_FP/)
    // Only a BMC family's declared live pin may print one, each counted in the summary.
    const known = stderr.split('\n').filter(l => l.startsWith('KNOWN_LIVE_P0 '))
    assert.ok(
      known.every(l => l.includes('"bmc":')),
      stderr,
    )
    assert.equal(String(known.length), / bmc_known_live=(\d+) /.exec(pass ?? '')?.[1], stderr)
    // The TP-invariance lane: non-vacuous (TP cells survived, decoys replayed), 0 mirror-decoy FPs, 0 regressions.
    assert.match(
      lines.find(l => l.includes('KERNEL_TP_INVARIANCE_FUZZ_PASS job=fuzz-stream ')) ??
        lines.join('\n'),
      /fixtures tp=[1-9]\d* fp=[1-9]\d* .*single_survival=[1-9]\d*\/[1-9]\d* .*decoys=[1-9]\d* mirrorDecoyFp=0 regressions=0 /,
    )
    assert.doesNotMatch(
      tpInvariance.stderr,
      /^(?:MIRROR_DECOY_FP|FP_IDENTITY_MISS|TP_INVARIANCE_REGRESSION) /m,
    )
  })
})
