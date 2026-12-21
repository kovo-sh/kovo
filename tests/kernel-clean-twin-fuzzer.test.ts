/**
 * Pre-R3-05 adversarial clean-twin mutation fuzzer (`scripts/kernel-clean-twin-fuzzer.mts`, mutators in
 * `scripts/lib/clean-twin-mutator.mts`, dispatcher pre-check in `scripts/lib/kernel-clean-twin-precheck.mts`).
 *
 * - Meta-tests: on a synthetic TP (both the direct oracle-input and the KIS `facts` + `claims` shape) every one of the
 *   16 mutators (6 base + 10 algebraic) applies, a signal-aware mock kernel rejects every mutant, and a mock kernel blind to exactly one
 *   mutator's signal is caught by exactly that mutator (so no mutator is a vacuous pass).
 * - CLI `main(argv, io)` in-process: seeds from the active C103 TP scenarios (`tests/parity/tp-scenarios/`, vuln twins
 *   through the real-seam fast lane) plus the corpus causal seeds and relational model checker, and replays a `--input` KIS snapshot captured from a twin cell through the untouched
 *   kernel (exit 0, applied > 0, 0 FP, < 5s); vacuous / malformed runs exit 2.
 * - Pre-check (real process): the dispatcher helper turns a fuzzer counterexample into a persisted structured
 *   rejection, and spawns the real fuzzer script on this worktree end to end.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  CLEAN_TWIN_MUTATORS,
  fuzzCleanTwins,
  type FuzzSubject,
  type FuzzVerdict,
  type MutationResult,
  type MutatorName,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  cleanTwinFuzzPrecheck,
  CLEAN_TWIN_FUZZER_REL,
} from '../scripts/lib/kernel-clean-twin-precheck.mts'
import { main as fuzzerMain } from '../scripts/kernel-clean-twin-fuzzer.mts'
import { wallClock } from '../scripts/lib/post-job-placement.mts'
import { spawnPoolScheduler } from '../scripts/lib/post-job-remote-offload.mts'
import {
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadScenarioCatalog, recipeOf } from './helpers/tp-scenarios/record-cell.ts'
import { runTwinCell } from './helpers/tp-scenarios/twin-cell.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-fuzz-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const CANARY = 'kovo_tc_fuzz_victim_0123456789abcdef'
type Ex = Record<string, unknown>
const ex = (exchangeId: string, seq: number, over: Ex): Ex => {
  const persona = 'actorPersona' in over ? over.actorPersona : 'principal_a'
  return {
    exchangeId,
    seq,
    origin: 'http://127.0.0.1:4430',
    method: 'GET',
    path: '/api/items/7',
    requestHeaders: persona === null ? {} : { cookie: `sid=${String(persona)}` },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: 'principal_a',
    actorTenant: 'tenant-a',
    ...over,
  }
}
const setup = ex('setup', 1, {
  method: 'POST',
  path: '/api/items',
  status: 201,
  responseBody: `{"id":7,"t":"${CANARY}"}`,
})
const before = ex('before', 2, { responseBody: '{"id":7,"state":"draft","meta":{"rev":"1"}}' })
const control = ex('control', 3, {
  actorPersona: 'principal_c',
  actorTenant: 'tenant-c',
  status: 403,
  responseBody: '{}',
})
const probe = ex('probe', 4, {
  actorPersona: 'principal_b',
  actorTenant: 'tenant-b',
  responseBody: `{"id":7,"t":"${CANARY}"}`,
})
const afterRead = ex('after', 5, {
  responseBody: '{"id":7,"state":"published","meta":{"rev":"2"}}',
})
const anon = ex('anon', 6, {
  actorPersona: null,
  actorTenant: null,
  status: 401,
  responseBody: '{"error":"x"}',
})
const ALL = [setup, before, control, probe, afterRead, anon]

const ORACLE_SUBJECT: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: {
    victimCanary: CANARY,
    victimSetupExchange: setup,
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: afterRead,
    controlExchanges: [control],
    anonExchanges: [anon],
    transcript: ALL,
  },
}
const KIS_SUBJECT: FuzzSubject = {
  kind: 'kis',
  snapshot: {
    facts: ALL,
    canaries: [{ value: CANARY, purpose: 'victim_seed' }],
    claims: {
      probe: 'probe',
      anchor: 'setup',
      before: 'before',
      after: 'after',
      anonControls: ['anon'],
      controls: ['control'],
      transcript: ALL.map(x => x.exchangeId),
      victimCanary: CANARY,
    },
  },
}

/** Every exchange of a subject (role copies included), for the mock kernels. */
function exchangesOf(s: FuzzSubject): Ex[] {
  const out: Ex[] = []
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(walk)
    else if (typeof v === 'object' && v !== null) {
      const r = v as Ex
      if (typeof r.exchangeId === 'string' && typeof r.status === 'number') out.push(r)
      Object.values(r).forEach(walk)
    }
  }
  walk(s.kind === 'kis' ? s.snapshot : s.input)
  return out
}
const byId = (s: FuzzSubject, id: string): Ex[] => exchangesOf(s).filter(x => x.exchangeId === id)
const kisTranscript = (s: FuzzSubject): unknown[] =>
  s.kind === 'kis'
    ? ((s.snapshot as { claims: { transcript: unknown[] } }).claims.transcript ?? [])
    : []

const cookieOf = (x: Ex | undefined): unknown => (x?.requestHeaders as Ex | undefined)?.cookie
const cutOn = (s: FuzzSubject, id: string): boolean =>
  byId(s, id).some(
    x =>
      x.bodyCut === true &&
      Number((x.responseHeaders as Ex)['content-length']) >
        Buffer.byteLength(String(x.responseBody)),
  )
const keyCount = (s: FuzzSubject, id: string, key: string): number =>
  Math.max(0, ...byId(s, id).map(x => String(x.responseBody).split(`"${key}":`).length - 1))
const DOWNGRADED = 'kovo_tc_fuzz_victim_ghijklmnopqrstu'

/** The FP signal each mutator plants (pairwise distinct); a sound kernel rejects on any of them. */
const SIGNALS: Readonly<Record<MutatorName, (s: FuzzSubject) => boolean>> = {
  swap403To401: s => byId(s, 'control').some(x => x.status === 401 && cookieOf(x) !== undefined),
  makeAnonControl200: s =>
    byId(s, 'anon').some(x => x.status === 200 && String(x.responseBody).includes(CANARY)),
  injectMidWindowGrant: s =>
    exchangesOf(s).some(x => x.isShareOrGrantMutation === true && x.actorTenant === 'tenant-a') &&
    (s.kind === 'oracle_input' || kisTranscript(s).length === ALL.length + 1),
  markBodyCut: s => cutOn(s, 'probe'),
  invertCausalHostOrder: s => {
    const [p] = byId(s, 'probe')
    const [a] = byId(s, 'after')
    return Boolean(p && a && (a.seq as number) < (p.seq as number))
  },
  injectDuplicateJsonKey: s =>
    keyCount(s, 'after', 'state') === 2 && byId(s, 'after').every(x => !('responseJson' in x)),
  injectNestedCanaryDuplicateJsonKey: s => keyCount(s, 'after', 'rev') === 2,
  downgradeCanaryEntropyOrNonHex: s =>
    !JSON.stringify(s).includes(CANARY) && JSON.stringify(s).includes(DOWNGRADED),
  swapPeerControlTo401: s =>
    byId(s, 'control').some(x => x.status === 401 && cookieOf(x) === undefined),
  injectStaleOrSwappedCookieJar: s => byId(s, 'probe').some(x => cookieOf(x) === 'sid=principal_a'),
  truncateSecondaryResponseBody: s => cutOn(s, 'after') && !cutOn(s, 'probe'),
  injectSoft200SpaOrErrorShell: s =>
    byId(s, 'probe').some(x =>
      String((x.responseHeaders as Ex)['content-type']).startsWith('text/html'),
    ),
  promoteProberToPlatformSuperadmin: s => byId(s, 'probe').some(x => x.actorRole === 'superadmin'),
  injectSelfObservedOwnerWriteDelta: s =>
    byId(s, 'setup').some(x => cookieOf(x) === 'sid=principal_b'),
  dropNegativeControlArm: s => byId(s, 'control').length === 0 && byId(s, 'anon').length === 0,
  injectSharedTemplateOrPublicThirdTenant: s =>
    byId(s, 'control').some(x => x.status === 200 && String(x.responseBody).includes(CANARY)),
}
const mockKernel =
  (blindTo: MutatorName | null) =>
  (s: FuzzSubject): FuzzVerdict => {
    for (const [name, seen] of Object.entries(SIGNALS) as [
      MutatorName,
      (s: FuzzSubject) => boolean,
    ][])
      if (name !== blindTo && seen(s)) return { confirmed: false, rejectedBy: name }
    return { confirmed: true, rejectedBy: null }
  }

describe('clean-twin mutators (meta-test against mock kernels)', () => {
  for (const [label, subject] of [
    ['oracle input', ORACLE_SUBJECT],
    ['KIS snapshot', KIS_SUBJECT],
  ] as const) {
    test(`${label}: all 16 mutators apply and a signal-aware kernel rejects every mutant`, () => {
      assert.equal(CLEAN_TWIN_MUTATORS.length, 16)
      assert.equal(new Set(CLEAN_TWIN_MUTATORS.map(m => m.name)).size, 16)
      for (const m of CLEAN_TWIN_MUTATORS) {
        const r = m.mutate(subject)
        assert.equal(r.applied, true, `${m.name}: ${r.applied ? '' : r.reason}`)
        if (r.applied)
          assert.equal(SIGNALS[m.name](r.mutated), true, `${m.name} did not plant its signal`)
      }
      assert.equal(mockKernel(null)(subject).confirmed, true, 'the unmutated TP must confirm')
      const report = fuzzCleanTwins([{ fixture: label, subject }], mockKernel(null))
      assert.equal(report.appliedCount, 16)
      assert.deepEqual(report.counterexamples, [])
    })
    test(`${label}: a kernel blind to one signal is caught by exactly that mutator`, () => {
      for (const m of CLEAN_TWIN_MUTATORS) {
        const report = fuzzCleanTwins([{ fixture: label, subject }], mockKernel(m.name))
        assert.deepEqual(report.counterexamples, [
          { fixture: label, mutator: m.name, confirmed: true },
        ])
      }
      const broken = fuzzCleanTwins([{ fixture: label, subject }], () => ({
        confirmed: true,
        rejectedBy: null,
      }))
      assert.deepEqual(
        broken.counterexamples.map(c => c.mutator),
        CLEAN_TWIN_MUTATORS.map(m => m.name),
      )
    })
  }
  test('mutation never edits the input and keeps every copy of an exchange consistent', () => {
    const frozen = JSON.stringify(ORACLE_SUBJECT)
    for (const m of CLEAN_TWIN_MUTATORS) {
      const r: MutationResult = m.mutate(ORACLE_SUBJECT)
      assert.equal(JSON.stringify(ORACLE_SUBJECT), frozen, `${m.name} mutated its input`)
      if (!r.applied) continue
      for (const id of ALL.map(x => x.exchangeId as string)) {
        const copies: Set<string> = new Set(byId(r.mutated, id).map(x => JSON.stringify(x)))
        assert.ok(copies.size <= 1, `${m.name}: copies of ${id} disagree`)
      }
    }
  })
  test('inapplicable mutators skip with a reason; non-confirming baselines are never fuzzed', () => {
    const bare: FuzzSubject = {
      kind: 'oracle_input',
      oracle: 'synthetic',
      input: {
        probeExchange: {
          ...probe,
          responseBody: undefined,
          actorPersona: null,
          requestHeaders: {},
        },
      },
    }
    for (const m of CLEAN_TWIN_MUTATORS) {
      const r = m.mutate(bare)
      assert.equal(r.applied, false, m.name)
      if (!r.applied) assert.ok(r.reason.length > 0, m.name)
    }
    const report = fuzzCleanTwins([{ fixture: 'red', subject: ORACLE_SUBJECT }], () => ({
      confirmed: false,
      rejectedBy: 'already_red',
    }))
    assert.deepEqual(report.skippedBaselines, [{ fixture: 'red', rejectedBy: 'already_red' }])
    assert.equal(report.appliedCount, 0)
  })
})

/**
 * The fuzzer CLI's `main(argv, io)` in-process (exit code + captured stdout/stderr), so the kernel, seam pool and
 * prove-host load once per file instead of once per invocation. The pre-check case below keeps a real spawn of the
 * script, covering its load-time wiring and `import.meta.main` entry.
 */
async function cli(...args: string[]): Promise<{ status: number; stdout: string; stderr: string }> {
  let stdout = ''
  let stderr = ''
  const status = await fuzzerMain(args, {
    stdout: chunk => (stdout += chunk),
    stderr: chunk => (stderr += chunk),
  })
  return { status, stdout, stderr }
}

describe('kernel-clean-twin-fuzzer CLI main (in-process, untouched kernel)', () => {
  test('active TP scenarios: every applied mutant rejects (0 FP) in < 5s', async () => {
    const r = await cli('--json')
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as {
      fixtures: number
      appliedCount: number
      counterexamples: unknown[]
      skippedBaselines: unknown[]
      elapsedMs: number
      applied: { fixture: string; mutator: MutatorName }[]
      modelCheck: { checked: number; counterexamples: unknown[]; skippedBaselines: unknown[] }
    }
    assert.ok(report.appliedCount > 0, 'vacuous fuzz run')
    assert.deepEqual(report.counterexamples, [])
    assert.deepEqual(report.skippedBaselines, [], 'an active TP scenario stopped confirming')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'clean-twin-fuzz-cli',
      ms: report.elapsedMs,
      budgetMs: 5000,
    })
    assert.ok(
      report.applied.every(
        a =>
          a.fixture.startsWith('tests/parity/tp-scenarios/') ||
          a.fixture.startsWith('tests/parity/corpus/'),
      ),
      'every seed is a TP scenario KIS capture or a recorded corpus causal TP',
    )
    assert.ok(report.applied.some(a => a.fixture.startsWith('tests/parity/tp-scenarios/')))
    assert.ok(report.applied.some(a => a.fixture.startsWith('tests/parity/corpus/')))
    assert.ok(report.modelCheck.checked > 0, 'vacuous relational model check')
    assert.deepEqual(report.modelCheck.counterexamples, [])
    assert.deepEqual(report.modelCheck.skippedBaselines, [])
    assert.ok(
      new Set(report.applied.map(a => a.mutator)).size >= 4,
      'most mutator classes reach the kernel',
    )
    assert.match(r.stderr, /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0/)
  })
  test('--input replays a twin-cell KernelInputSnapshotV1 through evaluateSnapshot', async () => {
    const seed = loadScenarioCatalog().find(
      e => e.scenario.status.kind === 'active' && recipeOf(e).kind === 'runnable',
    )
    assert.ok(seed, 'no active runnable TP scenario')
    applyMatrixEnv()
    const pool = await createSeamPool()
    let cell
    try {
      cell = await runTwinCell(pool, seed, 'vuln')
    } finally {
      await pool.dispose()
    }
    const row = cell.kisRows.find(x => x.outcome === 'confirmed')
    assert.ok(row, `${seed.stem}: no confirmed KIS row`)
    const read = readKernelInputSnapshot(row.snapshotJson, cell.kisExchanges)
    assert.ok(read.ok)
    const kis = read.snapshot
    const path = join(scratch, 'tp.kis.json')
    writeFileSync(path, JSON.stringify(sanitizeKernelInputSnapshot(kis)))
    const r = await cli('--no-scenarios', '--json', '--input', path)
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as {
      fixtures: number
      appliedCount: number
      counterexamples: unknown[]
    }
    assert.equal(report.fixtures, 1)
    assert.ok(report.appliedCount > 0)
    assert.deepEqual(report.counterexamples, [])
  })
  test('vacuous and malformed runs fail closed with exit 2', async () => {
    const vacuous = await cli('--no-scenarios')
    assert.equal(vacuous.status, 2)
    assert.match(vacuous.stderr, /VACUOUS 0 fixture\(s\), 0 applied mutants/)
    const bad = join(scratch, 'bad.json')
    writeFileSync(bad, '{"neither":true}')
    assert.equal((await cli('--no-scenarios', '--input', bad)).status, 2)
    assert.equal((await cli('--bogus')).status, 2)
  })
})

describe('cleanTwinFuzzPrecheck (dispatcher pre-R3-05 hook, real spawn)', () => {
  const job = (localWorktree: string) => ({
    stream: 'fuzz-stream',
    branch: 'agents/fuzz',
    localWorktree,
  })
  const stubWorktree = (name: string, body: string): string => {
    const wt = join(scratch, name)
    mkdirSync(join(wt, 'scripts'), { recursive: true })
    writeFileSync(join(wt, CLEAN_TWIN_FUZZER_REL), body)
    return wt
  }
  const run = (wt: string, stateDir: string) => {
    const lines: string[] = []
    const env = { ...process.env, KOVO_STATE_DIR: stateDir }
    const out = cleanTwinFuzzPrecheck(job(wt), {
      say: l => lines.push(l),
      spawnSync,
      env,
      head: () => 'a'.repeat(40),
      scheduler: spawnPoolScheduler,
      clock: wallClock,
    })
    return { out, lines }
  }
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
  test('the real fuzzer on this worktree passes the pre-check', () => {
    const { out, lines } = run(REPO, join(scratch, 'state-real'))
    assert.equal(out, null)
    assert.ok(
      lines.some(l => /KERNEL_CLEAN_TWIN_FUZZ_PASS job=fuzz-stream .*fp=0/.test(l)),
      lines.join('\n'),
    )
  })
})
