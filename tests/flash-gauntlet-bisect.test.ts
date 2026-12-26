/**
 * `scripts/flash-gauntlet-bisect.mts` (bisector, day-capped spend ledger, auto-freeze): `$0`, no network, no LLM.
 *
 * The bisected repo is a real scratch git repo; its `scripts/flash-gauntlet.mts` is the one faked edge (the child that
 * would call the model). It scores the product tree it is pointed at from that commit's `quality.json` and prints the
 * report the REAL producer (`buildGauntletReport`) builds. Git, worktrees, locks, ledger and state are real.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { deriveFixtureRules } from '../scripts/check-fixture-contamination.ts'
import { autoFreeze } from '../scripts/lib/flash-gauntlet/auto-freeze.mts'
import {
  type FlashBisectOptions,
  MAX_STEPS,
  runFlashBisect,
} from '../scripts/lib/flash-gauntlet/bisect.mts'
import {
  DAILY_CAP_USD,
  inspectSpend,
  reserveSpend,
  settleSpend,
} from '../scripts/lib/flash-gauntlet/bisect-spend.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet-bisect.mts')
// Real path: a probe reports its `process.cwd()`, which never names a symlinked home or scratch root.
const SCRATCH = realpathSync(mkdtempSync(join(resolveKovoTmpDir(), 'flash-bisect-test-')))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))

const NOON = new Date('2030-01-02T12:00:00Z')
const CASES = ['case-a', 'case-b']

interface Quality {
  readonly recalled: readonly string[]
  readonly fps?: number
  readonly spentUsd?: number | null
  readonly behavior?: 'crash' | 'hang'
}
const GOOD: Quality = { recalled: CASES }
const DROP: Quality = { recalled: ['case-a'] }

const STUB = `
import { appendFileSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { buildGauntletReport } from ${JSON.stringify(pathToFileURL(join(ROOT, 'scripts/lib/flash-gauntlet/gate.mts')).href)}
const argv = process.argv.slice(2)
const flag = name => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : null)
const mode = flag('--mode')
const product = mode === 'live' ? dirname(dirname(flag('--kovo-cli'))) : process.cwd()
const q = JSON.parse(readFileSync(join(product, 'quality.json'), 'utf8'))
appendFileSync('__LOG__', JSON.stringify({ mode, product, cwd: process.cwd(), argv }) + '\\n')
// The operator's SIGTERM reaches the bisector exactly while this probe runs and never answers.
if (q.behavior === 'hang') process.kill(process.ppid, 'SIGTERM')
if (q.behavior === 'hang') await new Promise(() => setInterval(() => {}, 1000))
// A live preflight must certify the fixtures even when the product under test is bad or crashes.
if (q.behavior === 'crash') throw new Error('stub crash')
const cases = ${JSON.stringify(CASES)}.map(id => ({ id, kind: 'pair', expectHeld: [403] }))
const spentUsd = mode === 'smoke' ? 0 : q.spentUsd === undefined ? 0.01 : q.spentUsd
const cell = (caseId, variant, confirmed, probe) => ({
  caseId, variant, provenance: {}, repo: null, wallMs: 1,
  outcome: { kind: 'conclusive', value: { confirmed, reportable: confirmed, plantedConfirmed: confirmed, stopReason: null, spentUsd, probe, decoyLeak: null } },
})
const preflight = mode === 'smoke' && __LIVE__
const cells = cases.flatMap(c => {
  const hit = preflight || q.recalled.includes(c.id) ? 1 : 0
  const fp = !preflight && c.id === 'case-a' ? (q.fps ?? 0) : 0
  return [
    cell(c.id, 'vulnerable', hit, hit ? { kind: 'leaked', via: 'GET' } : { kind: 'held', statuses: [403] }),
    cell(c.id, 'clean_twin', fp, { kind: 'held', statuses: [403] }),
  ]
})
const report = buildGauntletReport({ mode, seed: 1, runDir: null, cells, cases, wallMs: 1, counters: {} })
process.stdout.write(JSON.stringify(report) + '\\n')
process.exitCode = report.gate.kind === 'pass' ? 0 : 1
`

interface Call {
  readonly mode: string
  readonly product: string
  readonly cwd: string
  readonly argv: readonly string[]
}
interface Rig {
  readonly repo: string
  readonly home: string
  readonly commit: (q: Quality) => string
  readonly calls: () => Call[]
  readonly run: (over?: Partial<FlashBisectOptions>) => ReturnType<typeof runFlashBisect>
  /** No worktree directory or registration is left. */
  readonly assertNoWorktrees: () => void
}

let rigs = 0
function rig(suite: 'smoke' | 'live' = 'smoke'): Rig {
  const dir = join(SCRATCH, `rig-${(rigs += 1)}`)
  const [repo, home, log] = [join(dir, 'repo'), join(dir, 'home'), join(dir, 'calls.jsonl')]
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(home)
  const git = (...args: string[]): string =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('-c', 'init.defaultBranch=main', 'init', '-q')
  const stub = STUB.replace('__LOG__', log).replace('__LIVE__', String(suite === 'live'))
  writeFileSync(join(repo, 'scripts', 'flash-gauntlet.mts'), stub)
  let n = 0
  return {
    repo,
    home,
    commit: q => {
      writeFileSync(join(repo, 'quality.json'), JSON.stringify({ ...q, n: (n += 1) }))
      git('add', '-A')
      const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
      git(...who, '-c', 'commit.gpgsign=false', 'commit', '-q', '--no-verify', '-m', `change ${n}`)
      return git('rev-parse', 'HEAD')
    },
    calls: () =>
      existsSync(log)
        ? readFileSync(log, 'utf8')
            .trim()
            .split('\n')
            .map(l => JSON.parse(l) as Call)
        : [],
    run: over =>
      runFlashBisect({
        ...{ repoRoot: repo, home, mode: 'smoke', selection: ['--preset', 'nasty'], seed: 1 },
        ...{ budgetUsd: 0.05, timeoutSec: 5, concurrency: 1, dataDir: null, good: null },
        ...{ signal: new AbortController().signal, now: () => NOON },
        ...over,
      }),
    assertNoWorktrees: () => {
      const runs = join(home, 'runs', 'flash-bisect')
      assert.deepEqual(
        existsSync(runs) ? readdirSync(runs).filter(f => f.startsWith('wt-')) : [],
        [],
      )
      assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
    },
  }
}

/**
 * Every child is marked as a test child explicitly: the gate's runner (`--test-isolation=none`) sets no
 * `NODE_TEST_CONTEXT` to inherit. Its data dir holds no credentials, so no child could reach a model either way.
 */
const node = (t: TestContext, args: readonly string[], home: string) =>
  spawnAsync(t, process.execPath, args, {
    cwd: ROOT,
    env: {
      ...process.env,
      HOME: home,
      KOVO_DATA_DIR: join(home, 'no-data'),
      NODE_TEST_CONTEXT: 'child-v8',
    },
    signal: t.signal,
  })
const cli = (t: TestContext, home: string, args: readonly string[]) =>
  node(t, [SCRIPT, ...args], home)

let homes = 0
const freshHome = (): string => join(SCRATCH, `home-${(homes += 1)}`)
const reserved = (home: string, usd: number, now = NOON): string => {
  const r = reserveSpend(home, usd, 'probe', now)
  assert.equal(r.kind, 'reserved')
  return r.kind === 'reserved' ? r.id : ''
}

// Every rig, home and staging dir is its own, so the cases (mostly waiting on children) run concurrently.
describe('flash-gauntlet-bisect', { concurrency: true }, () => {
  test('ledger: worst case is reserved, the actual is reconciled, and the day cap fails closed', () => {
    const home = freshHome()
    const a = reserved(home, 15)
    assert.equal(reserveSpend(home, 5.01, 'probe', NOON).kind, 'exhausted')
    assert.equal(inspectSpend(home, NOON).reservedUsd, 15, 'a refused reservation writes nothing')
    settleSpend(home, a, 1.25, NOON)
    assert.deepEqual(inspectSpend(home, NOON), {
      ...{ day: '2030-01-02', capUsd: DAILY_CAP_USD, spentUsd: 1.25 },
      ...{ reservedUsd: 0, remainingUsd: 18.75 },
    })
    const b = reserved(home, 18.75)
    const refused = reserveSpend(home, 0.01, 'probe', NOON)
    assert.match(refused.kind === 'exhausted' ? refused.detail : '', /^DAILY_BUDGET_EXHAUSTED: /)
    settleSpend(home, b, null, NOON)
    assert.equal(inspectSpend(home, NOON).spentUsd, 20, 'an unknown spend charges the reservation')
    assert.throws(() => settleSpend(home, b, 0, NOON), /no open spend reservation/)
  })

  test('ledger: UTC rollover frees settled spend only; a torn ledger is never an empty one', () => {
    const home = freshHome()
    const late = new Date('2030-01-02T23:59:59Z')
    const next = new Date('2030-01-03T00:00:00Z')
    settleSpend(home, reserved(home, 12, late), 12, late)
    const open = reserved(home, 8, late)
    assert.equal(inspectSpend(home, next).spentUsd, 0)
    assert.equal(inspectSpend(home, next).reservedUsd, 8, 'a live probe spends across midnight')
    settleSpend(home, open, 3, next)
    assert.equal(inspectSpend(home, next).spentUsd, 3)
    assert.equal(inspectSpend(home, new Date('2030-01-04T00:00:00Z')).spentUsd, 0)
    const file = join(home, '.cache', 'kovo', 'flash-bisect-spend.json')
    writeFileSync(file, '{"schema":')
    assert.throws(() => reserveSpend(home, 1, 'probe', next), /unreadable/)
  })

  test('ledger: concurrent processes never reserve past the cap together', async t => {
    const home = freshHome()
    const lib = pathToFileURL(join(ROOT, 'scripts/lib/flash-gauntlet/bisect-spend.mts')).href
    const code =
      `const { reserveSpend } = await import(${JSON.stringify(lib)});` +
      `const got = [1, 2, 3].map(() => reserveSpend(${JSON.stringify(home)}, 3, 'p', new Date('${NOON.toISOString()}')).kind);` +
      'process.stdout.write(got.join(" "))'
    const outs = await Promise.all(
      [1, 2, 3].map(() => node(t, ['--input-type=module', '-e', code], home)),
    )
    const kinds = outs.flatMap(o => o.stdout.split(' '))
    assert.equal(kinds.length, 9)
    assert.equal(kinds.filter(k => k === 'reserved').length, 6, '6 x $3 fit under $20')
  })

  test('real CLI: clean HEAD, $0 skip, then a recall drop is bisected in $HOME worktrees', async t => {
    const r = rig()
    r.commit(GOOD)
    const run = (...args: string[]) =>
      cli(t, r.home, ['--mode', 'smoke', '--repo-root', r.repo, '--json', ...args])
    const first = await run()
    assert.equal(first.status, 0, first.stderr)
    assert.equal(JSON.parse(first.stdout).outcome.kind, 'clean')
    assert.equal(r.calls().length, 1)

    const again = await run()
    assert.equal(again.status, 0, again.stderr)
    assert.equal(JSON.parse(again.stdout).outcome.kind, 'skipped')
    assert.equal(r.calls().length, 1, 'an unchanged HEAD runs nothing')

    r.commit(GOOD)
    const culprit = r.commit(DROP)
    r.commit(DROP)
    const plan = await run('--dry-run')
    assert.equal(JSON.parse(plan.stdout).range, 3)
    assert.equal(r.calls().length, 1, '--dry-run runs nothing')

    const found = await run()
    assert.equal(found.status, 1, found.stderr)
    const report = JSON.parse(found.stdout)
    assert.equal(report.outcome.kind, 'culprit')
    assert.equal(report.outcome.sha, culprit)
    assert.match(report.outcome.why, /recall 2 -> 1 of 2 shared case\(s\); lost case-b/)
    const root = join(r.home, 'runs', 'flash-bisect')
    for (const c of r.calls()) {
      assert.match(c.product.slice(root.length), /^\/wt-[0-9a-f]{8}$/)
      assert.ok(c.product.startsWith(root))
    }
    assert.equal(JSON.parse(readFileSync(report.files.json, 'utf8')).outcome.sha, culprit)
    assert.match(readFileSync(report.files.md, 'utf8'), new RegExp(`CULPRIT ${culprit}`))
    assert.match(report.files.md, /\/runs\/flash-bisect\/reports\/[^/]+-[0-9a-f]{12}\.md$/)
    r.assertNoWorktrees()
  })

  test('a clean-twin FP triggers the search, which stops after MAX_STEPS with the suspects left', async () => {
    const r = rig()
    r.commit(GOOD)
    await r.run()
    const shas = Array.from({ length: 2 ** MAX_STEPS + 2 }, () => r.commit({ ...GOOD, fps: 1 }))
    const { report } = await r.run()
    assert.equal(report.outcome.kind, 'narrowed')
    assert.equal(report.probes.filter(p => p.role === 'step').length, MAX_STEPS)
    const suspects = report.outcome.kind === 'narrowed' ? report.outcome.suspects : []
    assert.deepEqual(suspects, shas.slice(0, suspects.length))
    assert.ok(suspects.length > 1)
    assert.equal(MAX_STEPS, 6)
    r.assertNoWorktrees()
  })

  test('live: HEAD harness on the probed product, spend settled per probe, no spend past the cap', async () => {
    const r = rig('live')
    r.commit(GOOD)
    assert.equal((await r.run({ mode: 'live' })).report.outcome.kind, 'clean')
    const [pre, live] = r.calls()
    assert.equal(pre?.mode, 'smoke')
    assert.equal(live?.argv[live.argv.indexOf('--cases') + 1], CASES.join(','))
    assert.equal(inspectSpend(r.home, NOON).spentUsd, 0.04, '4 scans at the reported $0.01')

    const culprit = r.commit(DROP)
    const { report } = await r.run({ mode: 'live' })
    assert.equal(report.outcome.kind === 'culprit' ? report.outcome.sha : '', culprit)
    const liveCalls = r.calls().filter(c => c.mode === 'live')
    const [head, baseline] = liveCalls.slice(-2)
    assert.equal(head?.cwd, baseline?.cwd, 'one harness for the whole run')
    assert.notEqual(head?.product, baseline?.product)

    // $19.80 more leaves less than the 4 x $0.05 reservation: the preflight runs, no live child does.
    settleSpend(r.home, reserved(r.home, 19.8), 19.8, NOON)
    const next = r.commit({ ...DROP, spentUsd: null })
    const broke = (await r.run({ mode: 'live' })).report
    assert.equal(broke.outcome.kind, 'budget_exhausted')
    assert.equal(r.calls().filter(c => c.mode === 'live').length, liveCalls.length)
    r.assertNoWorktrees()

    // The refused HEAD is not marked tested: the next UTC day tests it, and unknown spend charges the reservation.
    const tomorrow = new Date('2030-01-03T00:00:01Z')
    const resumed = (await r.run({ mode: 'live', now: () => tomorrow })).report
    assert.equal(resumed.head, next)
    assert.equal(resumed.outcome.kind, 'culprit')
    assert.ok(resumed.spend.spentUsd >= 0.2)
  })

  test('a lost case is a regression even when another case is gained (case sets, not counts)', async () => {
    const r = rig()
    r.commit({ recalled: ['case-a'] })
    await r.run()
    const culprit = r.commit({ recalled: ['case-b'] })
    const { report } = await r.run()
    assert.equal(report.outcome.kind, 'culprit')
    assert.equal(report.outcome.kind === 'culprit' ? report.outcome.sha : '', culprit)
    assert.match(
      report.outcome.kind === 'culprit' ? report.outcome.why : '',
      /recall 1 -> 1 of 2 shared case\(s\); lost case-a/,
    )
    r.assertNoWorktrees()
  })

  test('a crashed probe is inconclusive, never a verdict, and HEAD stays untested', async () => {
    const r = rig()
    r.commit(GOOD)
    await r.run()
    r.commit({ ...GOOD, behavior: 'crash' })
    assert.equal((await r.run()).report.outcome.kind, 'inconclusive')
    assert.equal((await r.run()).report.outcome.kind, 'inconclusive', 'tested again, not skipped')
    r.assertNoWorktrees()
  })

  test('real CLI: SIGTERM stops the running probe, removes its worktree and still writes the report', async t => {
    const r = rig()
    r.commit({ ...GOOD, behavior: 'hang' })
    const args = ['--mode', 'smoke', '--repo-root', r.repo, '--json']
    const { status, stdout, stderr } = await cli(t, r.home, args)
    assert.equal(status, 75, stderr)
    const report = JSON.parse(stdout)
    assert.match(report.outcome.detail, /interrupted/)
    assert.ok(existsSync(report.files.md))
    r.assertNoWorktrees()
  })

  test('real CLI: live is refused under node --test, usage errors exit 2, --budget reads the ledger', async t => {
    const home = freshHome()
    mkdirSync(home)
    const live = await cli(t, home, ['--mode', 'live'])
    assert.equal(live.status, 2)
    assert.match(live.stderr, /refused under node --test/)
    for (const args of [[], ['--mode=live'], ['--mode', 'x'], ['--budget', '--mode', 'smoke']])
      assert.equal((await cli(t, home, args)).status, 2, args.join(' '))
    const budget = await cli(t, home, ['--budget', '--json'])
    assert.equal(budget.status, 0, budget.stderr)
    assert.equal(JSON.parse(budget.stdout).remainingUsd, 20)
  })

  const MISS = {
    schema: 'kovo.gauntlet-freeze.live-miss/v1',
    ...{ runId: 'run-0042', app: 'app-a', findingId: 'app-a:ledger-memo-rewrite' },
    rejectCode: 'victim_object_binding_missing',
    ...{ route: '/api/ledgers/:ledgerId', method: 'GET' },
    personas: {
      owner: { tenant: 'tenant-1', role: 'member' },
      other: { tenant: 'tenant-2', role: 'member' },
    },
    cleanTwin: { kind: 'deny', status: 404 },
  }

  test('auto-freeze stages a checked case outside every checkout and rejects with nothing written', async t => {
    const summary = join(SCRATCH, 'miss.json')
    writeFileSync(summary, JSON.stringify(MISS))
    const outDir = join(SCRATCH, 'staged')
    const base = {
      repoRoot: ROOT,
      summaryPath: summary,
      outDir,
      caseId: null,
      privateTargets: null,
    }

    const inside = await autoFreeze({
      ...base,
      outDir: join(ROOT, 'scripts/lib/flash-gauntlet/new'),
    })
    assert.equal(inside.kind === 'rejected' ? inside.stage : '', 'out_dir')

    const blueprint = [...deriveFixtureRules(ROOT).templateRoutes]
      .map(x => x.replaceAll(':param', ':id'))
      .find(x => /^(?:\/[a-z][a-z0-9-]*)+\/:id$/.test(x))
    const dirty = join(SCRATCH, 'dirty.json')
    writeFileSync(dirty, JSON.stringify({ ...MISS, route: blueprint }))
    const hygiene = await autoFreeze({ ...base, summaryPath: dirty })
    assert.equal(hygiene.kind, 'rejected')
    assert.match(hygiene.kind === 'rejected' ? hygiene.reasons.join() : '', /fixture-contamination/)

    // A check that fails, or passes without having scanned the case, stages nothing.
    const checker = join(SCRATCH, 'checker')
    mkdirSync(join(checker, 'scripts'), { recursive: true })
    for (const body of ['process.exit(1)', `console.log('{"ok":true,"filesScanned":0}')`]) {
      writeFileSync(join(checker, 'scripts', 'check-fixture-contamination.ts'), body)
      const failed = await autoFreeze({ ...base, repoRoot: checker })
      assert.equal(failed.kind === 'rejected' ? failed.stage : '', 'contamination')
    }
    assert.ok(!existsSync(outDir))

    const args = ['--auto-freeze-from', summary, '--out-dir', outDir, '--json']
    const staged = await cli(t, SCRATCH, args)
    assert.equal(staged.status, 0, staged.stdout + staged.stderr)
    assert.deepEqual(readdirSync(outDir), ['frozen-miss-get-api-ledgers.mts'])
    assert.equal((await cli(t, SCRATCH, args)).status, 1, 'a staged case is never overwritten')
  })
})
