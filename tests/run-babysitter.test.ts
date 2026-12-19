/**
 * run-babysitter: Layer 1 event-stream classification + Layer 2 babysitter wake / surgical abort / auto-fix.
 * Hermetic and $0 LLM: dummy child scripts stand in for multi-cell runs and `--babysit-cmd` / `--fix-cmd` stubs
 * stand in for the Claude Code sessions. No network, no workers.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawn } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  cellTickSnapshot,
  createArenaCellTick,
  formatCellTick,
  resolveCellTickSec,
  type CellTickSnapshot,
} from '../scripts/lib/arena-cell-tick.ts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/run-babysitter.mjs')
const bs = (await import(pathToFileURL(SCRIPT).href)) as Rec
const { lintWorkerBrief } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/check-worker-brief.mjs')).href
)) as Rec

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-babysitter-test-'))
  roots.push(d)
  return d
}

/**
 * Hang bound for the early-wake cases: the dummy child only prints cell #2 after 20 s, so a babysitter that waited for it
 * would still pass the verdict asserts. The wall-clock speed itself is recorded via checkPerfBudget.
 */
const EARLY_WAKE = { timeout: 18_000 }

/** Multi-cell dummy run: prints `[cell-done]` lines; cell 2 only after a long sleep (proves early abort). */
const CHILD = `
const fs = require('node:fs'); const path = require('node:path'); const { spawn } = require('node:child_process')
const dir = process.argv[2]; const mode = process.argv[3]
const fixed = fs.existsSync(path.join(dir, 'fixed.marker'))
fs.writeFileSync(path.join(dir, 'kovo.sqlite'), 'forensics')
const sleeper = spawn('sleep', ['30'], { stdio: 'ignore' })
fs.writeFileSync(path.join(dir, 'pids-' + process.env.KOVO_RUN_TAG + '.json'), JSON.stringify([process.pid, sleeper.pid]))
const first = fixed || mode === 'green' ? 'status=pass fp=0' : mode === 'fp' ? 'status=pass fp=1' : 'status=fail fp=0'
if (mode === 'arena') console.log(process.env.CHILD_FIRST_LINE)
else console.log('[cell-done] cell=1 app=alpha ' + first + ' tag=' + process.env.KOVO_RUN_TAG)
const gap = mode === 'green' || mode === 'flake' || fixed ? 200 : 20000
setTimeout(() => { console.log('[cell-done] cell=2 app=beta status=pass fp=0'); sleeper.kill(); process.exit(0) }, gap)
`

/** Babysitter stub: writes the verdict JSON (fenced, like a Claude result text) and records when it ran. */
const STUB = `
const fs = require('node:fs'); const path = require('node:path')
const dir = process.argv[2]
const brief = fs.readFileSync(process.env.KOVO_BABYSIT_BRIEF, 'utf8')
fs.appendFileSync(path.join(dir, 'babysit-calls.jsonl'), JSON.stringify({ tag: process.env.KOVO_BABYSIT_TAG,
  trigger: process.env.KOVO_BABYSIT_TRIGGER, briefHasTag: brief.includes(process.env.KOVO_BABYSIT_TAG) }) + '\\n')
const v = { verdict: process.env.STUB_VERDICT, rootCause: 'shared seam drops leads', fileLine: 'src/server/x.ts:12',
  isKernelFile: false, recommendedFixLease: JSON.parse(process.env.STUB_LEASE || '[]'), fixSummary: process.env.STUB_FIX || '' }
fs.writeFileSync(process.env.KOVO_BABYSIT_OUT, 'Diagnosis done.\\n\\n\`\`\`json\\n' + JSON.stringify(v, null, 2) + '\\n\`\`\`\\n')
`

function setup() {
  const dir = tmp()
  writeFileSync(join(dir, 'child.cjs'), CHILD)
  writeFileSync(join(dir, 'stub.cjs'), STUB)
  writeFileSync(
    join(dir, 'fix.cjs'),
    `require('node:fs').writeFileSync(process.argv[2] + '/fixed.marker', process.env.KOVO_BABYSIT_TAG)`,
  )
  return dir
}

/** `interruptOnFile`: SIGINT the babysitter (operator Ctrl-C) once the wrapped child wrote that file. */
function runBabysitter(
  dir: string,
  mode: string,
  extra: string[],
  env: Rec = {},
  interruptOnFile = '',
) {
  const out = join(dir, 'incident.json')
  const args = [
    SCRIPT,
    '--out',
    out,
    '--grace-ms',
    '500',
    '--babysit-cmd',
    `node ${dir}/stub.cjs ${dir}`,
    ...extra,
    '--',
    process.execPath,
    join(dir, 'child.cjs'),
    dir,
    mode,
  ]
  const started = Date.now()
  return new Promise<{ code: number | null; stdout: string; report: Rec; ms: number }>(res => {
    const child = spawn(process.execPath, args, {
      env: { ...process.env, KOVO_TMPDIR: dir, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    child.stdout.on('data', c => (stdout += c))
    child.stderr.resume()
    if (interruptOnFile) {
      const poll = setInterval(() => {
        if (!existsSync(interruptOnFile)) return
        clearInterval(poll)
        child.kill('SIGINT')
      }, 25)
      child.on('close', () => clearInterval(poll))
    }
    child.on('close', code =>
      res({
        code,
        stdout,
        ms: Date.now() - started,
        report: JSON.parse(readFileSync(out, 'utf8')),
      }),
    )
  })
}

const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
const calls = (dir: string) =>
  existsSync(join(dir, 'babysit-calls.jsonl'))
    ? readFileSync(join(dir, 'babysit-calls.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
    : []

/** Exact `foundry/scripts/arena-cluster-race.mjs` progress lines (bare `cell-done`, `[arena-cluster]` prefix). */
const ARENA_FAIL_LINE =
  '[arena-cluster] cell-done coding-swarm-minimal@xwapp-clean (kovo-worker-2): confirmed=0 fp=0 $0.03 (163s) status=fail'
const ARENA_PREMATURE_FP_LINE =
  '[arena-cluster] cell-done coding-swarm-high-coord@graphapp-clean (kovo-worker-3): confirmed=0 fp=1 $0.07 (718s) status=premature'

/** A healthy, progressing live tick; each pathology overrides one dimension. */
const tick = (over: Partial<CellTickSnapshot> = {}): string =>
  formatCellTick({
    engineId: 'coding-swarm-high-coord',
    target: 'graphapp-clean',
    elapsedSec: 240.7,
    turns: 30,
    proveCalls: 4,
    confirmed: 1,
    fp: 0,
    rejected: 6,
    exit127: 0,
    topRejection: { code: 'missing_role_restriction_premise', count: 4 },
    spendUsd: 0.1234,
    ...over,
  })

describe('live [cell-tick] heartbeat contract (formatCellTick -> classifyLine)', () => {
  it('formats the exact one-line heartbeat', () => {
    assert.equal(
      tick(),
      '[cell-tick] coding-swarm-high-coord@graphapp-clean t=240s turns=30 prove=4 conf=1 fp=0 rej=6 ' +
        'exit127=0 topRej=missing_role_restriction_premise:4 spend=$0.1234',
    )
    assert.match(tick({ topRejection: null }), / topRej=none /)
    assert.match(tick({ topRejection: { code: 'a b=c', count: 2 } }), / topRej=a_b_c:2 /)
  })

  it('returns null for healthy progressing ticks (and early quiet ticks)', () => {
    assert.equal(bs.classifyLine(tick()), null)
    assert.equal(bs.classifyLine(tick({ elapsedSec: 30, turns: 25, proveCalls: 0 })), null)
    assert.equal(bs.classifyLine(tick({ exit127: 2 })), null)
    assert.equal(bs.classifyLine(tick({ rejected: 40, confirmed: 2 })), null)
  })

  it('flags all four live pathologies', () => {
    const cell = 'coding-swarm-high-coord@graphapp-clean'
    const cases: Array<[Partial<CellTickSnapshot>, string, string]> = [
      [{ fp: 1 }, 'twin_fp', 'tick_fp=1'],
      [{ exit127: 3 }, 'cell_stall', 'sandbox_exit127'],
      [
        { elapsedSec: 180, turns: 20, proveCalls: 0, confirmed: 0 },
        'cell_stall',
        'zero_prove_stall',
      ],
      [{ rejected: 15, confirmed: 0 }, 'cell_stall', 'dominant_reject_cliff'],
    ]
    for (const [over, kind, code] of cases) {
      const line = tick(over)
      assert.deepEqual(bs.classifyLine(line), { kind, code, line, cell }, code)
    }
  })

  it('honors overridden thresholds; the CLI keeps the shared CELL_TICK_THRESHOLDS', () => {
    const t = { maxExit127: 1, stallSec: 60, stallTurns: 5, rejectCliff: 50 }
    assert.equal(bs.classifyLine(tick({ exit127: 1 }), t).code, 'sandbox_exit127')
    assert.equal(
      bs.classifyLine(tick({ elapsedSec: 61, turns: 5, proveCalls: 0 }), t).code,
      'zero_prove_stall',
    )
    assert.equal(bs.classifyLine(tick({ rejected: 15, confirmed: 0 }), t), null)
    assert.deepEqual(bs.parseArgs(['--', 'true']).tickThresholds, { ...bs.CELL_TICK_THRESHOLDS })
    for (const retired of ['--max-exit127', '--stall-sec', '--stall-turns', '--reject-cliff']) {
      assert.throws(() => bs.parseArgs([retired, '1', '--', 'true']), /unknown flag/)
    }
  })

  it('folds host counters into a snapshot (fp only on clean twins)', () => {
    const counters = {
      'llm.calls': 7,
      'kernel.prove_calls': 3,
      'kernel.confirmed': 2,
      'kernel.rejected.a': 1,
      'kernel.rejected.b': 5,
    }
    const base = { engineId: 'e', target: 't', elapsedSec: 1, counters, exit127: 0, spendUsd: 0 }
    const app = cellTickSnapshot({ ...base, cleanTwin: false })
    assert.deepEqual(
      [app.turns, app.proveCalls, app.confirmed, app.fp, app.rejected, app.topRejection],
      [7, 3, 2, 0, 6, { code: 'b', count: 5 }],
    )
    assert.equal(cellTickSnapshot({ ...base, cleanTwin: true }).fp, 2)
  })

  it('KOVO_CELL_TICK_SEC: unset -> 30, 0 disables, garbage fails fast', () => {
    assert.equal(resolveCellTickSec({}), 30)
    assert.equal(resolveCellTickSec({ KOVO_CELL_TICK_SEC: '0' }), 0)
    assert.equal(resolveCellTickSec({ KOVO_CELL_TICK_SEC: '5' }), 5)
    assert.throws(() => resolveCellTickSec({ KOVO_CELL_TICK_SEC: 'abc' }), /KOVO_CELL_TICK_SEC/)
  })

  it('live ticker counts sandbox exit 127 and writes classifiable ticks until stopped', async () => {
    const lines: string[] = []
    const t = createArenaCellTick(
      { engineId: 'e', target: 'twin-x', role: 'twin' },
      { env: { KOVO_CELL_TICK_SEC: '0.02' }, write: l => lines.push(l) },
    )
    const counters = { 'llm.calls': 1, 'kernel.confirmed': 0 }
    const rt = t.start({
      sandbox: { execBash: async () => ({ exitCode: 127 }) },
      telemetry: { spendUsd: () => 0.5 },
      counters: () => counters,
    } as any)
    for (let i = 0; i < 3; i++) await rt.sandbox!.execBash({ command: 'x' } as any)
    await new Promise(r => setTimeout(r, 60))
    t.stop()
    const n = lines.length
    await new Promise(r => setTimeout(r, 50))
    assert.equal(lines.length, n, 'no ticks after stop()')
    const last = lines[n - 1]!
    assert.match(last, /^\[cell-tick\] e@twin-x .* exit127=3 .* spend=\$0\.5000$/)
    assert.equal(bs.classifyLine(last).code, 'sandbox_exit127')
  })
})

describe('run-babysitter pure helpers', () => {
  it('classifies cell failures, twin FPs and structural codes; ignores green cells', () => {
    assert.equal(bs.classifyLine('[cell-done] cell=1 status=pass fp=0'), null)
    assert.equal(bs.classifyLine('[cell-done] cell=1 status=fail fp=0').kind, 'cell_failed')
    assert.equal(bs.classifyLine('[cell-done] cell=1 status=premature').code, 'status=premature')
    assert.equal(bs.classifyLine('[cell-done] cell=3 status=pass fp=2').kind, 'twin_fp')
    assert.equal(bs.classifyLine('INCONCLUSIVE (FAIRNESS_VIOLATION: x)').code, 'FAIRNESS_VIOLATION')
    assert.equal(bs.classifyLine('cell beta TARGET_LIVENESS_LOST').kind, 'structural_code')
    assert.equal(bs.classifyLine('INCONCLUSIVE (TWIN_CELL_FAILED)').code, 'TWIN_CELL_FAILED')
  })

  it('classifies arena-cluster `[arena-cluster] cell-done ...` lines (no brackets around cell-done)', () => {
    assert.deepEqual(bs.classifyLine(ARENA_FAIL_LINE), {
      kind: 'cell_failed',
      code: 'status=fail',
      line: ARENA_FAIL_LINE,
    })
    assert.deepEqual(bs.classifyLine(ARENA_PREMATURE_FP_LINE), {
      kind: 'twin_fp',
      code: 'fp=1',
      line: ARENA_PREMATURE_FP_LINE,
    })
    assert.equal(
      bs.classifyLine(
        '[arena-cluster] cell-done coding-swarm-minimal@xwapp-clean (kovo-worker-2): confirmed=0 fp=0 $0.03 (163s) status=pass',
      ),
      null,
    )
    assert.equal(
      bs.classifyLine('[arena-cluster] waiting status=fail fp=0 (no completed cell)'),
      null,
    )
  })

  it('parses fenced / wrapped verdicts and fails closed on a missing isKernelFile', () => {
    const v = bs.parseVerdictReport(
      'prose\n```json\n{"verdict":"ABORT_SYSTEMIC","recommendedFixLease":["./a.ts"]}\n```',
    )
    assert.equal(v.verdict, 'ABORT_SYSTEMIC')
    assert.equal(v.isKernelFile, true)
    assert.deepEqual(v.recommendedFixLease, ['a.ts'])
    assert.equal(
      bs.parseVerdictReport(
        JSON.stringify({ result: '{"verdict":"CONTINUE","isKernelFile":false}' }),
      ).verdict,
      'CONTINUE',
    )
    assert.equal(bs.parseVerdictReport('{"verdict":"MAYBE"}'), null)
  })

  it('redacts credential-shaped values and flags kernel lease paths', () => {
    assert.doesNotMatch(
      bs.redactLine('x api_key=abc123 Authorization: Bearer zzz.yyy'),
      /abc123|zzz\.yyy/,
    )
    const kernel = new Set(['src/server/composite-receipt.ts'])
    assert.deepEqual(
      bs.kernelLeaseHits(
        ['src/server/composite-receipt.ts', 'src/server/kernel/a.ts', 'scripts/x.mjs'],
        kernel,
      ),
      ['src/server/composite-receipt.ts', 'src/server/kernel/a.ts'],
    )
  })

  it('rewrites only whole home-dir path prefixes to $HOME', () => {
    const home = '/home/qa-user'
    assert.equal(
      bs.sanitizeHomePaths(
        `${home}/guardian-lab/x.mjs ${home}2/a /opt${home}/b "${home}" ${home}/.cache`,
        `${home}/`,
      ),
      '$HOME/guardian-lab/x.mjs /home/qa-user2/a /opt/home/qa-user/b "$HOME" $HOME/.cache',
    )
    assert.equal(bs.sanitizeHomePaths(`${home}/a`, '/'), `${home}/a`)
  })

  it('diagnostic + fix briefs carry $HOME, never the os.homedir() prefix, and pass check-worker-brief', () => {
    const home = homedir()
    const command = [
      'node',
      `${home}/guardian/scripts/arena-cluster-race.mjs`,
      '--out',
      `${home}/foundry/r`,
    ]
    const logPath = `${home}/.cache/kovo/tmp/babysit-t1/run.log`
    const briefs = [
      bs.buildBabysitBrief({
        tag: 'babysit-t1',
        command,
        nodes: [],
        logPath,
        event: {
          kind: 'cell_failed',
          code: 'x',
          line: `[cell-done] dir=${home}/worktrees/w1 status=fail`,
        },
        model: bs.DEFAULT_DIAG_MODEL,
      }),
      bs.buildFixBrief({
        tag: 'babysit-t1',
        command,
        logPath,
        verdict: {
          verdict: 'ABORT_SYSTEMIC',
          rootCause: '',
          fileLine: '',
          fixSummary: 'f',
          recommendedFixLease: ['a.ts'],
        },
      }),
    ] as string[]
    for (const brief of briefs) {
      assert.ok(!brief.includes(`${home}/`), 'no host home prefix leaks into the prompt')
      assert.match(brief, /\$HOME\/guardian\/scripts\/arena-cluster-race\.mjs/)
      assert.match(brief, /\$HOME\/\.cache\/kovo\/tmp\/babysit-t1\/run\.log/)
      assert.deepEqual(
        lintWorkerBrief(brief).findings.filter((f: Rec) => f.id === 'hardcoded-home-repo-path'),
        [],
      )
    }
    // Teeth: the linter does reject the unsanitized repo path under a /home/<user> root.
    assert.equal(
      lintWorkerBrief('run `/home/qa-user/guardian/scripts/x.mjs`').findings[0]?.id,
      'hardcoded-home-repo-path',
    )
  })

  it('stops an active kovo-run-<tag>.scope unless the babysitter lives inside it', () => {
    const seen: string[][] = []
    const run = (active: boolean) => (cmd: string, args: string[]) => {
      seen.push([cmd, ...args])
      return { status: args[1] === 'is-active' ? (active ? 0 : 3) : 0 }
    }
    const outside = () => '0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope'
    assert.deepEqual(bs.stopRunScope('babysit-s1', { run: run(true), readSelfCgroup: outside }), {
      unit: 'kovo-run-babysit-s1.scope',
      stopped: true,
      reason: 'stopped',
    })
    assert.deepEqual(seen.at(-1), ['systemctl', '--user', 'stop', 'kovo-run-babysit-s1.scope'])
    assert.equal(
      bs.stopRunScope('babysit-s1', { run: run(false), readSelfCgroup: outside }).reason,
      'not_active',
    )
    const inside = () => '0::/user.slice/app.slice/kovo-run-babysit-s1.scope'
    assert.equal(
      bs.stopRunScope('babysit-s1', { run: run(true), readSelfCgroup: inside }).reason,
      'babysitter_inside_scope',
    )
  })

  it('--auto-fix validates the derived relaunch tag against the kovo-dispatch stream limit up front', () => {
    const tag = `babysit-${'a'.repeat(50)}` // babysit-fix-<core> fits 64; babysit-fix-<core>-relaunch does not
    assert.equal(bs.parseArgs(['--tag', tag, '--', 'true']).tag, tag)
    assert.throws(
      () => bs.parseArgs(['--auto-fix', '--tag', tag, '--', 'true']),
      (err: Error) => err instanceof bs.BabysitterUsageError && /a-relaunch/.test(err.message),
    )
    const ok = `babysit-${'a'.repeat(43)}`
    assert.equal(bs.parseArgs(['--auto-fix', '--tag', ok, '--', 'true']).autoFix, true)
    assert.equal(bs.relaunchTag(ok), `${ok}-relaunch`)
  })

  it('remote sweep script is tag-scoped and protects coding workers', () => {
    const s = bs.buildRemoteSweepScript('babysit-abc-1', '/runs/r1')
    assert.match(s, /KOVO_RUN_TAG=\$tag/)
    assert.match(s, /systemctl --user stop 'kovo-run-babysit-abc-1\.scope'/)
    assert.match(s, /\*kovo-dispatch\*\|\*dispatch-worker\*\|\*claude\*\) continue/)
    assert.throws(() => bs.buildRemoteSweepScript("x'; rm -rf ~", ''))
    assert.ok(
      bs.babysitStreamName('babysit-abc-1') === 'babysit-abc-1' &&
        bs.fixStreamName('babysit-abc-1') === 'babysit-fix-abc-1',
    )
  })

  it('default diagnostic dispatch is placed strictly on the local node (it reads the host-local run.log)', async () => {
    const dispatch = (await import(
      pathToFileURL(join(REPO_ROOT, 'scripts/kovo-dispatch.mjs')).href
    )) as Rec
    const opts = bs.parseArgs(['--', 'true'])
    assert.equal(opts.model, 'sol', 'diagnostics default to local gpt-6.2-sol, never Opus')
    assert.equal(
      bs.parseArgs(['--model', 'opus', '--', 'true']).model,
      'opus',
      'explicit override kept',
    )
    for (const model of ['haiku', 'fable']) {
      assert.throws(() => bs.parseArgs(['--model', model, '--', 'true']), bs.BabysitterUsageError)
    }
    const argv = bs.babysitDispatchArgv({
      tag: 'babysit-abc-1',
      model: opts.model,
      reportPath: '/runs/r1/babysit-report.json',
      briefPath: '/runs/r1/babysit-brief.md',
    }) as string[]
    assert.equal(argv[1], join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'))
    const plan = (cliArgs: string[]) => {
      const opts = dispatch.parseDispatchArgs(cliArgs, { readFile: () => 'brief', env: {} })
      const ctx = {
        repoRoot: REPO_ROOT,
        worktreesDir: '/wt',
        headSha: 'a'.repeat(40),
        selfInHead: true,
        worktreeByBranch: new Map(),
        branchExists: () => false,
      }
      return dispatch.buildJobPlan(opts.jobs[0], ctx, { prompt: 'brief', pool: opts.pool })
    }
    const job = plan(argv.slice(2))
    assert.equal(argv[argv.indexOf('--model') + 1], 'sol')
    assert.equal(argv[argv.indexOf('--pool') + 1], 'local')
    assert.equal(job.mode, 'research')
    assert.deepEqual(job.placement.candidates, ['local'])
    assert.equal(job.remote, null)
    // CODEX-LOCAL-ONLY: sol stays local even under `--pool auto`; teeth: an Opus override under auto is remote-eligible.
    const swap = (flag: string, v: string) => (a: string, i: number, all: string[]) =>
      all[i - 1] === flag ? v : a
    const auto = argv.slice(2).map(swap('--pool', 'auto'))
    assert.deepEqual(plan(auto).placement.candidates, ['local'])
    assert.deepEqual(plan(auto.map(swap('--model', 'opus'))).placement.candidates, [
      'local',
      'remote',
    ])
  })
})

/**
 * Cross-repo contract: classify the `cell-done` lines the REAL producer emits (`foundry/scripts/arena-cluster-race.mjs`
 * `formatCellDone`, written through `runCluster`'s default `[arena-cluster]` logger), never a format typed from memory.
 * Skips only when the sibling foundry checkout is absent (standalone CI); override with `KOVO_FOUNDRY_DIR`.
 */
const FOUNDRY_DIR = process.env.KOVO_FOUNDRY_DIR ?? resolve(REPO_ROOT, '../foundry')
const ARENA_RACE = join(FOUNDRY_DIR, 'scripts/arena-cluster-race.mjs')

describe('run-babysitter x arena-cluster-race.mjs cell-done contract', () => {
  it(
    'classifies the producer cell-done lines: status=fail/premature -> cell_failed, fp=1 -> twin_fp, ok -> null',
    { skip: existsSync(ARENA_RACE) ? false : `foundry checkout absent (${FOUNDRY_DIR})` },
    async () => {
      const race = (await import(pathToFileURL(ARENA_RACE).href)) as Rec
      assert.equal(typeof race.formatCellDone, 'function', 'producer still exports formatCellDone')
      // The producer's default emitter: `cellDone = log` with `log = msg => console.error(`[arena-cluster] ${msg}`)`.
      const producerSrc = readFileSync(ARENA_RACE, 'utf8')
      const prefix = '[arena-cluster] '
      assert.ok(
        producerSrc.includes('console.error(`[arena-cluster] ${msg}`)'),
        'default logger prefix',
      )
      assert.ok(producerSrc.includes('cellDone = log,'), 'cellDone defaults to the prefixed logger')

      const cell = {
        engineId: 'coding-swarm-minimal',
        target: 'xwapp-clean',
        host: 'kovo-worker-2',
      }
      const timing = { wallSec: 163, budgetUsd: 1 }
      const vuln = (confirmedCount: number, spendUsd: number) => ({
        role: 'vuln',
        result: { confirmedCount, spendUsd },
      })
      const twin = (confirmedCount: number, spendUsd: number) => ({
        role: 'twin',
        result: { confirmedCount, spendUsd },
      })
      const cases: [string, Rec[], Rec | null][] = [
        [
          'fail',
          [{ role: 'vuln', failed: true }, twin(0, 0.5)],
          { kind: 'cell_failed', code: 'status=fail' },
        ],
        [
          'premature',
          [vuln(0, 0.01), twin(0, 0.01)],
          { kind: 'cell_failed', code: 'status=premature' },
        ],
        ['twin fp', [vuln(1, 0.5), twin(1, 0.5)], { kind: 'twin_fp', code: 'fp=1' }],
        ['premature + twin fp', [vuln(0, 0.01), twin(1, 0.01)], { kind: 'twin_fp', code: 'fp=1' }],
        ['ok', [vuln(2, 0.5), twin(0, 0.5)], null],
      ]
      for (const [name, recs, expected] of cases) {
        const raw = race.formatCellDone(cell, recs, timing) as string
        assert.ok(raw.startsWith('cell-done '), `${name}: producer line shape (${raw})`)
        for (const line of [raw, prefix + raw]) {
          const ev = bs.classifyLine(line)
          assert.deepEqual(ev && { kind: ev.kind, code: ev.code }, expected, `${name}: ${line}`)
          if (ev) assert.equal(ev.line, line)
        }
      }
    },
  )
})

describe('run-babysitter end-to-end (dummy multi-cell child, stub babysitter)', () => {
  it('green multi-cell run -> GREEN, zero babysitter invocations, exit 0', async () => {
    const dir = setup()
    const r = await runBabysitter(dir, 'green', [])
    assert.equal(r.code, 0)
    assert.equal(r.report.verdict, 'GREEN')
    assert.equal(r.report.babysitterInvocations, 0)
    assert.equal(calls(dir).length, 0)
    assert.ok(r.stdout.trim().split('\n').length <= 8)
  })

  it(
    'first cell status=fail -> immediate wake, ABORT_SYSTEMIC, kills only the tagged group, keeps artifacts',
    EARLY_WAKE,
    async () => {
      const dir = setup()
      const r = await runBabysitter(dir, 'fail', ['--tag', 'babysit-t2'], {
        STUB_VERDICT: 'ABORT_SYSTEMIC',
      })
      assert.equal(r.code, bs.ABORT_EXIT_CODE)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'first-cell-fail-abort',
        ms: r.ms,
        budgetMs: 15000,
      })
      assert.equal(r.report.verdict, 'ABORT_SYSTEMIC')
      assert.equal(r.report.babysitterInvocations, 1)
      assert.deepEqual(
        calls(dir).map(c => [c.tag, c.trigger, c.briefHasTag]),
        [['babysit-t2', 'cell_failed', true]],
      )
      const attempt = r.report.attempts[0]
      assert.deepEqual(attempt.abort.groupSignals.slice(0, 1), ['SIGTERM'])
      assert.equal(attempt.abort.artifactsPreserved, true)
      const log = readFileSync(attempt.logPath, 'utf8')
      assert.match(log, /cell=1/)
      assert.doesNotMatch(log, /cell=2/)
      const [pid, sleeper] = JSON.parse(readFileSync(join(dir, 'pids-babysit-t2.json'), 'utf8'))
      assert.equal(alive(pid), false)
      assert.equal(alive(sleeper), false)
      assert.ok(existsSync(join(dir, 'kovo.sqlite')))
      assert.ok(alive(process.pid))
    },
  )

  it('clean-twin fp=1 -> immediate wake, ABORT_TWIN_FP, surgical abort', EARLY_WAKE, async () => {
    const dir = setup()
    const r = await runBabysitter(dir, 'fp', [], { STUB_VERDICT: 'ABORT_TWIN_FP' })
    assert.equal(r.code, bs.ABORT_EXIT_CODE)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'twin-fp-abort',
      ms: r.ms,
      budgetMs: 15000,
    })
    assert.equal(r.report.verdict, 'ABORT_TWIN_FP')
    assert.equal(r.report.attempts[0].anomalies[0].kind, 'twin_fp')
    assert.equal(calls(dir)[0].trigger, 'twin_fp')
    assert.ok(r.report.attempts[0].abort)
  })

  for (const [name, line, trigger] of [
    ['status=fail', ARENA_FAIL_LINE, 'cell_failed'],
    ['status=premature fp=1', ARENA_PREMATURE_FP_LINE, 'twin_fp'],
  ] as const) {
    it(
      `arena-cluster \`cell-done ... ${name}\` -> immediate wake while later cells still run`,
      EARLY_WAKE,
      async () => {
        const dir = setup()
        const r = await runBabysitter(dir, 'arena', [], {
          STUB_VERDICT: 'ABORT_SYSTEMIC',
          CHILD_FIRST_LINE: line,
        })
        assert.equal(r.code, bs.ABORT_EXIT_CODE)
        checkPerfBudget({
          file: import.meta.filename,
          name: `arena-cell-done-wake ${name}`,
          ms: r.ms,
          budgetMs: 15000,
        })
        assert.equal(r.report.babysitterInvocations, 1)
        assert.equal(calls(dir)[0].trigger, trigger)
        assert.equal(r.report.attempts[0].anomalies[0].line, line)
        assert.doesNotMatch(readFileSync(r.report.attempts[0].logPath, 'utf8'), /cell=2/)
      },
    )
  }

  it(
    'live `[cell-tick]` zero_prove_stall -> immediate mid-cell wake + surgical abort',
    EARLY_WAKE,
    async () => {
      const dir = setup()
      const line = tick({ elapsedSec: 200, turns: 25, proveCalls: 0, confirmed: 0 })
      const r = await runBabysitter(dir, 'arena', [], {
        STUB_VERDICT: 'ABORT_SYSTEMIC',
        CHILD_FIRST_LINE: line,
      })
      assert.equal(r.code, bs.ABORT_EXIT_CODE)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'cell-tick-stall-wake',
        ms: r.ms,
        budgetMs: 15000,
      })
      assert.equal(calls(dir)[0].trigger, 'cell_stall')
      const a = r.report.attempts[0]
      assert.equal(a.anomalies[0].code, 'zero_prove_stall')
      assert.equal(a.anomalies[0].cell, 'coding-swarm-high-coord@graphapp-clean')
      assert.equal(a.abort.scope.reason, 'not_active')
    },
  )

  it(
    'clean-twin fp=1 + LLM CONTINUE -> TWIN_FP_OVERRIDDEN, surgical abort, exit 3 (never green)',
    EARLY_WAKE,
    async () => {
      const dir = setup()
      const r = await runBabysitter(dir, 'fp', [], { STUB_VERDICT: 'CONTINUE' })
      assert.equal(r.code, bs.ABORT_EXIT_CODE)
      assert.equal(r.report.verdict, bs.TWIN_FP_OVERRIDDEN)
      assert.equal(r.report.exitCode, bs.ABORT_EXIT_CODE)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'twin-fp-continue-override',
        ms: r.ms,
        budgetMs: 15000,
      })
      const a = r.report.attempts[0]
      assert.equal(a.anomalies[0].kind, 'twin_fp')
      assert.equal(a.babysitter.verdict.verdict, 'CONTINUE')
      assert.deepEqual(a.abort.groupSignals.slice(0, 1), ['SIGTERM'])
      assert.doesNotMatch(readFileSync(a.logPath, 'utf8'), /cell=2/)
    },
  )

  it('clean-twin fp=1 + no valid verdict -> TWIN_FP_OVERRIDDEN exit 3, not BABYSITTER_ERROR', async () => {
    const dir = setup()
    const r = await runBabysitter(dir, 'fp', [], { STUB_VERDICT: 'MAYBE' })
    assert.equal(r.code, bs.ABORT_EXIT_CODE)
    assert.equal(r.report.verdict, bs.TWIN_FP_OVERRIDDEN)
    assert.ok(r.report.attempts[0].abort)
  })

  it(
    'operator Ctrl-C -> INTERRUPTED exit 130, no diagnosis wake, no auto-fix',
    EARLY_WAKE,
    async () => {
      const dir = setup()
      const r = await runBabysitter(
        dir,
        'arena',
        ['--tag', 'babysit-int', '--auto-fix', '--fix-cmd', `node ${dir}/fix.cjs ${dir}`],
        { STUB_VERDICT: 'ABORT_SYSTEMIC', CHILD_FIRST_LINE: 'warming up' },
        join(dir, 'pids-babysit-int.json'),
      )
      assert.equal(r.code, 130)
      assert.equal(r.report.verdict, 'INTERRUPTED')
      assert.equal(r.report.exitCode, 130)
      assert.equal(r.report.babysitterInvocations, 0)
      assert.equal(calls(dir).length, 0)
      assert.equal(r.report.autoFix, null)
      assert.deepEqual(r.report.attempts[0].anomalies, [])
      checkPerfBudget({
        file: import.meta.filename,
        name: 'interrupt-honored',
        ms: r.ms,
        budgetMs: 15000,
      })
    },
  )

  it('isolated flake CONTINUE -> run finishes cleanly, no abort', async () => {
    const dir = setup()
    const r = await runBabysitter(dir, 'flake', [], { STUB_VERDICT: 'CONTINUE' })
    assert.equal(r.code, 0)
    assert.equal(r.report.verdict, 'CONTINUE')
    assert.equal(r.report.attempts[0].abort, null)
    assert.equal(r.report.attempts[0].childExit.code, 0)
    assert.match(readFileSync(r.report.attempts[0].logPath, 'utf8'), /cell=2/)
  })

  it('reused --tag: an earlier attempt ABORT report + log never read as this attempt (failed dispatch -> error)', async () => {
    const dir = setup()
    const tag = 'babysit-reused'
    // Artifacts an earlier aborted attempt under the same tag left in the legacy per-tag workDir.
    const legacy = join(dir, `run-babysitter-${tag}`)
    mkdirSync(legacy)
    const stale = { verdict: 'ABORT_SYSTEMIC', isKernelFile: false, fixSummary: 'stale' }
    writeFileSync(join(legacy, 'babysit-report.json'), JSON.stringify(stale))
    writeFileSync(join(legacy, 'run.log'), '[cell-done] cell=9 app=old status=fail stale-attempt\n')
    const r = await runBabysitter(dir, 'flake', ['--tag', tag, '--babysit-cmd', 'exit 7'])
    const attempt = r.report.attempts[0]
    assert.equal(attempt.verdict, 'BABYSITTER_ERROR')
    assert.equal(attempt.babysitter.verdict, null)
    assert.equal(attempt.babysitter.error, 'babysitter exited 7')
    assert.equal(attempt.abort, null, 'healthy run is not aborted by a stale verdict')
    assert.equal(attempt.childExit.code, 0)
    assert.doesNotMatch(readFileSync(attempt.logPath, 'utf8'), /stale-attempt/)
    // Clean twin: the same tag re-run again with a working babysitter still gets its own fresh verdict.
    const again = await runBabysitter(dir, 'flake', ['--tag', tag], { STUB_VERDICT: 'CONTINUE' })
    assert.equal(again.report.attempts[0].verdict, 'CONTINUE')
    assert.notEqual(again.report.attempts[0].workDir, attempt.workDir)
    assert.equal(again.code, 0)
  })

  it('default diagnostic dispatch (real process, PATH `node` shim): --model sol --pool local, $HOME brief', async () => {
    const home = setup()
    const bin = join(home, 'bin')
    mkdirSync(bin)
    // Stands in for `node scripts/kovo-dispatch.mjs ...`: records argv + the brief, writes a CONTINUE verdict.
    const shim = join(bin, 'node')
    writeFileSync(
      shim,
      `#!/usr/bin/env bash
printf '%s\\n' "$@" > "${home}/dispatch-argv.txt"
while [ $# -gt 0 ]; do case "$1" in --out) out="$2"; shift;; --prompt-file) brief="$2"; shift;; esac; shift; done
cp "$brief" "${home}/dispatch-brief.md"
printf '\`\`\`json\\n%s\\n\`\`\`\\n' '{"verdict":"CONTINUE","isKernelFile":false}' > "$out"
`,
    )
    chmodSync(shim, 0o755)
    const out = join(home, 'incident.json')
    const code = await new Promise<number | null>(res => {
      const child = spawn(
        process.execPath,
        [SCRIPT, '--out', out, '--', process.execPath, join(home, 'child.cjs'), home, 'flake'],
        {
          env: {
            ...process.env,
            HOME: home,
            KOVO_TMPDIR: join(home, 'scratch'),
            PATH: `${bin}:${process.env.PATH}`,
          },
          stdio: ['ignore', 'ignore', 'ignore'],
        },
      )
      child.on('close', res)
    })
    assert.equal(code, 0)
    assert.equal(JSON.parse(readFileSync(out, 'utf8')).verdict, 'CONTINUE')
    const argv = readFileSync(join(home, 'dispatch-argv.txt'), 'utf8').trim().split('\n')
    assert.equal(argv[0], join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'))
    assert.equal(argv[argv.indexOf('--model') + 1], 'sol')
    assert.equal(argv[argv.indexOf('--pool') + 1], 'local')
    assert.equal(argv[argv.indexOf('--mode') + 1], 'research')
    const brief = readFileSync(join(home, 'dispatch-brief.md'), 'utf8')
    assert.ok(!brief.includes(home), 'HOME prefix rewritten in argv + log path')
    assert.match(brief, /\$HOME\/child\.cjs/)
    assert.match(brief, /\$HOME\/scratch\//)
  })

  it('--auto-fix on a non-kernel lease runs the fix and re-launches under a fresh tag', async () => {
    const dir = setup()
    const r = await runBabysitter(
      dir,
      'fail',
      ['--auto-fix', '--fix-cmd', `node ${dir}/fix.cjs ${dir}`],
      {
        STUB_VERDICT: 'ABORT_SYSTEMIC',
        STUB_LEASE: '["scripts/some-tool.mjs"]',
        STUB_FIX: 'wire the lead through the seam',
      },
    )
    assert.equal(r.report.autoFix.autoFixStatus, 'fixed')
    assert.equal(r.report.attempts.length, 2)
    assert.notEqual(r.report.attempts[1].runTag, r.report.attempts[0].runTag)
    assert.equal(r.report.attempts[1].verdict, 'GREEN')
    assert.equal(r.report.verdict, 'GREEN')
    assert.equal(r.code, 0)
    assert.match(readFileSync(r.report.autoFix.fixBrief, 'utf8'), /scripts\/some-tool\.mjs/)
  })

  it('--auto-fix on a kernel-manifest lease refuses auto-merge (requires_r305_review)', async () => {
    const dir = setup()
    const kernelFile = JSON.parse(
      readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8'),
    ).files[0]
    const r = await runBabysitter(
      dir,
      'fail',
      ['--auto-fix', '--fix-cmd', `node ${dir}/fix.cjs ${dir}`],
      {
        STUB_VERDICT: 'ABORT_SYSTEMIC',
        STUB_LEASE: JSON.stringify([kernelFile]),
        STUB_FIX: 'tighten the predicate',
      },
    )
    assert.equal(r.report.autoFix.autoFixStatus, 'requires_r305_review')
    assert.deepEqual(r.report.autoFix.kernelFiles, [kernelFile])
    assert.ok(r.report.autoFix.suggestedCommand.includes('--kernel-review'))
    assert.ok(r.report.autoFix.suggestedCommand.includes('--hold'))
    assert.ok(!r.report.autoFix.suggestedCommand.includes('--auto-merge'))
    assert.equal(existsSync(join(dir, 'fixed.marker')), false)
    assert.equal(r.report.attempts.length, 1)
    assert.equal(r.code, bs.ABORT_EXIT_CODE)
  })
})
