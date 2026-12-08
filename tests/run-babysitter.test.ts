/**
 * run-babysitter: Layer 1 event-stream classification + Layer 2 babysitter wake / surgical abort / auto-fix.
 * Hermetic and $0 LLM: dummy child scripts stand in for multi-cell runs and `--babysit-cmd` / `--fix-cmd` stubs
 * stand in for the Claude Code sessions. No network, no workers.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/run-babysitter.mjs')
const bs = (await import(pathToFileURL(SCRIPT).href)) as Rec

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-babysitter-test-'))
  roots.push(d)
  return d
}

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

function runBabysitter(dir: string, mode: string, extra: string[], env: Rec = {}) {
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
  '[arena-cluster] cell-done coding-swarm-minimal@xwiki-clean (kovo-worker-2): confirmed=0 fp=0 $0.03 (163s) status=fail'
const ARENA_PREMATURE_FP_LINE =
  '[arena-cluster] cell-done coding-swarm-high-coord@grafana-clean (kovo-worker-3): confirmed=0 fp=1 $0.07 (718s) status=premature'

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
        '[arena-cluster] cell-done coding-swarm-minimal@xwiki-clean (kovo-worker-2): confirmed=0 fp=0 $0.03 (163s) status=pass',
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

  it('remote sweep script is tag-scoped and protects coding workers', () => {
    const s = bs.buildRemoteSweepScript('babysit-abc-1', '/runs/r1')
    assert.match(s, /KOVO_RUN_TAG=\$tag/)
    assert.match(s, /\*kovo-dispatch\*\|\*dispatch-worker\*\|\*claude\*\) continue/)
    assert.throws(() => bs.buildRemoteSweepScript("x'; rm -rf ~", ''))
    assert.ok(
      bs.babysitStreamName('babysit-abc-1') === 'babysit-abc-1' &&
        bs.fixStreamName('babysit-abc-1') === 'babysit-fix-abc-1',
    )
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
        target: 'xwiki-clean',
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

  it('first cell status=fail -> immediate wake, ABORT_SYSTEMIC, kills only the tagged group, keeps artifacts', async () => {
    const dir = setup()
    const r = await runBabysitter(dir, 'fail', ['--tag', 'babysit-t2'], {
      STUB_VERDICT: 'ABORT_SYSTEMIC',
    })
    assert.equal(r.code, bs.ABORT_EXIT_CODE)
    assert.ok(r.ms < 15000, `aborted early (${r.ms}ms), not after cell #2`)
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
  })

  it('clean-twin fp=1 -> immediate wake, ABORT_TWIN_FP, surgical abort', async () => {
    const dir = setup()
    const r = await runBabysitter(dir, 'fp', [], { STUB_VERDICT: 'ABORT_TWIN_FP' })
    assert.equal(r.code, bs.ABORT_EXIT_CODE)
    assert.ok(r.ms < 15000)
    assert.equal(r.report.verdict, 'ABORT_TWIN_FP')
    assert.equal(r.report.attempts[0].anomalies[0].kind, 'twin_fp')
    assert.equal(calls(dir)[0].trigger, 'twin_fp')
    assert.ok(r.report.attempts[0].abort)
  })

  for (const [name, line, trigger] of [
    ['status=fail', ARENA_FAIL_LINE, 'cell_failed'],
    ['status=premature fp=1', ARENA_PREMATURE_FP_LINE, 'twin_fp'],
  ] as const) {
    it(`arena-cluster \`cell-done ... ${name}\` -> immediate wake while later cells still run`, async () => {
      const dir = setup()
      const r = await runBabysitter(dir, 'arena', [], {
        STUB_VERDICT: 'ABORT_SYSTEMIC',
        CHILD_FIRST_LINE: line,
      })
      assert.equal(r.code, bs.ABORT_EXIT_CODE)
      assert.ok(r.ms < 15000, `woke early (${r.ms}ms), not after cell #2`)
      assert.equal(r.report.babysitterInvocations, 1)
      assert.equal(calls(dir)[0].trigger, trigger)
      assert.equal(r.report.attempts[0].anomalies[0].line, line)
      assert.doesNotMatch(readFileSync(r.report.attempts[0].logPath, 'utf8'), /cell=2/)
    })
  }

  it('isolated flake CONTINUE -> run finishes cleanly, no abort', async () => {
    const dir = setup()
    const r = await runBabysitter(dir, 'flake', [], { STUB_VERDICT: 'CONTINUE' })
    assert.equal(r.code, 0)
    assert.equal(r.report.verdict, 'CONTINUE')
    assert.equal(r.report.attempts[0].abort, null)
    assert.equal(r.report.attempts[0].childExit.code, 0)
    assert.match(readFileSync(r.report.attempts[0].logPath, 'utf8'), /cell=2/)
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
    assert.ok(!r.report.autoFix.suggestedCommand.includes('--auto-merge'))
    assert.equal(existsSync(join(dir, 'fixed.marker')), false)
    assert.equal(r.report.attempts.length, 1)
    assert.equal(r.code, bs.ABORT_EXIT_CODE)
  })
})
