/**
 * Generalized Guard B (`scripts/lib/repeat-hit-adt-gate.mts`): a 2nd+ point patch to a repeat-hit
 * `src/server/kernel/**` file must pair with an AST gate, a branded/discriminated kernel-support ADT, or an
 * explicit `Repeat-hit-waiver:` trailer — else `REPEAT_HIT_REQUIRES_ADT_OR_AST_GATE`.
 *
 * Pure-core cases plus real-process runs of the CLI and `scripts/parallel-pulse.sh` over a temp git repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  detectStructuralGuards,
  evaluateRepeatHit,
  extractFixesIds,
  formatDiagnostic,
  isFixCommit,
  REPEAT_HIT_CODE,
  renderR310,
} from '../scripts/lib/repeat-hit-adt-gate.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const GATE = join(REPO_ROOT, 'scripts', 'lib', 'repeat-hit-adt-gate.mts')
const PULSE = join(REPO_ROOT, 'scripts', 'parallel-pulse.sh')
const KFILE = 'src/server/kernel/oracles/widget-oracle.ts'

type Commit = { sha: string; subject: string; body: string; files: string[] }
const commit = (sha: string, subject: string, files: string[], trailers = ''): Commit => ({
  sha,
  subject,
  body: `${subject}\n\n${trailers}`,
  files,
})
const priorFixes = [
  commit('a1'.repeat(20), 'fix(kernel): straddle tie in widget oracle', [KFILE]),
  commit('b2'.repeat(20), 'chore: tighten widget window', [KFILE], 'Fixes: R3-C-12'),
  commit('c3'.repeat(20), 'feat: unrelated', [KFILE]),
]
const patch = commit('d4'.repeat(20), 'fix(kernel): another straddle in widget oracle', [KFILE])
const candidate = (
  extra: Partial<{
    commits: Commit[]
    files: string[]
    addedLines: { file: string; text: string }[]
  }>,
) => ({
  commits: [patch],
  files: [KFILE],
  addedLines: [],
  ...extra,
})

describe('repeat-hit ADT gate (pure core)', () => {
  test('fix classification is the single R3-10 predicate: Fixes: IDs, fix(/hotfix/regression subjects', () => {
    assert.equal(isFixCommit({ subject: 'fix(x): y', body: '' }), true)
    assert.equal(isFixCommit({ subject: 'fix!: y', body: '' }), true)
    assert.equal(isFixCommit({ subject: 'chore: hotfix widget', body: '' }), true)
    assert.equal(isFixCommit({ subject: 'test: pin regression', body: '' }), true)
    assert.equal(isFixCommit({ subject: 'feat: y', body: 'feat: y\n\nFixes: R3-C-12' }), true)
    assert.equal(
      isFixCommit({ subject: 'feat: y', body: 'feat: y\n\nFixes-post-merge: pmr-1' }),
      false,
    )
    assert.equal(isFixCommit({ subject: 'feat: y', body: 'feat: y\n\nRefs: R3-10' }), false)
    assert.equal(isFixCommit({ subject: 'feat: y', body: 'feat: y\n\nFixes: none' }), false)
    assert.deepEqual(extractFixesIds('x\n\nFixes: `QA-1` R3-C-2 prose, H-3\nFixes: qa-1'), [
      'QA-1',
      'R3-C-2',
      'H-3',
    ])
  })

  test('first fix on a kernel file passes', () => {
    const r = evaluateRepeatHit({ history: [], candidate: candidate({}) })
    assert.deepEqual(r, { verdict: 'pass', reason: 'no_repeat_hit_patch', repeatHits: [] })
  })

  test('a single prior fix is not yet a repeat-hit', () => {
    const r = evaluateRepeatHit({ history: [priorFixes[0]], candidate: candidate({}) })
    assert.equal(r.verdict, 'pass')
  })

  test('2nd+ point patch on a repeat-hit file without ADT/AST gate fails with diagnostic', () => {
    const r = evaluateRepeatHit({ history: priorFixes, candidate: candidate({}) })
    assert.equal(r.verdict, 'fail')
    assert.equal(r.verdict === 'fail' && r.code, REPEAT_HIT_CODE)
    assert.equal(r.repeatHits.length, 1)
    const hit = r.repeatHits[0]
    assert.equal(hit.file, KFILE)
    assert.equal(hit.subsystem, 'kernel/oracles')
    assert.deepEqual(
      hit.priorFixCommits.map(c => c.subject),
      ['fix(kernel): straddle tie in widget oracle', 'chore: tighten widget window'],
    )
    const [line] = formatDiagnostic(r)
    assert.match(line, new RegExp(`^${REPEAT_HIT_CODE}: ${KFILE} \\(subsystem kernel/oracles`))
    assert.match(line, /scripts\/check-\*\.ts\|mts AST gate/)
    assert.match(line, /Repeat-hit-waiver: <ticket>/)
  })

  test('non-fix candidate commits (refactors) are not point patches', () => {
    const refactor = commit('e5'.repeat(20), 'refactor: split widget oracle', [KFILE])
    const r = evaluateRepeatHit({
      history: priorFixes,
      candidate: candidate({ commits: [refactor] }),
    })
    assert.equal(r.verdict, 'pass')
  })

  test('2nd fix paired with a scripts/check-*.ts AST gate passes', () => {
    const r = evaluateRepeatHit({
      history: priorFixes,
      candidate: candidate({ files: [KFILE, 'scripts/check-widget-straddle.ts'] }),
    })
    assert.equal(r.verdict, 'pass')
    assert.deepEqual(r.verdict === 'pass' && r.reason === 'guarded' && r.guards, [
      { kind: 'ast_gate', files: ['scripts/check-widget-straddle.ts'] },
    ])
  })

  test('2nd fix paired with a branded ADT in kernel/support passes; ADT outside support does not', () => {
    const support = 'src/server/kernel/support/host-order-brand.ts'
    const ok = evaluateRepeatHit({
      history: priorFixes,
      candidate: candidate({
        files: [KFILE, support],
        addedLines: [{ file: support, text: 'declare const hostOrderBrand: unique symbol' }],
      }),
    })
    assert.equal(ok.verdict, 'pass')
    assert.deepEqual(
      detectStructuralGuards(
        candidate({ addedLines: [{ file: support, text: "  readonly kind: 'tie'" }] }),
      ),
      [{ kind: 'kernel_adt', files: [support] }],
    )
    const outside = evaluateRepeatHit({
      history: priorFixes,
      candidate: candidate({
        addedLines: [{ file: KFILE, text: 'declare const b: unique symbol' }],
      }),
    })
    assert.equal(outside.verdict, 'fail')
  })

  test('explicit Repeat-hit-waiver trailer passes', () => {
    const waived = commit('f6'.repeat(20), patch.subject, [KFILE], 'Repeat-hit-waiver: R3-H-99')
    const r = evaluateRepeatHit({
      history: priorFixes,
      candidate: candidate({ commits: [waived] }),
    })
    assert.deepEqual(r.verdict === 'pass' && r.reason === 'guarded' && r.guards, [
      { kind: 'waiver', ticket: 'R3-H-99' },
    ])
  })

  test('render-r310 keeps the parallel-pulse tripwire text', () => {
    assert.deepEqual(renderR310({}).slice(0, 2), [
      'repeat-patch tripwire (last 30 commits): ok (0 escalations)',
      'deletion debt (STREAM-BACKLOG.md): 0 open, 0 overdue, 0 retired',
    ])
  })
})

function tempRepo(t: TestContext): {
  repo: string
  git: (...a: string[]) => string
  write: (f: string, s: string) => void
} {
  const repo = mkdtempSync(join(tmpdir(), 'repeat-hit-gate-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...a: string[]) => execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8' })
  const write = (f: string, s: string) => {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), s)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'qa@example.test')
  git('config', 'user.name', 'QA Bot')
  git('config', 'commit.gpgsign', 'false')
  write(KFILE, 'export const v = 0\n')
  git('add', '.')
  git('commit', '-qm', 'init')
  for (const [i, msg] of [
    'fix(kernel): first straddle',
    'fix(kernel): second straddle',
  ].entries()) {
    write(KFILE, `export const v = ${i + 1}\n`)
    git('commit', '-qam', msg)
  }
  return { repo, git, write }
}

const runGate = (cwd: string, args: string[]) =>
  spawnSync('node', [GATE, ...args], { cwd, encoding: 'utf8' })

describe('repeat-hit ADT gate (real process)', { concurrency: true }, () => {
  test('CLI --base/--head: unguarded 3rd patch exits 1, AST gate pairing exits 0, bad ref exits 2', t => {
    const { repo, git, write } = tempRepo(t)
    git('checkout', '-qb', 'agents/patch')
    write(KFILE, 'export const v = 9\n')
    git('commit', '-qam', 'fix(kernel): third straddle')
    const fail = runGate(repo, ['--base', 'main', '--head', 'agents/patch', '--json'])
    assert.equal(fail.status, 1, fail.stderr)
    const report = JSON.parse(fail.stdout)
    assert.equal(report.code, REPEAT_HIT_CODE)
    assert.deepEqual(
      report.repeatHits[0].priorFixCommits.map((c: { subject: string }) => c.subject),
      ['fix(kernel): second straddle', 'fix(kernel): first straddle'],
    )
    const text = runGate(repo, ['--base', 'main', '--head', 'agents/patch'])
    assert.match(text.stdout, new RegExp(`^${REPEAT_HIT_CODE}: ${KFILE}`))

    write('scripts/check-straddle.ts', 'export {}\n')
    git('add', '.')
    git('commit', '-qm', 'chore: add straddle AST gate')
    const pass = runGate(repo, ['--base', 'main', '--head', 'agents/patch'])
    assert.equal(pass.status, 0, pass.stderr)
    assert.match(
      pass.stdout,
      /PASS \(repeat-hit .* guarded by ast_gate scripts\/check-straddle\.ts\)/,
    )

    const bad = runGate(repo, ['--base', 'main', '--head', 'no-such-ref'])
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /repeat-hit-adt-gate:/)
  })

  test('parallel-pulse.sh flags an active worktree branch and stays exit 0', t => {
    const { repo, git } = tempRepo(t)
    const wt = mkdtempSync(join(tmpdir(), 'repeat-hit-wt-'))
    rmSync(wt, { recursive: true, force: true })
    t.after(() => rmSync(wt, { recursive: true, force: true }))
    git('worktree', 'add', '-q', '-b', 'agents/pulse-patch', wt)
    writeFileSync(join(wt, KFILE), 'export const v = 7\n')
    execFileSync('git', ['-C', wt, 'commit', '-qam', 'fix(kernel): third straddle via pulse'])
    const env = {
      ...process.env,
      KOVO_STATE_DIR: repo,
      KOVO_GATE_STATE_DIR: repo,
      KOVO_PULSE_SKIP_CI_CHECK: '1',
      KOVO_PULSE_SKIP_PROC_SCAN: '1',
      KOVO_PULSE_NOW_EPOCH: '1800000000',
    }
    const human = spawnSync('bash', [PULSE], { cwd: repo, env, encoding: 'utf8' })
    assert.equal(human.status, 0, human.stderr)
    assert.match(human.stdout, new RegExp(`${REPEAT_HIT_CODE} \\[agents/pulse-patch\\]: ${KFILE}`))
    assert.match(human.stdout, /repeat-patch tripwire|ESCALATE ARCHITECTURE MOVE/)
    const json = spawnSync('bash', [PULSE, '--json'], { cwd: repo, env, encoding: 'utf8' })
    assert.equal(json.status, 0, json.stderr)
    const gate = JSON.parse(json.stdout).repeatHitAdtGate
    assert.equal(gate.branches[0].branch, 'agents/pulse-patch')
    assert.equal(gate.branches[0].report.code, REPEAT_HIT_CODE)
  })

  test('shallow clone: grafted fix boundary is skipped by Guard B and R3-10 alike', t => {
    const { repo, git, write } = tempRepo(t)
    const other = 'src/server/kernel/oracles/gadget-oracle.ts'
    write(other, 'export const g = 0\n')
    git('add', '.')
    git('commit', '-qm', 'fix(kernel): gadget boundary')
    write(other, 'export const g = 1\n')
    git('commit', '-qam', 'fix(kernel): gadget straddle')
    const clone = mkdtempSync(join(tmpdir(), 'repeat-hit-shallow-'))
    t.after(() => rmSync(clone, { recursive: true, force: true }))
    execFileSync('git', ['clone', '-q', '--depth', '2', `file://${repo}`, clone])
    const cg = (...a: string[]) => execFileSync('git', ['-C', clone, ...a], { encoding: 'utf8' })
    cg('config', 'user.email', 'qa@example.test')
    cg('config', 'user.name', 'QA Bot')
    cg('config', 'commit.gpgsign', 'false')
    const wt = `${clone}-wt`
    t.after(() => rmSync(wt, { recursive: true, force: true }))
    cg('worktree', 'add', '-q', '-b', 'agents/gadget', wt)
    writeFileSync(join(wt, other), 'export const g = 2\n')
    execFileSync('git', ['-C', wt, 'commit', '-qam', 'fix(kernel): gadget again'])

    // The boundary graft lists the whole tree (both kernel files); counting it would make the gadget file a
    // repeat-hit (boundary + straddle) and the widget file a 3-fix file.
    const check = runGate(clone, ['--base', 'main', '--head', 'agents/gadget', '--json'])
    assert.equal(check.status, 0, check.stdout + check.stderr)
    assert.equal(JSON.parse(check.stdout).reason, 'no_repeat_hit_patch')

    const env = {
      ...process.env,
      KOVO_STATE_DIR: clone,
      KOVO_GATE_STATE_DIR: clone,
      KOVO_PULSE_SKIP_CI_CHECK: '1',
      KOVO_PULSE_SKIP_PROC_SCAN: '1',
      KOVO_PULSE_NOW_EPOCH: '1800000000',
    }
    const json = spawnSync('bash', [PULSE, '--json'], { cwd: clone, env, encoding: 'utf8' })
    assert.equal(json.status, 0, json.stderr)
    const out = JSON.parse(json.stdout)
    assert.equal(out.shallowHistory.shallow, true)
    assert.equal(out.shallowHistory.skippedBoundaryCommits.length, 1)
    const escalated = out.repeatPatchEscalations
      .filter((e: { recentFixCount: number }) => e.recentFixCount >= 2)
      .map((e: { file: string }) => e.file)
    assert.deepEqual(escalated, [])
    assert.equal(out.repeatHitAdtGate.branches[0].branch, 'agents/gadget')
    assert.equal(out.repeatHitAdtGate.branches[0].report.verdict, 'pass')
  })
})
