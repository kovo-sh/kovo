/**
 * check-test-signal scoped skip: the canary declares its input scope (import closure of its own module, both ledger
 * child entry points and every exhibit target, plus `tests/scenarios/`) and skips only when a non-empty changed set
 * since the base's merge-base lies outside it. Fixture: a scratch git repo holding exactly that closure (plus the
 * planner the script imports), so the real script runs end to end against a real git history.
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { appendFileSync, cpSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { TEST_SIGNAL_INPUT_SCOPE } from '../scripts/check-test-signal.ts'
import { scopedSkipVerdict } from '../scripts/lib/changed-file-static-scope.mts'
import { moduleClosure } from '../scripts/lib/static-check-file-cache.mts'

const REPO = resolve(import.meta.dirname, '..')
/** The planner the script dynamically imports on its skip path (and that planner's own imports). */
const PLANNER_FILES = [
  'scripts/lib/changed-file-static-scope.mts',
  'scripts/lib/static-check-file-cache.mts',
  'scripts/lib/atomic-json.mts',
  'scripts/lib/merge-infra-verdict.mts',
  'scripts/lib/merge-infra-spawn-sync.mts',
]
const EXHIBIT_TARGET = 'src/server/protocol/operation-ir.ts'

let root = ''
let base = ''

function git(...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: root, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function copyIn(rel: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  cpSync(join(REPO, rel), join(root, rel), { recursive: true })
}

/** Reset the fixture to `base`, apply `edit`, commit it on top. */
function onBranch(edit: () => void): void {
  git('reset', '--hard', '--quiet', base)
  git('clean', '-fdq')
  edit()
  git('add', '-A')
  git('commit', '-qm', 'change', '--allow-empty')
}

function write(rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}

describe('check-test-signal scoped skip', () => {
  before(() => {
    root = mkdtempSync(join(tmpdir(), 'kovo-test-signal-scope-'))
    const closure = moduleClosure(TEST_SIGNAL_INPUT_SCOPE.roots.map(r => join(REPO, r)), new Set([join(REPO, PLANNER_FILES[0]!)]), () => {})
    for (const abs of closure.keys()) copyIn(relative(REPO, abs))
    for (const rel of [...PLANNER_FILES, 'tests/scenarios']) copyIn(rel)
    symlinkSync(join(REPO, 'node_modules'), join(root, 'node_modules'))
    git('init', '-q', '-b', 'main')
    writeFileSync(join(root, '.git/info/exclude'), 'node_modules\n')
    write('docs/notes.md', '# notes\n')
    git('add', '-A')
    git('commit', '-qm', 'base')
    base = git('rev-parse', 'HEAD')
  })
  after(() => rmSync(root, { recursive: true, force: true }))

  it('declares every exhibit target and both ledger entry points as roots', () => {
    for (const r of ['scripts/check-test-signal.ts', 'tests/scenarios/run-ledger.ts', 'tests/scenarios/fault-injection-hook.ts', EXHIBIT_TARGET]) {
      assert.ok(TEST_SIGNAL_INPUT_SCOPE.roots.includes(r), r)
    }
  })

  it('skips a docs-only diff and a scripts-only diff outside the closure', () => {
    onBranch(() => appendFileSync(join(root, 'docs/notes.md'), 'more\n'))
    assert.equal(scopedSkipVerdict(root, base, TEST_SIGNAL_INPUT_SCOPE).kind, 'skip')
    onBranch(() => write('scripts/other-tool.ts', 'export const x = 1\n'))
    assert.equal(scopedSkipVerdict(root, base, TEST_SIGNAL_INPUT_SCOPE).kind, 'skip')
    // The planner decides only whether the check runs: editing it never puts the canary in scope.
    onBranch(() => appendFileSync(join(root, PLANNER_FILES[0]!), '// planner edit\n'))
    assert.equal(scopedSkipVerdict(root, base, TEST_SIGNAL_INPUT_SCOPE).kind, 'skip')
  })

  it('runs on a src/ change in its closure, a tests/scenarios/ change, or an uncommitted closure edit', () => {
    onBranch(() => appendFileSync(join(root, EXHIBIT_TARGET), '// edit\n'))
    assert.deepEqual(scopedSkipVerdict(root, base, TEST_SIGNAL_INPUT_SCOPE), { kind: 'run', reason: `in-scope change: ${EXHIBIT_TARGET}` })
    onBranch(() => write('tests/scenarios/fixtures/new-row.ts', 'export {}\n'))
    assert.equal(scopedSkipVerdict(root, base, TEST_SIGNAL_INPUT_SCOPE).kind, 'run')
    onBranch(() => {})
    appendFileSync(join(root, 'tests/scenarios/ledger.ts'), '// dirty\n')
    assert.equal(scopedSkipVerdict(root, base, TEST_SIGNAL_INPUT_SCOPE).kind, 'run')
  })

  it('fails closed: unknown base, empty changed set, unresolvable closure', () => {
    onBranch(() => appendFileSync(join(root, 'docs/notes.md'), 'x\n'))
    const unknown = scopedSkipVerdict(root, 'no-such-ref', TEST_SIGNAL_INPUT_SCOPE)
    assert.equal(unknown.kind, 'run')
    assert.match(unknown.kind === 'run' ? unknown.reason : '', /changed set unavailable/)
    assert.equal(scopedSkipVerdict(root, 'HEAD', TEST_SIGNAL_INPUT_SCOPE).kind, 'run')
    const broken = scopedSkipVerdict(root, base, { roots: ['docs/missing.ts'], prefixes: [] })
    assert.equal(broken.kind, 'run')
  })

  it('the real script exits 0 with SKIP on a docs-only diff and starts the canary on a closure change', async () => {
    onBranch(() => appendFileSync(join(root, 'docs/notes.md'), 'skip me\n'))
    const skip = spawnSync(process.execPath, ['scripts/check-test-signal.ts', '--skip-unchanged-since', base], { cwd: root, encoding: 'utf8' })
    assert.equal(skip.status, 0, skip.stderr)
    assert.match(skip.stdout, /^check-test-signal: SKIP — none of 1 changed path\(s\)/)

    onBranch(() => appendFileSync(join(root, EXHIBIT_TARGET), '// edit\n'))
    const child = spawn(process.execPath, ['scripts/check-test-signal.ts', '--skip-unchanged-since', base], { cwd: root })
    let err = ''
    const ran = await new Promise<boolean>(done => {
      child.stderr.on('data', (d: Buffer) => {
        err += d.toString('utf8')
        if (err.includes('\n')) done(true)
      })
      child.on('close', () => done(false))
    })
    child.kill('SIGKILL')
    assert.ok(ran)
    assert.match(err, new RegExp(`^check-test-signal: RUN — in-scope change: ${EXHIBIT_TARGET}`))
  })

  it('the gate registry passes the base unless the gate is forced full', () => {
    const print = (env: NodeJS.ProcessEnv) => {
      const r = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], { cwd: REPO, encoding: 'utf8', env: { ...process.env, ...env } })
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.split('\n').find(l => l.includes('scripts/check-test-signal.ts'))
    }
    assert.equal(print({ KOVO_GATE_BASE_REF: 'main', KOVO_GATE_FULL: '0', KOVO_GATE_FORCE_FULL: '0' })?.split('\t').slice(2).join(' '), 'scripts/check-test-signal.ts --skip-unchanged-since main')
    assert.equal(print({ KOVO_GATE_BASE_REF: 'main', KOVO_GATE_FULL: '1' })?.split('\t').slice(2).join(' '), 'scripts/check-test-signal.ts')
  })
})
