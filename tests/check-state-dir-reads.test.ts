/**
 * check-state-dir-reads: per-file ratchet on direct host state-root joins outside scripts/lib/kovo-state-dir.mts.
 * Pure counting + the real CLI against a temp repo root, the live repo baseline, and worker-gate registration.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildStateDirReadsBaseline,
  countCodeHits,
  countShellHits,
  evaluateStateDirReads,
} from '../scripts/check-state-dir-reads.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-state-dir-reads.mts')

const JOIN_READ =
  "import { join } from 'node:path'\nexport const d = join(process.env.HOME, '.config', 'kovo')\n"

function run(args: string[], cwd = REPO_ROOT) {
  return spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8', timeout: 20_000 })
}

function fixtureRoot(
  t: TestContext,
  files: Record<string, string>,
  baseline: Record<string, number>,
): string {
  const root = mkdtempSync(join(tmpdir(), 'state-dir-reads-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'state-dir-reads-baseline.json'),
    `${JSON.stringify(buildStateDirReadsBaseline(baseline), null, 2)}\n`,
  )
  return root
}

describe('check-state-dir-reads counting', () => {
  test('code: adjacent join args and path literals count; comments and split names do not', () => {
    assert.equal(countCodeHits(JOIN_READ, 'a.mts'), 1)
    assert.equal(countCodeHits('const p = `${process.env.HOME}/.config/kovo/x.json`\n', 'a.mjs'), 1)
    assert.equal(countCodeHits("const p = '~/.config/kovo'\n", 'a.ts'), 1)
    assert.equal(
      countCodeHits(
        "// default ~/.config/kovo\n/** join(h, '.config', 'kovo') */\nexport {}\n",
        'a.ts',
      ),
      0,
    )
    assert.equal(countCodeHits("join(h, '.config', 'other', 'kovo')\n", 'a.ts'), 0)
  })

  test('shell: non-comment lines only', () => {
    assert.equal(
      countShellHits('# state: ~/.config/kovo\nS="${KOVO_GATE_STATE_DIR:-$HOME/.config/kovo}"\n'),
      1,
    )
  })

  test('ratchet: growth and new files fail, shrink is reported', () => {
    const r = evaluateStateDirReads(
      { 'scripts/a.mjs': 2, 'scripts/new.mts': 1 },
      { 'scripts/a.mjs': 1, 'scripts/b.sh': 1 },
    )
    assert.equal(r.ok, false)
    assert.deepEqual(
      r.grown.map(g => g.file),
      ['scripts/a.mjs', 'scripts/new.mts'],
    )
    assert.deepEqual(
      r.shrunk.map(g => g.file),
      ['scripts/b.sh'],
    )
  })
})

describe('check-state-dir-reads CLI (real process)', () => {
  test('live repo stays within its baseline', () => {
    const r = run(['--json'])
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const report = JSON.parse(r.stdout) as { ok: boolean; grown: unknown[] }
    assert.equal(report.ok, true)
    assert.deepEqual(report.grown, [])
  })

  test('a new direct join fails and --update-baseline refuses to admit it', (t: TestContext) => {
    const root = fixtureRoot(
      t,
      { 'scripts/old.mjs': JOIN_READ, 'worker/new-reader.ts': JOIN_READ },
      { 'scripts/old.mjs': 1 },
    )
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.match(
      r.stderr,
      /FAIL \[check-state-dir-reads\] worker\/new-reader\.ts: 1 direct state-root join/,
    )
    const upd = run(['--root', root, '--update-baseline'])
    assert.equal(upd.status, 1)
    assert.match(upd.stderr, /--update-baseline refused/)
  })

  test('a routed reader shrinks the baseline; a missing baseline exits 2', (t: TestContext) => {
    const root = fixtureRoot(
      t,
      { 'scripts/old.mjs': 'export const routed = 1\n' },
      { 'scripts/old.mjs': 1 },
    )
    const r = run(['--root', root, '--update-baseline'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /baseline shrunk to 0/)
    const doc = JSON.parse(
      readFileSync(join(root, 'scripts', 'state-dir-reads-baseline.json'), 'utf8'),
    )
    assert.deepEqual(doc.files, {})
    rmSync(join(root, 'scripts', 'state-dir-reads-baseline.json'))
    const missing = run(['--root', root])
    assert.equal(missing.status, 2)
    assert.match(missing.stderr, /baseline missing/)
  })

  test('worker-gate registers the ratchet in its static phase', (t: TestContext) => {
    const root = fixtureRoot(t, {}, {})
    for (const f of ['worker-gate.sh', 'check-state-dir-reads.mts'])
      writeFileSync(join(root, 'scripts', f), readFileSync(join(REPO_ROOT, 'scripts', f)))
    const gate = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
      cwd: root,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(gate.status, 0, gate.stderr)
    const line = gate.stdout.split('\n').find(l => l.includes('scripts/check-state-dir-reads.mts'))
    assert.ok(line, 'check-state-dir-reads must be a registered static check')
    assert.deepEqual(line.split('\t').slice(1), ['node', 'scripts/check-state-dir-reads.mts'])
  })
})
