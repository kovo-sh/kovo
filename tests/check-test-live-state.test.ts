/**
 * check-test-live-state: tests must not read/copy live repo or host state (TRAIN-RELIABILITY c).
 * Pure AST path resolution + the real CLI against a temp repo root, the live repo baseline, and worker-gate registration.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildTestLiveStateBaseline,
  evaluateTestLiveState,
  findLiveStateHits,
  type AllowEntry,
} from '../scripts/check-test-live-state.mts'

const HERE = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(HERE, 'scripts', 'check-test-live-state.mts')

const HEADER =
  "import { copyFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'\n" +
  "import { homedir, tmpdir } from 'node:os'\n" +
  "import { dirname, join, resolve } from 'node:path'\n" +
  "import { fileURLToPath } from 'node:url'\n" +
  "const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')\n"
const COPY_QUARANTINE = `${HEADER}const d = mkdtempSync(join(tmpdir(), 'x-'))
copyFileSync(join(REPO_ROOT, 'tests', 'QUARANTINE.json'), join(d, 'tests', 'QUARANTINE.json'))
`
const READ_QUARANTINE = `${HEADER}JSON.parse(readFileSync(join(REPO_ROOT, 'tests/QUARANTINE.json'), 'utf8'))\n`
const FIXTURE_ONLY = `${HEADER}const repo = mkdtempSync(join(tmpdir(), 'x-'))
writeFileSync(join(repo, 'tests', 'QUARANTINE.json'), '{}')
readFileSync(join(repo, 'tests', 'QUARANTINE.json'), 'utf8')
existsSync(join(repo, '.kovo', 'tsc.tsbuildinfo'))
copyFileSync(join(repo, 'tests/QUARANTINE.json'), join(repo, 'x.json'))
`

const targets = (text: string, file = 'tests/a.test.ts'): string[] =>
  findLiveStateHits(text, file).map(h => `${h.call}:${h.target}`)

function run(args: string[], cwd = HERE) {
  return spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8', timeout: 20_000 })
}

function fixtureRoot(
  t: TestContext,
  files: Record<string, string>,
  baseline: Record<string, number>,
  allow: AllowEntry[] = [],
): string {
  const root = mkdtempSync(join(tmpdir(), 'test-live-state-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'test-live-state-baseline.json'),
    `${JSON.stringify(buildTestLiveStateBaseline(baseline, allow), null, 2)}\n`,
  )
  return root
}

describe('check-test-live-state path resolution', () => {
  test('a copy and a read of repo state are flagged', () => {
    assert.deepEqual(targets(COPY_QUARANTINE), ['copyFileSync:tests/QUARANTINE.json'])
    assert.deepEqual(targets(READ_QUARANTINE), ['readFileSync:tests/QUARANTINE.json'])
  })

  test('fixture writes and fixture-rooted reads are not flagged', () => {
    assert.deepEqual(targets(FIXTURE_ONLY), [])
    assert.deepEqual(
      targets(`${HEADER}let repo = ''\nrepo = mkdtempSync('x')\nexistsSync(join(repo, '.kovo'))\n`),
      [],
    )
    assert.deepEqual(
      targets(`${HEADER}const f = (root: string) => readFileSync(join(root, '.kovo/x'))\n`),
      [],
    )
  })

  test('every repo-root and home spelling resolves', () => {
    const cases: [string, string][] = [
      ["existsSync(join(process.cwd(), '.kovo', 'tsc.tsbuildinfo'))", 'existsSync:.kovo/'],
      ["readFileSync('.kovo/dyad/x.sqlite')", 'readFileSync:.kovo/'],
      [
        "readFileSync(new URL('../tests/QUARANTINE.json', import.meta.url))",
        'readFileSync:tests/QUARANTINE.json',
      ],
      [
        "readFileSync(join(import.meta.dirname, 'QUARANTINE.json'))",
        'readFileSync:tests/QUARANTINE.json',
      ],
      ['readFileSync(`${REPO_ROOT}/tests/QUARANTINE.json`)', 'readFileSync:tests/QUARANTINE.json'],
      ["readFileSync(REPO_ROOT + '/.kovo/x')", 'readFileSync:.kovo/'],
      [
        "existsSync(join(homedir(), '.config', 'kovo', 'live-status.md'))",
        'existsSync:~/.config/kovo/',
      ],
      [
        "readFileSync(join(process.env.HOME ?? '', '.config/kovo/x'))",
        'readFileSync:~/.config/kovo/',
      ],
    ]
    for (const [src, want] of cases) assert.deepEqual(targets(`${HEADER}${src}\n`), [want], src)
    // A helper one dir deeper: import.meta.url + '..', '..' is still the repo root.
    const helper =
      "import { copyFileSync } from 'node:fs'\nimport { join, resolve, dirname } from 'node:path'\n" +
      "import { fileURLToPath } from 'node:url'\n" +
      "export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')\n" +
      "copyFileSync(join(REPO_ROOT, 'tests', 'QUARANTINE.json'), '/tmp/x')\n"
    assert.deepEqual(targets(helper, 'tests/helpers/h.ts'), ['copyFileSync:tests/QUARANTINE.json'])
    // An imported REPO_ROOT is the repo root by convention; a comment never counts.
    const imported =
      "import { REPO_ROOT } from './helpers/h.ts'\n// readFileSync(join(REPO_ROOT, '.kovo'))\n"
    assert.deepEqual(targets(`${imported}fs.existsSync(join(REPO_ROOT, '.kovo'))\n`), [
      'existsSync:.kovo/',
    ])
  })

  test('ratchet: growth fails, allow entries exempt their file+target, stale allows fail', () => {
    const hits = [
      ...findLiveStateHits(READ_QUARANTINE, 'tests/q.test.ts'),
      ...findLiveStateHits(COPY_QUARANTINE, 'tests/b.test.ts'),
    ]
    const allow = [
      { file: 'tests/q.test.ts', target: 'tests/QUARANTINE.json', reason: 'verifies the file' },
    ]
    const ok = evaluateTestLiveState(hits, { files: { 'tests/b.test.ts': 1 }, allow })
    assert.equal(ok.ok, true)
    assert.equal(ok.current, 1)
    const grown = evaluateTestLiveState(hits, { files: {}, allow })
    assert.deepEqual(
      grown.grown.map(g => g.file),
      ['tests/b.test.ts'],
    )
    const stale = evaluateTestLiveState(hits, {
      files: { 'tests/b.test.ts': 1, 'tests/q.test.ts': 1 },
      allow: [{ file: 'tests/gone.test.ts', target: '.kovo/', reason: 'x' }],
    })
    assert.equal(stale.ok, false)
    assert.equal(stale.staleAllow.length, 1)
  })
})

describe('check-test-live-state CLI (real process)', () => {
  test('live repo stays within its baseline', () => {
    const r = run(['--json'])
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const report = JSON.parse(r.stdout) as { ok: boolean; grown: unknown[]; staleAllow: unknown[] }
    assert.equal(report.ok, true)
    assert.deepEqual(report.grown, [])
    assert.deepEqual(report.staleAllow, [])
  })

  test('a new live-state read fails with its line and --update-baseline refuses it', (t: TestContext) => {
    const root = fixtureRoot(
      t,
      {
        'tests/old.test.ts': COPY_QUARANTINE,
        'tests/new.test.ts': READ_QUARANTINE,
        'tests/fx.test.ts': FIXTURE_ONLY,
      },
      { 'tests/old.test.ts': 1 },
    )
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.match(
      r.stderr,
      /FAIL \[check-test-live-state\] tests\/new\.test\.ts: 1 live-state read\(s\) > baseline 0/,
    )
    assert.match(r.stderr, /tests\/new\.test\.ts:6 readFileSync\(…tests\/QUARANTINE\.json\)/)
    assert.doesNotMatch(r.stderr, /old\.test\.ts|fx\.test\.ts/)
    const upd = run(['--root', root, '--update-baseline'])
    assert.equal(upd.status, 1)
    assert.match(upd.stderr, /--update-baseline refused/)
  })

  test('a fixed test shrinks the baseline and prunes its stale allow; a missing baseline exits 2', (t: TestContext) => {
    const root = fixtureRoot(t, { 'tests/old.test.ts': FIXTURE_ONLY }, { 'tests/old.test.ts': 1 }, [
      {
        file: 'tests/gone.test.ts',
        target: 'tests/QUARANTINE.json',
        reason: 'verifies the checked-in file',
      },
    ])
    const check = run(['--root', root])
    assert.equal(check.status, 1)
    assert.match(check.stderr, /stale allow entry tests\/gone\.test\.ts -> tests\/QUARANTINE\.json/)
    const r = run(['--root', root, '--update-baseline'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /baseline shrunk to 0/)
    const doc = JSON.parse(
      readFileSync(join(root, 'scripts', 'test-live-state-baseline.json'), 'utf8'),
    )
    assert.deepEqual(doc.files, {})
    assert.deepEqual(doc.allow, [])
    rmSync(join(root, 'scripts', 'test-live-state-baseline.json'))
    const missing = run(['--root', root])
    assert.equal(missing.status, 2)
    assert.match(missing.stderr, /baseline missing/)
  })

  test('worker-gate registers the ratchet in its static phase', (t: TestContext) => {
    const root = fixtureRoot(t, {}, {})
    for (const f of ['worker-gate.sh', 'check-test-live-state.mts'])
      writeFileSync(join(root, 'scripts', f), readFileSync(join(HERE, 'scripts', f)))
    const gate = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
      cwd: root,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(gate.status, 0, gate.stderr)
    const line = gate.stdout.split('\n').find(l => l.includes('scripts/check-test-live-state.mts'))
    assert.ok(line, 'check-test-live-state must be a registered static check')
    assert.deepEqual(line.split('\t').slice(1), ['node', 'scripts/check-test-live-state.mts'])
  })
})
