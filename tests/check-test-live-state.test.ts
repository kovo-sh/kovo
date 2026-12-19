/**
 * check-test-live-state: tests must not touch live repo or host state (TRAIN-RELIABILITY c).
 * Pure AST path resolution + the real CLI against a temp repo root, the live repo, and worker-gate registration.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { findLiveStateHits } from '../scripts/check-test-live-state.mts'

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
  findLiveStateHits(text, file).map(h => `${h.call}:${h.line}`)

function run(args: string[], cwd = HERE) {
  return spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8', timeout: 20_000 })
}

function fixtureRoot(t: TestContext, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'test-live-state-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  mkdirSync(join(root, 'tests'), { recursive: true })
  return root
}

/** A test verifying the checked-in file opts in with its in-file tag. */
const OPTED_IN = `// @live-state: verifies the checked-in quarantine file\n${READ_QUARANTINE}`

describe('check-test-live-state path resolution', () => {
  test('a copy, a read and a write of repo state are flagged', () => {
    assert.deepEqual(targets(COPY_QUARANTINE), ['copyFileSync:7'])
    assert.deepEqual(targets(READ_QUARANTINE), ['readFileSync:6'])
    assert.deepEqual(
      targets(`${HEADER}writeFileSync(join(REPO_ROOT, 'tests/QUARANTINE.json'), '{}')\n`),
      ['writeFileSync:6'],
    )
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
    assert.deepEqual(targets(`${HEADER}readFileSync('/tmp/.kovo/x')\n`), [])
  })

  test('every repo-root and home spelling resolves', () => {
    const cases = [
      "existsSync(join(process.cwd(), '.kovo', 'tsc.tsbuildinfo'))",
      "readFileSync('.kovo/dyad/x.sqlite')",
      "readFileSync(new URL('../tests/QUARANTINE.json', import.meta.url))",
      "readFileSync(join(import.meta.dirname, 'QUARANTINE.json'))",
      'readFileSync(`${REPO_ROOT}/tests/QUARANTINE.json`)',
      "readFileSync(REPO_ROOT + '/.kovo/x')",
      "existsSync(join(homedir(), '.config', 'kovo', 'live-status.md'))",
      "readFileSync(join(process.env.HOME ?? '', '.config/kovo/x'))",
      "readFileSync('~/.config/kovo/backlog.md')",
    ]
    for (const src of cases) assert.equal(targets(`${HEADER}${src}\n`).length, 1, src)
    // A helper one dir deeper: import.meta.url + '..', '..' is still the repo root.
    const helper =
      "import { copyFileSync } from 'node:fs'\nimport { join, resolve, dirname } from 'node:path'\n" +
      "import { fileURLToPath } from 'node:url'\n" +
      "export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')\n" +
      "copyFileSync(join(REPO_ROOT, 'tests', 'QUARANTINE.json'), '/tmp/x')\n"
    assert.deepEqual(targets(helper, 'tests/helpers/h.ts'), ['copyFileSync:5'])
    // An imported REPO_ROOT is the repo root by convention; a comment never counts.
    const imported =
      "import { REPO_ROOT } from './helpers/h.ts'\n// readFileSync(join(REPO_ROOT, '.kovo'))\n"
    assert.deepEqual(targets(`${imported}fs.existsSync(join(REPO_ROOT, '.kovo'))\n`), [
      'existsSync:3',
    ])
  })
})

describe('check-test-live-state CLI (real process)', () => {
  test('the live repo holds', () => {
    const r = run([])
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stdout, /check-test-live-state: OK/)
  })

  test('a new live-state read fails with its line; fixtures and opted-in files pass', (t: TestContext) => {
    const root = fixtureRoot(t, {
      'tests/opted.test.ts': OPTED_IN,
      'tests/new.test.ts': READ_QUARANTINE,
      'tests/fx.test.ts': FIXTURE_ONLY,
    })
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /FAIL \[check-test-live-state\] tests\/new\.test\.ts:6 readFileSync\(\)/)
    assert.doesNotMatch(r.stderr, /opted\.test\.ts|fx\.test\.ts/)
    rmSync(join(root, 'tests', 'new.test.ts'))
    assert.equal(run(['--root', root]).status, 0)
  })

  test('a stale @live-state tag fails; a bad argument exits 2', (t: TestContext) => {
    const root = fixtureRoot(t, {
      'tests/fixed.test.ts': `/**\n * @live-state: old reason\n */\n${FIXTURE_ONLY}`,
    })
    const r = run(['--root', root])
    assert.equal(r.status, 1)
    assert.match(r.stderr, /tests\/fixed\.test\.ts: stale @live-state tag/)
    assert.equal(run(['--bogus']).status, 2)
  })

  test('worker-gate registers the check in its static phase', (t: TestContext) => {
    const root = fixtureRoot(t, {})
    mkdirSync(join(root, 'scripts'), { recursive: true })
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
