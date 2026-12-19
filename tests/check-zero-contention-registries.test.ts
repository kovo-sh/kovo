/**
 * Legacy-oracle freeze in `scripts/check-zero-contention-registries.ts`: real-process runs over fixture roots show an
 * unchanged, deleted, or shrunk frozen legacy oracle passes, net-new LOC fails closed pointing at the C95 replacement,
 * and the manifest itself is shrink-only against a git base (raising `maxLines` or dropping a live file fails). The
 * real checkout gates the C103 TP scenario registry (the retired OSS-TP corpus ratchet no longer runs).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-zero-contention-registries.ts')
const MANIFEST = 'scripts/legacy-oracle-freeze.json'
const REGISTRY_FILES = [
  'tests/kernel-parity-pin.test.ts',
  'src/server/verify/coding-prove/prove-host-settlement.ts',
  'scripts/static-invariants/no-script-bloat.mts',
  'scripts/lib/static-check-spawn-meter.mts',
]
const LEGACY_A = 'src/server/kernel/oracles/legacy-alpha.ts'
const LEGACY_B = 'src/server/kernel/oracles/legacy-beta.ts'
const BODY_A = 'export const a = 1\n\nexport const b = 2\nexport const c = 3\n' // 3 non-blank lines
const BODY_B = 'export const d = 4\n' // 1 non-blank line

interface Entry {
  file: string
  maxLines: number
  replacement: string
  sunsetTicket: string
}
interface LegacyJson {
  status: string
  files: { file: string; status: string; lines?: number; maxLines: number }[]
  manifestDiff: { kind: string }
  remainingFiles: number
  remainingLines: number
}

function entry(file: string, maxLines: number): Entry {
  return {
    file,
    maxLines,
    replacement: 'evaluateCausalProof via adaptFixture',
    sunsetTicket: 'C95-W2',
  }
}

function run(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const env = { ...process.env }
  delete env.KOVO_GATE_BASE_REF
  const res = spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 30_000,
    env,
  })
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

function write(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}

function writeManifest(root: string, files: readonly Entry[]): void {
  write(root, MANIFEST, `${JSON.stringify({ files }, null, 2)}\n`)
}

/** Fixture root: real registry files plus two synthetic frozen legacy oracles at their exact line counts. */
function fixture(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'legacy-oracle-freeze-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const rel of REGISTRY_FILES) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO_ROOT, rel), join(root, rel))
  }
  write(root, LEGACY_A, BODY_A)
  write(root, LEGACY_B, BODY_B)
  writeManifest(root, [entry(LEGACY_A, 3), entry(LEGACY_B, 1)])
  return root
}

function legacyJson(
  root: string,
  extra: readonly string[] = [],
): { status: number | null; legacy: LegacyJson } {
  const res = run(['--root', root, '--json', ...extra])
  const parsed = JSON.parse(res.status === 0 ? res.stdout : res.stderr) as {
    legacyOracleFreeze: LegacyJson
  }
  return { status: res.status, legacy: parsed.legacyOracleFreeze }
}

function git(root: string, args: readonly string[]): void {
  const res = spawnSync('git', args, { cwd: root, encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr)
}

function commitFixture(root: string): void {
  git(root, ['init', '-q', '-b', 'main'])
  git(root, ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'add', '-A'])
  git(root, [
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.invalid',
    'commit',
    '-q',
    '-m',
    'base',
  ])
}

test('the real checkout freezes every listed legacy oracle at or below its measured ceiling', () => {
  const res = run(['--json'])
  assert.equal(res.status, 0, res.stderr)
  const legacy = (JSON.parse(res.stdout) as { legacyOracleFreeze: LegacyJson }).legacyOracleFreeze
  assert.equal(legacy.status, 'checked')
  const manifest = JSON.parse(readFileSync(join(REPO_ROOT, MANIFEST), 'utf8')) as { files: Entry[] }
  assert.ok(manifest.files.length > 0)
  for (const f of legacy.files)
    assert.ok(f.status === 'frozen' || f.status === 'retired', JSON.stringify(f))
  const text = run([]).stdout
  assert.match(
    text,
    /legacy-oracle-freeze PASS: \d+ frozen legacy oracle file\(s\), \d+ legacy LOC remaining/,
  )
})

test('an unchanged frozen legacy oracle passes and the summary counts its LOC', t => {
  const { status, legacy } = legacyJson(fixture(t))
  assert.equal(status, 0)
  assert.equal(legacy.remainingFiles, 2)
  assert.equal(legacy.remainingLines, 4)
  assert.equal(legacy.manifestDiff.kind, 'no_base')
})

test('a deleted (retired) legacy oracle passes and drops out of the remaining LOC', t => {
  const root = fixture(t)
  rmSync(join(root, LEGACY_A))
  const { status, legacy } = legacyJson(root)
  assert.equal(status, 0)
  assert.equal(legacy.files.find(f => f.file === LEGACY_A)?.status, 'retired')
  assert.equal(legacy.remainingFiles, 1)
  assert.equal(legacy.remainingLines, 1)
})

test('a shrunk legacy oracle passes with a hint to lower maxLines', t => {
  const root = fixture(t)
  write(root, LEGACY_A, 'export const a = 1\n')
  const res = run(['--root', root])
  assert.equal(res.status, 0, res.stderr)
  assert.ok(res.stdout.includes(`shrunk ${LEGACY_A} 1/3 (lower maxLines to 1)`), res.stdout)
})

test('net-new LOC in a frozen legacy oracle fails closed pointing at the C95 replacement', t => {
  const root = fixture(t)
  write(root, LEGACY_A, `${BODY_A}export const feature = 5\n`)
  const res = run(['--root', root])
  assert.equal(res.status, 1, res.stdout)
  assert.ok(
    res.stderr.includes(`${LEGACY_A} has 4 non-blank lines, over its frozen legacy ceiling of 3`),
    res.stderr,
  )
  assert.ok(
    res.stderr.includes('build on evaluateCausalProof via adaptFixture instead'),
    res.stderr,
  )
})

test('blank lines do not count toward the frozen ceiling', t => {
  const root = fixture(t)
  write(root, LEGACY_A, `${BODY_A}\n\n   \n`)
  assert.equal(run(['--root', root]).status, 0)
})

test('a missing or malformed manifest fails closed', t => {
  const root = fixture(t)
  writeManifest(root, [entry(LEGACY_A, 3), entry(LEGACY_A, 3)])
  const dup = run(['--root', root])
  assert.equal(dup.status, 1)
  assert.ok(dup.stderr.includes('is listed twice'), dup.stderr)
  rmSync(join(root, MANIFEST))
  const missing = run(['--root', root])
  assert.equal(missing.status, 1)
  assert.ok(missing.stderr.includes(`cannot read ${MANIFEST}`), missing.stderr)
})

test('the manifest is shrink-only against the git base', t => {
  const root = fixture(t)
  commitFixture(root)
  assert.equal(legacyJson(root, ['--base', 'main']).legacy.manifestDiff.kind, 'shrink_only')

  writeManifest(root, [entry(LEGACY_A, 4), entry(LEGACY_B, 1)])
  const raised = run(['--root', root, '--base', 'main'])
  assert.equal(raised.status, 1, raised.stdout)
  assert.ok(raised.stderr.includes(`${LEGACY_A} maxLines raised 3 -> 4`), raised.stderr)

  writeManifest(root, [entry(LEGACY_B, 1)])
  const dropped = run(['--root', root, '--base', 'main'])
  assert.equal(dropped.status, 1, dropped.stdout)
  assert.ok(
    dropped.stderr.includes(`${LEGACY_A} was dropped from the freeze while the file still exists`),
  )

  rmSync(join(root, LEGACY_A))
  assert.equal(run(['--root', root, '--base', 'main']).status, 0)

  write(root, LEGACY_A, BODY_A)
  writeManifest(root, [
    entry(LEGACY_A, 3),
    entry(LEGACY_B, 1),
    entry('src/server/kernel/oracles/legacy-g.ts', 2),
  ])
  write(root, 'src/server/kernel/oracles/legacy-g.ts', 'a\nb\n')
  assert.equal(run(['--root', root, '--base', 'main']).status, 0, 'freezing an extra file tightens')
})

test('an unresolvable base fails closed; a base without the manifest is the bootstrap landing', t => {
  const root = fixture(t)
  const bad = run(['--root', root, '--base', 'no-such-ref'])
  assert.equal(bad.status, 1, bad.stdout)
  assert.ok(bad.stderr.includes('cannot resolve base no-such-ref'), bad.stderr)
  rmSync(join(root, MANIFEST))
  commitFixture(root)
  writeManifest(root, [entry(LEGACY_A, 3)])
  assert.equal(legacyJson(root, ['--base', 'main']).legacy.manifestDiff.kind, 'bootstrap')
})

test('the real checkout gates the TP scenario registry, never the retired OSS-TP corpus ratchet', () => {
  const res = run(['--json'])
  assert.equal(res.status, 0, res.stderr)
  const report = JSON.parse(res.stdout) as Record<string, unknown> & {
    tpScenarios: { kind: string }
  }
  assert.equal(report.tpScenarios.kind, 'ok')
  assert.deepEqual(Object.keys(report).sort(), [
    'generatedIndexes',
    'legacyOracleFreeze',
    'ok',
    'reports',
    'tpScenarios',
  ])
  const text = run([]).stdout
  assert.match(text, /ok {3}tp-scenarios \d+ scenario\(s\)/)
  assert.doesNotMatch(text, /oss-tp-corpus/)
})

test('the NO-SCRIPT-BLOAT allowlists are shrink-only: one more standalone check script fails closed', t => {
  const root = fixture(t)
  const rel = 'scripts/static-invariants/no-script-bloat.mts'
  const text = readFileSync(join(root, rel), 'utf8')
  const grown = text.replace(
    'const STANDALONE_CHECK_SCRIPTS: readonly string[] = [\n',
    "const STANDALONE_CHECK_SCRIPTS: readonly string[] = [\n  'scripts/check-new-guard.ts',\n",
  )
  assert.notEqual(grown, text)
  write(root, rel, grown)
  const res = run(['--root', root])
  assert.equal(res.status, 1)
  assert.match(
    res.stderr,
    /FAIL standalone-check-scripts \d+\/\d+ .*STANDALONE_CHECK_SCRIPTS has \d+ entries/,
  )
  assert.match(
    res.stderr,
    /static-invariants\/\*\.mts instead of a new standalone scripts\/check-\* script/,
  )
})
