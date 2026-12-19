/**
 * Real-process E2E for the static-check runner CLI (`node scripts/run-static-checks.ts`): spawns the actual script
 * against a tiny `--specs` TSV fixture tree, so `main()` installs the process-wide spawn meter after
 * `sharedTreeContext`, wraps the shared TypeScript hook in the parse-key monitor, and prints the stderr WARN line and
 * the `--json` summary (`spawns`, `parseKeyDivergence`, per-check results) exactly as the merge gate sees them.
 * The fixture checks only `spawnSync` an absent binary (ENOENT, no process starts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const RUNNER = resolve(dirname(fileURLToPath(import.meta.url)), '../scripts/run-static-checks.ts')
const root = mkdtempSync(join(tmpdir(), 'kovo-run-static-checks-cli-'))
after(() => rmSync(root, { recursive: true, force: true }))

const files: Record<string, string> = {
  'src/a.ts': 'export const a = 1\n',
  'scripts/check-pure.mts':
    "import { readFileSync } from 'node:fs'\nimport ts from 'typescript-v6'\n" +
    'export function main(): number {\n' +
    "  ts.createSourceFile('src/a.ts', readFileSync('src/a.ts', 'utf8'), ts.ScriptTarget.Latest, true)\n" +
    "  console.log('pure ok')\n  return 0\n}\n",
  'scripts/check-divergent.mts':
    "import { readFileSync } from 'node:fs'\nimport ts from 'typescript-v6'\n" +
    'export function main(): number {\n' +
    '  const opts = { languageVersion: ts.ScriptTarget.Latest, jsDocParsingMode: ts.JSDocParsingMode.ParseNone }\n' +
    "  ts.createSourceFile('src/a.ts', readFileSync('src/a.ts', 'utf8'), opts, true)\n  return 0\n}\n",
  'scripts/check-storm.mts':
    "import { spawnSync } from 'node:child_process'\n" +
    "export function main(): number {\n  for (let i = 0; i < 5; i += 1) spawnSync('kovo-absent-binary')\n  return 0\n}\n",
  'scripts/check-no-main.mts': 'process.exit(0)\n',
  'specs.tsv': [
    'pure\tnode\tscripts/check-pure.mts',
    'divergent\tnode\tscripts/check-divergent.mts',
    'storm\tnode\tscripts/check-storm.mts',
    'no main\tnode\tscripts/check-no-main.mts',
  ].join('\n'),
}
for (const [rel, text] of Object.entries(files)) {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}

function runCli(...args: string[]) {
  return spawnSync(process.execPath, [RUNNER, '--specs', 'specs.tsv', ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 30_000,
  })
}

test('CLI --json: spawn meter fails a storm and a missing main(), parse-key divergence warns on stderr', () => {
  const res = runCli('--json')
  assert.equal(res.status, 1, res.stderr)
  const summary = JSON.parse(res.stdout) as {
    status: string
    failed: number
    inProcess: number
    spawns: number
    parseKeyDivergence: { check: string; files: number; sample: { file: string } }[]
    results: { label: string; mode: string; code: number; spawns: number | null }[]
  }
  assert.equal(summary.status, 'fail')
  assert.deepEqual(
    summary.results.map(r => [r.label, r.mode, r.code, r.spawns]),
    [
      ['pure', 'in-process', 0, 0],
      ['divergent', 'in-process', 0, 0],
      ['storm', 'in-process', 1, 5],
      ['no main', 'in-process', 1, 0],
    ],
  )
  assert.equal(summary.failed, 2)
  assert.equal(summary.inProcess, 4)
  assert.equal(summary.spawns, 5)
  assert.deepEqual(
    summary.parseKeyDivergence.map(d => [d.check, d.files, d.sample.file]),
    [['divergent', 1, join(root, 'src/a.ts')]],
  )
  assert.match(
    res.stderr,
    /run-static-checks: WARN parse-key divergence: divergent re-parsed 1 shared file/,
  )
})

test('CLI text mode: prints each check, the SPAWN-CEILING breach and the summary, without a divergence warning', () => {
  const res = runCli('--only', 'check-pure,check-storm')
  assert.equal(res.status, 1, res.stderr)
  assert.match(res.stdout, /== pure\npure ok\n/)
  assert.match(res.stdout, /SPAWN-CEILING scripts\/check-storm\.mts launched 5 child processes/)
  assert.match(res.stdout, /FAILED: storm \(exit 1\)/)
  assert.match(res.stdout, /run-static-checks: FAIL — 2 checks \(2 in-process\).*; 1 failed/)
  assert.doesNotMatch(res.stderr, /WARN parse-key divergence/)
})
