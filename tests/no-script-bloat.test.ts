/**
 * NO-SCRIPT-BLOAT structural locks (operator directive: structural, load-independent, never a wall-clock threshold):
 *   (a) `scripts/static-invariants/no-script-bloat.mts`: every rule catches one planted violation over the clean
 *       snapshot tree (new check script, new baseline JSON, spawn / RegExp in a loop, stray `ts.createProgram`, direct
 *       fs in a plugin, a stale snapshot entry, a shrunk AST debt pin);
 *   (b) `scripts/lib/static-check-spawn-meter.mts` + `scripts/run-static-checks.ts`: the spawn meter counts live ESM
 *       bindings, the ceiling and the parse-key monitor are pure, and the real runner process fails a registered
 *       check without `main()` and one that spawns past the ceiling.
 * Spawns: the meter probes use an absent binary (ENOENT, no process starts); one real runner process end to end.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import {
  createRepoContext,
  runInvariants,
  type FixtureFiles,
} from '../scripts/check-repo-invariants.mts'
import {
  createParseKeyMonitor,
  installSpawnMeter,
  spawnCeilingBreach,
} from '../scripts/lib/static-check-spawn-meter.mts'
import { invariant } from '../scripts/static-invariants/no-script-bloat.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const RUNNER = join(REPO_ROOT, 'scripts', 'run-static-checks.ts')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-no-script-bloat-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let trees = 0
function tree(files: FixtureFiles): string {
  const root = join(scratch, `t${(trees += 1)}`)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function violations(overlay: FixtureFiles, drop: readonly string[] = []): readonly string[] {
  const files: Record<string, string> = { ...invariant.fixtures.clean, ...overlay }
  for (const rel of drop) delete files[rel]
  return runInvariants([invariant], createRepoContext(tree(files))).rules[0]!.violations
}

test('the clean snapshot tree passes', () => {
  assert.deepEqual(violations({}), [])
})

const PLANTED: readonly (readonly [string, FixtureFiles, RegExp])[] = [
  [
    'a new standalone check script',
    { 'scripts/check-new-guard.mts': 'export function main() {}\n' },
    /^standalone-check: new scripts\/check-new-guard\.mts\. Add a small plugin rule in scripts\/static-invariants/,
  ],
  [
    'a new baseline JSON hub',
    { 'scripts/new-ratchet-baseline.json': '{}\n' },
    /^baseline-json: new scripts\/new-ratchet-baseline\.json/,
  ],
  [
    'a per-commit spawn in a for-of body',
    { 'scripts/static-invariants/p.mts': "for (const c of cs) execFileSync('git', ['show', c])\n" },
    /^spawn-in-loop: scripts\/static-invariants\/p\.mts has 1 hit/,
  ],
  [
    'gateGitRead in a .map callback',
    { 'scripts/static-invariants/p.mts': 'export const x = cs.map(c => gateGitRead(c))\n' },
    /^spawn-in-loop: /,
  ],
  [
    'a spawn in a while condition',
    { 'scripts/static-invariants/p.mts': "while (cp.spawnSync('git').status) {}\n" },
    /^spawn-in-loop: /,
  ],
  [
    'new RegExp in a .forEach callback',
    { 'scripts/static-invariants/p.mts': 'ws.forEach(w => new RegExp(w))\n' },
    /^regexp-in-loop: /,
  ],
  [
    'ts.createProgram outside the TypeChecker bedrock',
    { 'scripts/static-invariants/p.mts': 'export const p = ts.createProgram([], {})\n' },
    /^create-program: scripts\/static-invariants\/p\.mts/,
  ],
  [
    'readFileSync in a static-invariants plugin',
    { 'scripts/static-invariants/p.mts': "import { readFileSync } from 'node:fs'\n" },
    /^plugin-fs: /,
  ],
]

for (const [name, overlay, expected] of PLANTED)
  test(`rejects ${name}`, () => {
    const out = violations(overlay)
    assert.equal(out.length, 1, out.join('\n'))
    assert.match(out[0]!, expected)
  })

test('spawns and RegExps hoisted out of a loop pass; a check script may spawn once outside loops', () => {
  const out = violations({
    'scripts/static-invariants/p.mts':
      "const RE = new RegExp('a')\nconst log = spawnSync('git', ['log'])\nfor (const l of spawnSync('git').stdout) RE.test(l)\n",
  })
  assert.deepEqual(out, [])
})

test('a deleted snapshot entry must leave the shrink-only list in the same diff', () => {
  const out = violations({}, ['scripts/check-unwired.ts'])
  assert.deepEqual(out, [
    'scripts/check-unwired.ts is gone: drop it from STANDALONE_CHECK_SCRIPTS (shrink-only) in the same diff',
  ])
})

test('pinned AST debt is exact: one more hit fails, a shrink demands a lower pin', () => {
  const rel = 'scripts/check-v8-contamination.ts'
  const pinned = invariant.fixtures.clean[rel]!
  assert.match(
    violations({ [rel]: `${pinned}for (const w of ws) new RegExp(w)\n` })[0]!,
    /has 2 hit/,
  )
  assert.match(
    violations({ [rel]: 'export function main() {}\n' })[0]!,
    /shrank to 0 hit\(s\): lower its AST_DEBT pin from 1/,
  )
})

test('the spawn meter counts live ESM named bindings and resets per take()', () => {
  const meter = installSpawnMeter()
  assert.equal(installSpawnMeter(), meter, 'install is idempotent')
  meter.take()
  const absent = 'kovo-no-script-bloat-absent-binary'
  assert.equal(spawnSync(absent).error?.message.includes('ENOENT'), true)
  assert.equal(spawnSync(absent).error !== undefined, true)
  assert.equal(meter.take(), 2)
  assert.equal(meter.take(), 0)
})

/** The operator-approved structural spawn ceiling (`STATIC_CHECK_SPAWN_CEILING`). */
const CEILING = 4

test('the spawn ceiling: 0 and the constant pass, one more fails, a pinned debt check is exempt', () => {
  assert.equal(spawnCeilingBreach('scripts/check-x.ts', 0), null)
  assert.equal(spawnCeilingBreach('scripts/check-x.ts', CEILING), null)
  assert.match(
    spawnCeilingBreach('scripts/check-x.ts', CEILING + 1)!,
    /SPAWN-CEILING scripts\/check-x\.ts launched 5 child processes/,
  )
  assert.equal(spawnCeilingBreach('scripts/check-oxfmt-changed.mjs', 676), null)
})

test('the parse-key monitor flags a jsDoc / parent-pointer divergence, never a parent-less repeat', () => {
  const monitor = createParseKeyMonitor(ts.createSourceFile, '/r')
  const parse = (target: ts.ScriptTarget | ts.CreateSourceFileOptions, parents: boolean) =>
    monitor.createSourceFile('a.ts', 'export {}\n', target, parents)
  monitor.setCheck('first')
  parse(ts.ScriptTarget.Latest, true)
  monitor.setCheck('parentless')
  parse(ts.ScriptTarget.Latest, false)
  monitor.setCheck('jsdoc')
  parse(
    { languageVersion: ts.ScriptTarget.Latest, jsDocParsingMode: ts.JSDocParsingMode.ParseNone },
    true,
  )
  assert.deepEqual(
    monitor.divergences().map(d => [d.check, d.file]),
    [['jsdoc', '/r/a.ts']],
  )
})

test('real runner process: a check without main() and one past the spawn ceiling fail closed', () => {
  const root = tree({
    'scripts/check-no-main.mts': 'process.exit(0)\n',
    'scripts/check-storm.mts':
      "import { spawnSync } from 'node:child_process'\n" +
      "export function main(): number {\n  for (let i = 0; i < 5; i += 1) spawnSync('kovo-absent-binary')\n  return 0\n}\n",
    'scripts/check-pure.mts': 'export function main(): number {\n  return 0\n}\n',
    'specs.tsv':
      'no main\tnode\tscripts/check-no-main.mts\nstorm\tnode\tscripts/check-storm.mts\npure\tnode\tscripts/check-pure.mts\n',
  })
  const res = spawnSync(process.execPath, [RUNNER, '--specs', 'specs.tsv', '--json'], {
    cwd: root,
    encoding: 'utf8',
  })
  assert.equal(res.status, 1, res.stderr)
  const report = JSON.parse(res.stdout) as {
    failed: number
    results: { label: string; code: number; spawns: number | null; mode: string }[]
  }
  assert.deepEqual(
    report.results.map(r => [r.label, r.mode, r.code, r.spawns]),
    [
      ['no main', 'in-process', 1, 0],
      ['storm', 'in-process', 1, 5],
      ['pure', 'in-process', 0, 0],
    ],
  )
})
