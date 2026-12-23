/**
 * Real-process exit contract of scripts/check-strict-scope.ts and its consumer, the standalone
 * scripts/lib/gate-strict-scope.sh entry. Only a lane that FAILED ON THE TREE (tsc diagnostics or a worker/analyzers
 * leak) is a verdict (exit 1); a lane whose tsc never finished (signal kill such as OOM) names none (exit 2), and the
 * gate relays that as INFRA (75), never a FAIL blamed on the branch. A tree FAIL outranks a killed lane.
 *
 * The REAL checker is copied into a temp checkout whose `node_modules/typescript/bin/tsc` is a loopback shim (the
 * checker resolves tsc beside itself); the shim reads `fake-tsc.json` in its cwd for each lane's behaviour.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')

type Lane = 'pass' | 'diag' | 'leak' | 'kill'

const FAKE_TSC = `const fs = require('node:fs')
const path = require('node:path')
const config = process.argv[process.argv.indexOf('-p') + 1]
const mode = JSON.parse(fs.readFileSync('fake-tsc.json', 'utf8'))[config]
if (mode === 'kill') process.kill(process.pid, 'SIGKILL')
if (mode === 'diag') { console.log(config + '(1,1): error TS2322: fixture diagnostic'); process.exit(2) }
if (mode === 'leak') console.log(path.join(process.cwd(), 'worker/analyzers/x.ts'))
process.exit(0)
`

function checkout(t: TestContext, strict: Lane, scripts: Lane): { wt: string; cache: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-check-strict-scope-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  mkdirSync(join(wt, 'scripts/lib'), { recursive: true })
  mkdirSync(join(wt, 'node_modules/typescript/bin'), { recursive: true })
  copyFileSync(
    join(REPO, 'scripts/check-strict-scope.ts'),
    join(wt, 'scripts/check-strict-scope.ts'),
  )
  copyFileSync(
    join(REPO, 'scripts/lib/gate-strict-scope.sh'),
    join(wt, 'scripts/lib/gate-strict-scope.sh'),
  )
  writeFileSync(join(wt, 'node_modules/typescript/bin/tsc'), FAKE_TSC)
  writeFileSync(join(wt, 'node_modules/typescript/package.json'), '{"type":"commonjs"}\n')
  writeFileSync(join(wt, 'tsconfig.strict.json'), '{}\n')
  writeFileSync(join(wt, 'tsconfig.scripts.json'), '{}\n')
  writeFileSync(join(wt, 'scripts/check-no-new-mjs.mts'), 'process.exit(0)\n')
  writeFileSync(
    join(wt, 'fake-tsc.json'),
    JSON.stringify({ 'tsconfig.strict.json': strict, 'tsconfig.scripts.json': scripts }),
  )
  return { wt, cache: join(dir, 'cache') }
}

function runChecker(t: TestContext, strict: Lane, scripts: Lane) {
  const { wt } = checkout(t, strict, scripts)
  return spawnSync(process.execPath, ['scripts/check-strict-scope.ts'], {
    cwd: wt,
    encoding: 'utf8',
  })
}

function runGate(t: TestContext, strict: Lane, scripts: Lane) {
  const { wt, cache } = checkout(t, strict, scripts)
  return spawnSync('bash', ['scripts/lib/gate-strict-scope.sh'], {
    cwd: wt,
    encoding: 'utf8',
    env: {
      ...process.env,
      KOVO_STRICT_CACHE_FILE: join(cache, 'strict.tsbuildinfo'),
      KOVO_STRICT_SCRIPTS_CACHE_FILE: join(cache, 'strict-scripts.tsbuildinfo'),
    },
  })
}

// [strict lane, scripts lane, checker exit, standalone gate exit]
const CASES: readonly (readonly [Lane, Lane, 0 | 1 | 2, 0 | 1 | 75])[] = [
  ['pass', 'pass', 0, 0],
  ['diag', 'pass', 1, 1],
  ['pass', 'diag', 1, 1],
  ['leak', 'pass', 1, 1],
  ['kill', 'pass', 2, 75],
  ['pass', 'kill', 2, 75],
  ['kill', 'kill', 2, 75],
  ['kill', 'diag', 1, 1],
  ['leak', 'kill', 1, 1],
]

for (const [strict, scripts, checkerExit, gateExit] of CASES) {
  test(`lanes ${strict}/${scripts}: checker exits ${checkerExit}, standalone gate exits ${gateExit}`, t => {
    const c = runChecker(t, strict, scripts)
    assert.equal(c.status, checkerExit, c.stdout + c.stderr)
    if (strict === 'kill' || scripts === 'kill')
      assert.match(c.stdout, /killed by SIGKILL\nstrict-scope: NO_VERDICT \(config=tsconfig\./)
    if (strict === 'leak') assert.match(c.stdout, /FAIL \[leak\] worker\/analyzers\/x\.ts/)
    const g = runGate(t, strict, scripts)
    assert.equal(g.status, gateExit, g.stdout + g.stderr)
    if (gateExit === 75) assert.match(g.stderr, /strict-scope: INFRA_FAULT a check exited 2/)
    else assert.doesNotMatch(g.stderr, /INFRA_FAULT/)
  })
}

test('a missing tsc is no verdict (exit 2, gate INFRA 75), never a FAIL blamed on the tree', t => {
  const { wt } = checkout(t, 'pass', 'pass')
  rmSync(join(wt, 'node_modules/typescript/bin/tsc'))
  const c = spawnSync(process.execPath, ['scripts/check-strict-scope.ts'], {
    cwd: wt,
    encoding: 'utf8',
  })
  assert.equal(c.status, 2, c.stdout + c.stderr)
  assert.match(
    c.stdout,
    /tsc not found at .*\nstrict-scope: NO_VERDICT \(config=tsconfig\.strict\.json/,
  )
  assert.doesNotMatch(c.stdout, /FAIL/)
})
