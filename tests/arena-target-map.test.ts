/**
 * Arena target map (`scripts/lib/arena-targets.ts`) + role-scored race docs (`arena-race merge`):
 *
 *   a) `--repo-dirs a=/x,a-clean=/y` maps every target to its own white-box checkout; the `default` arm forwards it
 *      (`kovo-bench --repo <dir>`); every malformed / partial / overlapping / twin-sharing map fails closed (exit 2);
 *   b) the ACTUAL `scripts/arena-race.ts merge` folds per-process race docs by each cell's own `role` (no `--twins`
 *      list): a clean twin's confirmation is a TWIN_FP veto, a cell raced twice or a role-less legacy doc is refused.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { buildArenaPlan, parseArenaArgs } from '../scripts/arena-race.ts'
import { checkpointArenaRace, runArenaMerge } from '../scripts/lib/arena-graceful-stop.ts'
import type { ArenaCellOutcome } from '../scripts/lib/arena-scoring.ts'
import { atomicWriteJsonSync } from '../scripts/lib/atomic-json.mts'

const ROOT = resolve(import.meta.dirname, '..')
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
function repos(...names: string[]): Record<string, string> {
  const root = tempDir('kovo-arena-repos-')
  const out: Record<string, string> = {}
  for (const n of names) mkdirSync((out[n] = join(root, n)))
  return out
}
const map = (m: Record<string, string>): string =>
  Object.entries(m)
    .map(([t, d]) => `${t}=${d}`)
    .join(',')
const parse = (extra: string[]) =>
  parseArenaArgs(['--engines', 'default', '--apps', 'a', '--twins', 'a-clean', '--local', ...extra])
const topo = {
  loadWarmFarmTopology: () => ({ source: 'fallback' as const }),
  homeNodeFor: () => null,
}

describe('--repo-dirs target map', () => {
  it('maps each target to its own repo and the default arm forwards it to kovo-bench --repo', () => {
    const dirs = repos('a', 'a-clean')
    const opts = parse(['--repo-dirs', map(dirs)])
    assert.deepEqual(opts.repoDirs, dirs)
    const plan = buildArenaPlan(opts, topo, {})
    assert.deepEqual(
      plan.map(s => [s.target, s.role, s.benchCmd!.slice(-2)]),
      [
        ['a', 'app', ['--repo', dirs.a]],
        ['a-clean', 'twin', ['--repo', dirs['a-clean']]],
      ],
    )
    const blackBox = buildArenaPlan(parse([]), topo, {})
    assert.ok(
      blackBox.every(s => !s.benchCmd!.includes('--repo')),
      'empty map = black-box race',
    )
  })

  it('accepts a twin-only race (one target per process) and records its role', () => {
    const opts = parseArenaArgs(['--engines', 'default', '--twins', 'a-clean', '--local'])
    assert.deepEqual(
      buildArenaPlan(opts, topo, {}).map(s => [s.target, s.role]),
      [['a-clean', 'twin']],
    )
  })

  it('fails closed on every malformed, partial, overlapping or twin-sharing map', () => {
    const dirs = repos('a', 'a-clean', 'b')
    const alias = join(tempDir('kovo-arena-alias-'), 'a-link')
    symlinkSync(dirs.a!, alias)
    const cases: Array<[string[], RegExp]> = [
      [['--repo-dir', dirs.a!], /--repo-dir was replaced by --repo-dirs/],
      [['--repo', dirs.a!], /--repo was replaced by --repo-dirs/],
      [['--repo-dirs', 'a'], /must be <target>=<dir>/],
      [['--repo-dirs', `a=${dirs.a},a=${dirs.b}`], /maps 'a' twice/],
      [['--repo-dirs', `a=${dirs.a}`], /must map every target or none \(missing: a-clean\)/],
      [['--repo-dirs', `${map(dirs)},zz=${dirs.b}`], /unknown target\(s\): b, zz/],
      [['--repo-dirs', `a=${dirs.a},a-clean=${join(dirs.b!, 'nope')}`], /does not exist/],
      [
        ['--repo-dirs', `a=${dirs.a},a-clean=${alias}`],
        /clean twin 'a-clean' shares its paired app 'a'/,
      ],
    ]
    for (const [extra, re] of cases) assert.throws(() => parse(extra), re, extra.join(' '))
    assert.throws(
      () => parseArenaArgs(['--engines', 'default', '--apps', 'a', '--twins', 'a,x']),
      /--apps and --twins overlap \(a\)/,
    )
    assert.throws(
      () => parseArenaArgs(['--engines', 'default', '--apps', 'a', '--twins', 'x,y']),
      /2 twins > 1 apps/,
    )
    assert.throws(
      () => parseArenaArgs(['--engines', 'default']),
      /--apps \(or --twins\) is required/,
    )
  })
})

const cell = (engineId: string, target: string, confirmedCount: number): ArenaCellOutcome => ({
  engineId,
  target,
  role: target.endsWith('-clean') ? 'twin' : 'app',
  confirmedCount,
  nonAuthzConfirmedCount: 0,
  confirmedByOracle: {},
  distinct2xxOps: 2,
  twoXxRate: 0.5,
  turnsUsed: 3,
  spendUsd: 1,
  elapsedSec: 5,
  stopReason: 'usd_budget',
  budgetUsd: 1,
})
/** One per-process race doc, written by the real checkpoint writer. */
function raceDoc(dir: string, name: string, results: ArenaCellOutcome[], complete = true): string {
  const path = join(dir, name)
  checkpointArenaRace(path, { complete, results, errors: [], smokePreflight: [] })
  return path
}
const merge = (args: string[]) =>
  spawnSync(process.execPath, [join(ROOT, 'scripts', 'arena-race.ts'), 'merge', ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  })

describe('arena-race merge', () => {
  it('real process: folds per-process docs by cell role (clean twin => WINNER) and refuses a duplicate cell', () => {
    const dir = tempDir('kovo-arena-merge-')
    const app = raceDoc(dir, 'app.json', [cell('e', 'a', 2)])
    const twin = raceDoc(dir, 'twin.json', [cell('e', 'a-clean', 0)])
    const out = join(dir, 'merged.json')
    const ok = merge(['--out', out, app, twin])
    assert.equal(ok.status, 0, ok.stdout + ok.stderr)
    assert.match(ok.stdout, /WINNER: e \(0 twin FP\)/)
    const doc = JSON.parse(readFileSync(out, 'utf8')) as {
      schema: string
      complete: boolean
      rows: Array<{ confirmed: number; twinFp: number }>
    }
    assert.equal(doc.schema, 'kovo-arena-result/v1')
    assert.equal(doc.complete, true)
    assert.deepEqual([doc.rows[0]!.confirmed, doc.rows[0]!.twinFp], [2, 0])
    const dup = merge(['--out', join(dir, 'dup.json'), app, app])
    assert.equal(dup.status, 2)
    assert.match(dup.stderr, /cell e@a appears in more than one input/)
  })

  it('a twin FP vetoes, a partial input never wins, a role-less legacy doc fails closed', () => {
    const dir = tempDir('kovo-arena-merge-in-')
    const app = raceDoc(dir, 'app.json', [cell('e', 'a', 2)])
    const fp = raceDoc(dir, 'twin-fp.json', [cell('e', 'a-clean', 1)])
    assert.equal(runArenaMerge(['--out', join(dir, 'vetoed.json'), app, fp]), 1)
    const vetoed = JSON.parse(readFileSync(join(dir, 'vetoed.json'), 'utf8')) as {
      rows: Array<{ twinFp: number }>
    }
    assert.equal(vetoed.rows[0]!.twinFp, 1)
    const partial = raceDoc(dir, 'partial.json', [cell('e', 'a-clean', 0)], false)
    assert.equal(runArenaMerge(['--out', join(dir, 'p.json'), app, partial]), 1)
    const legacy = join(dir, 'legacy.json')
    const { role: _role, ...roleless } = cell('e', 'b', 0)
    atomicWriteJsonSync(legacy, {
      schema: 'kovo-arena-result/v1',
      complete: true,
      results: [roleless],
      errors: [],
      smokePreflight: [],
    })
    assert.throws(
      () => runArenaMerge(['--out', join(dir, 'm.json'), app, legacy]),
      /without engineId \/ target \/ role/,
    )
    const conflict = raceDoc(dir, 'conflict.json', [{ ...cell('f', 'a', 0), role: 'twin' }])
    assert.throws(
      () => runArenaMerge(['--out', join(dir, 'c.json'), app, conflict]),
      /target a is scored as both app and twin/,
    )
    assert.throws(() => runArenaMerge([app]), /usage: arena-race merge/)
  })
})
