/**
 * GATE-CACHE S2b-3 guards (`scripts/lib/fast-test-warm-units.mts`, `scripts/lib/gate-unit-cache.mts`):
 *   - a warm-pool test file is a real traced shadow unit of its runner process: real `cpu_ms`, its own reads only, a key
 *     free of the files run before it, a PASS recorded only as its process's first file (a later file's verdict may rest
 *     on leaked state), and the process recycled after a unit that tainted it;
 *   - a runner-owned temp root reached through its `/dev/shm` realpath is the unit's own, while any other `/dev/shm`
 *     path still taints `outside_tree`.
 * The warm fixtures live under this checkout's ignored `.kovo/` (the traced root is the real tree the driver loads).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createWarmRunnerPool } from '../scripts/lib/fast-test-worker-pool.mts'
import { openGateUnitSession, type UnitEntry } from '../scripts/lib/gate-unit-cache.mts'
import { ownedDirPrefix } from '../src/server/runtime/sandbox/owned-shm-dir.ts'
import { twin } from './helpers/gate-unit-tracer-fixture.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-s2b3-'))
mkdirSync(join(REPO, '.kovo'), { recursive: true })
const fixtures = mkdtempSync(join(REPO, '.kovo', 's2b3-warm-'))
const shm = existsSync('/dev/shm') ? mkdtempSync(ownedDirPrefix('/dev/shm/kovo-s2b3-')) : null
after(() => {
  for (const d of [scratch, fixtures, shm])
    if (d !== null) rmSync(d, { recursive: true, force: true })
})

// Each file burns ~40ms of its own CPU, so a real `cpu_ms` is never 0.
const burn = 'const t0 = process.cpuUsage(); while (process.cpuUsage(t0).user < 40_000) {}\n'
const FILES: Record<string, string> = {
  'a.test.mjs': `import { test } from 'node:test'\nimport { readFileSync } from 'node:fs'\n${burn}test('a', () => readFileSync(new URL('./a.txt', import.meta.url)))\n`,
  'b.test.mjs': `import { test } from 'node:test'\n${burn}test('b', () => {})\n`,
  // An untraced shell child: the unit (and its process from then on) is tainted.
  'c.test.mjs': `import { test } from 'node:test'\nimport { execSync } from 'node:child_process'\ntest('c', () => { execSync('true') })\n`,
  'a.txt': 'a',
  'd.test.mjs': `import { test } from 'node:test'\nimport { readFileSync } from 'node:fs'\ntest('d', () => readFileSync(new URL('./d.txt', import.meta.url)))\n`,
  'd.txt': 'd',
  'state.mjs': `export const state = { leaked: false }\n`,
  'leak.test.mjs': `import { test } from 'node:test'\nimport { state } from './state.mjs'\ntest('leak', () => { state.leaked = true })\n`,
  'needs.test.mjs': `import assert from 'node:assert'\nimport { test } from 'node:test'\nimport { state } from './state.mjs'\ntest('needs', () => assert.equal(state.leaked, true))\n`,
  'clean.test.mjs': `import assert from 'node:assert'\nimport { test } from 'node:test'\nimport { state } from './state.mjs'\ntest('clean', () => assert.equal(state.leaked, false))\n`,
}
for (const [name, text] of Object.entries(FILES)) writeFileSync(join(fixtures, name), text)

async function warmRun(
  cache: string,
  order: readonly string[],
  o: { readonly fails: readonly string[]; readonly mode: 'shadow' | 'enforce' } = {
    fails: [],
    mode: 'shadow',
  },
) {
  const lines: string[] = []
  const session = openGateUnitSession({
    lane: 'test',
    root: REPO,
    jobs: 1,
    env: { KOVO_GATE_UNIT_CACHE: o.mode, KOVO_CACHE_DIR: cache, KOVO_TMPDIR: scratch },
    log: l => lines.push(l),
  })
  assert.ok(session)
  const pool = createWarmRunnerPool({
    heapRecycleBytes: Number.MAX_SAFE_INTEGER,
    bootTimeoutMs: 60_000,
    sandboxRoot: scratch,
    repoGuardImports: [],
  })
  const workers: number[] = []
  try {
    for (const f of order) {
      const file = join(fixtures, f)
      const r = await pool.run({
        file,
        extraEnv: {},
        timeoutMs: 60_000,
        affinity: { kind: 'plain' },
        gate: {
          kind: 'shadow',
          session,
          root: REPO,
          name: relative(REPO, file),
          pass: w => w.kind === 'completed' && w.ok,
        },
      })
      const { workerId, warm } = r
      assert.ok(warm.kind === 'completed', JSON.stringify(warm))
      assert.equal(warm.ok, !o.fails.includes(f), JSON.stringify(warm))
      workers.push(workerId)
    }
    const report = session.summary().split('\n')[1] ?? ''
    assert.match(report, /^GATE_UNIT_SHADOW_WARM \{/)
    const warm = JSON.parse(report.slice(report.indexOf('{'))) as WarmReport
    return { lines, warm, workers, recycles: pool.telemetry['fast_tests.worker_recycles'] }
  } finally {
    await pool.close()
  }
}

interface WarmReport {
  readonly lookups: number
  readonly would_hits: number
  readonly would_hit_cpu_ms: number
  readonly refused: Readonly<Record<string, { readonly units: number; readonly cpu_ms: number }>>
  readonly record_refused: {
    readonly process_state_inherited: { readonly units: number; readonly cpu_ms: number }
  }
  readonly disagreements: readonly { readonly unit: string; readonly why: string }[]
}

const unitLines = (lines: readonly string[]) =>
  lines.filter(l => l.startsWith('GATE_UNIT_SHADOW unit='))
const storeEntries = (cache: string): UnitEntry[] => {
  const dir = join(cache, 'gate-unit-cache')
  return readdirSync(dir)
    .filter(f => /^[0-9a-f]{64}\.json$/.test(f))
    .map(f => JSON.parse(readFileSync(join(dir, f), 'utf8')) as UnitEntry)
}

test('warm-pool file units: real cpu_ms, order-free key, first-file-only record, recycle after a tainted unit', async () => {
  const cache = join(scratch, 'cache')
  const first = await warmRun(cache, ['a.test.mjs', 'b.test.mjs'])
  const units = unitLines(first.lines)
  assert.equal(units.length, 2, first.lines.join('\n'))
  for (const [i, f] of ['a.test.mjs', 'b.test.mjs'].entries()) {
    assert.match(
      units[i]!,
      new RegExp(`unit=test:${relative(REPO, join(fixtures, f))} would=miss reason=no_entry `),
    )
    assert.ok(Number(/cpu_ms=(\d+)/.exec(units[i]!)![1]) > 0, units[i])
  }
  assert.deepEqual(
    first.workers,
    [first.workers[0], first.workers[0]],
    'one warm process ran both files',
  )
  // b ran after a on the same process: its PASS may rest on a's leftovers, so only a's is stored.
  const storedUnits = () => storeEntries(cache).map(e => e.unit.split('/').at(-1))
  assert.deepEqual(storedUnits(), ['a.test.mjs'])
  assert.equal(first.warm.record_refused.process_state_inherited.units, 1)
  assert.equal(first.warm.refused.no_entry?.units, 2)

  // Another order: b opens a process and is recorded; a hits whatever ran before it, and its real run agrees.
  const swapped = await warmRun(cache, ['b.test.mjs', 'a.test.mjs'])
  const would = (lines: readonly string[]) => unitLines(lines).map(l => / would=(\w+)/.exec(l)![1])
  assert.deepEqual(would(swapped.lines), ['miss', 'hit'], swapped.lines.join('\n'))
  assert.deepEqual(storedUnits().sort(), ['a.test.mjs', 'b.test.mjs'])
  // An entry holds its own file's reads only.
  const aTxt = relative(REPO, join(fixtures, 'a.txt'))
  const readers = storeEntries(cache).filter(e => e.reads.some(r => 'path' in r && r.path === aTxt))
  assert.deepEqual(
    readers.map(e => e.unit.split('/').at(-1)),
    ['a.test.mjs'],
  )
  const again = await warmRun(cache, ['a.test.mjs', 'b.test.mjs'])
  assert.deepEqual(would(again.lines), ['hit', 'hit'], again.lines.join('\n'))
  assert.equal(again.warm.lookups, 2)
  assert.equal(again.warm.would_hits, 2)
  assert.ok(again.warm.would_hit_cpu_ms > 0)
  assert.deepEqual(again.warm.disagreements, [])

  // c taints its process: it is retired, so b after it runs clean on a fresh one.
  const tainted = await warmRun(join(scratch, 'cache-taint'), [
    'a.test.mjs',
    'c.test.mjs',
    'b.test.mjs',
  ])
  const t = unitLines(tainted.lines)
  assert.match(t[1]!, / would=uncacheable reason=untraced_child:sh /)
  assert.match(t[2]!, / would=miss reason=no_entry /)
  assert.equal(tainted.recycles, 1)
  assert.notEqual(tainted.workers[2], tainted.workers[1])
})

test('leaked process state: a PASS that rests on an earlier file is never stored; one it breaks is flagged unsound', async () => {
  const cache = join(scratch, 'cache-leak')
  // `needs` passes only because `leak` ran first, through a module instance both share: no traced read shows it.
  const leaked = await warmRun(cache, ['leak.test.mjs', 'needs.test.mjs'])
  assert.equal(leaked.workers[0], leaked.workers[1], 'one warm process ran both files')
  assert.deepEqual(
    storeEntries(cache).map(e => e.unit.split('/').at(-1)),
    ['leak.test.mjs'],
  )
  const alone = await warmRun(cache, ['needs.test.mjs'], {
    fails: ['needs.test.mjs'],
    mode: 'shadow',
  })
  assert.match(unitLines(alone.lines)[0]!, / would=miss reason=no_entry /)
  assert.deepEqual(alone.warm.disagreements, [])

  // The other direction: `clean` is recorded from a fresh process, then `leak` breaks its real run.
  await warmRun(cache, ['clean.test.mjs'])
  const broken = await warmRun(cache, ['leak.test.mjs', 'clean.test.mjs'], {
    fails: ['clean.test.mjs'],
    mode: 'shadow',
  })
  assert.match(unitLines(broken.lines)[1]!, / would=hit /)
  assert.equal(
    broken.lines.filter(l => l.startsWith('GATE_UNIT_SHADOW_UNSOUND')).length,
    1,
    broken.lines.join('\n'),
  )
  // (The failing assertion's own formatting may read more env: further rows of the same unit.)
  assert.deepEqual(broken.warm.disagreements[0], {
    unit: `test:${relative(REPO, join(fixtures, 'clean.test.mjs'))}`,
    why: 'failed',
  })
})

test('enforce never skips a warm unit, a coordinator-seeded hit included', async () => {
  const cache = join(scratch, 'cache-enforce')
  await warmRun(cache, ['a.test.mjs'])
  const [entry] = storeEntries(cache)
  assert.ok(entry)
  const store = join(cache, 'gate-unit-cache')
  rmSync(join(store, `${entry.key}.json`))
  const producer = { ...entry.producer, kind: 'dispatched', runId: 'run-1', role: 'merge' }
  mkdirSync(join(store, entry.index))
  writeFileSync(
    join(store, entry.index, `${'d'.repeat(64)}.json`),
    JSON.stringify({ body: { ...entry, producer }, mac: 'e'.repeat(64) }),
  )
  const run = await warmRun(cache, ['a.test.mjs'], { fails: [], mode: 'enforce' })
  assert.equal(run.workers.length, 1, 'the file ran')
  assert.match(unitLines(run.lines)[0]!, / would=hit /, run.lines.join('\n'))
  assert.ok(!run.lines.some(l => l.startsWith('GATE_UNIT ')), run.lines.join('\n'))
})

test('real process: run-fast-tests.sh runs a warm file and prints the warm shadow report', () => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const k of Object.keys(env)) if (k.startsWith('KOVO_GATE_UNIT_')) delete env[k]
  const file = 'tests/swarm-shared.test.ts'
  const argv = ['scripts/run-fast-tests.sh', '--suites-only', '--json']
  const r = spawnSync('bash', [...argv, '--quarantine', 'tests/QUARANTINE.json', '--file', file], {
    cwd: REPO,
    encoding: 'utf8',
    env: {
      ...env,
      KOVO_CACHE_DIR: join(scratch, 'runner-cache'),
      KOVO_DATA_DIR: join(scratch, 'runner-data'),
      KOVO_FAST_TEST_COMPILE_CACHE: '0',
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_GATE_UNIT_CACHE: 'shadow',
    },
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  const { files } = JSON.parse(r.stdout) as { files: { file: string; mode: string }[] }
  assert.deepEqual(
    files.map(f => [f.file, f.mode]),
    [[file, 'warm']],
  )
  assert.match(r.stderr, /^GATE_UNIT_SHADOW_WARM \{"lookups":1,"would_hits":0,/m)
})

test('a tainting FIRST unit recycles its clean-boot process: the next file is recorded, re-hits, misses on a changed read', async () => {
  const cache = join(scratch, 'cache-first-taint')
  const first = await warmRun(cache, ['c.test.mjs', 'd.test.mjs'])
  const u = unitLines(first.lines)
  assert.match(u[0]!, / would=uncacheable reason=untraced_child:sh /, first.lines.join('\n'))
  // Before: the boot might own the residue, so the process was kept and d inherited c's taint (never recorded).
  assert.match(u[1]!, / would=miss reason=no_entry /, first.lines.join('\n'))
  assert.equal(first.recycles, 1)
  assert.notEqual(first.workers[1], first.workers[0], 'd ran on a fresh process')
  const dFile = relative(REPO, join(fixtures, 'd.test.mjs'))
  assert.deepEqual(
    storeEntries(cache).map(e => e.unit),
    [`test:${dFile}`],
  )
  const again = await warmRun(cache, ['d.test.mjs'])
  assert.match(unitLines(again.lines)[0]!, / would=hit /, again.lines.join('\n'))
  // 0 unsafe reuse: a changed traced read of the recorded unit is a miss.
  const dTxt = relative(REPO, join(fixtures, 'd.txt'))
  writeFileSync(join(fixtures, 'd.txt'), 'd-edited')
  const changed = await warmRun(cache, ['d.test.mjs'])
  assert.ok(
    unitLines(changed.lines)[0]!.includes(` would=miss reason=read_changed:${dTxt} `),
    changed.lines.join('\n'),
  )
})

test('runner-owned /dev/shm temp root is the unit own under its realpath; a foreign /dev/shm path still taints', t => {
  if (shm === null) return t.skip('no /dev/shm')
  const runDir = join(shm, 'run')
  const foreign = join(shm, 'foreign')
  mkdirSync(runDir)
  mkdirSync(foreign)
  writeFileSync(join(foreign, 'y.txt'), 'y')
  // The runner's short temp link (`/tmp/kt-*` shape) to its `/dev/shm` run dir: only the link is a given temp root.
  const link = join(scratch, 'kt-link')
  symlinkSync(runDir, link)
  const unit = [
    "import { mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'",
    "import { join } from 'node:path'",
    'const real = realpathSync(process.env.RUN_TMP)',
    "writeFileSync(join(real, 'x.txt'), 'x')",
    "readFileSync(join(real, 'x.txt'))",
    'if (process.env.FOREIGN) readFileSync(process.env.FOREIGN)',
  ].join('\n')
  const tw = twin(scratch, 'shm-app', unit)
  assert.deepEqual(tw.run({ RUN_TMP: link }, [link]), { would: 'miss', reason: 'no_entry' })
  const foreignFile = join(foreign, 'y.txt')
  assert.deepEqual(tw.run({ RUN_TMP: link, FOREIGN: foreignFile }, [link]), {
    would: 'uncacheable',
    reason: `outside_tree:${foreignFile}`,
  })
})

test('native addon: the traced process.dlopen keeps the loader 2-argument call valid and taints the unit', () => {
  // Node's loader calls `process.dlopen(module, filename)`; a wrapper forwarding an explicit `undefined` flags
  // argument fails every addon with `invalid mode for dlopen()` (shadow tracing must not change behaviour).
  const unit = [
    'try {',
    "  process.dlopen({ exports: {} }, '/nonexistent/kovo-addon.node')",
    '} catch (err) {',
    '  if (/invalid mode/.test(String(err))) process.exit(3)',
    '}',
  ].join('\n')
  const tw = twin(scratch, 'addon-app', unit)
  assert.deepEqual(tw.run(), { would: 'uncacheable', reason: 'native_addon:kovo-addon.node' })
})
