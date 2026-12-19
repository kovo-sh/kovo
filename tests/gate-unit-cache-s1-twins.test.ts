/**
 * GATE-CACHE-S1 §4.3 planted-change twins: every run is one real traced unit root (`runTracedUnit`: the unit tracer
 * preloaded exactly as gate lanes preload it) over a synthetic checkout, merged and looked up by
 * `scripts/lib/gate-unit-cache.mts`. Each twin records a PASS, plants one change, and pins what the shadow cache
 * would do with the next run. S2b-1 twins: `tests/gate-unit-cache-s2b-twins.test.ts` (handshakes, retries, the
 * trace-diff falsifier, the kernel counterfactual) and `tests/gate-unit-cache-s2b-holes-twins.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { openGateUnitSession } from '../scripts/lib/gate-unit-cache.mts'
import { entries, twin } from './helpers/gate-unit-tracer-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-twins-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

// One recorded unit, cumulative plants: each run re-records the PASS it just ran, so the next plant is isolated.
test('clean / content / negative probe / directory / env / package scope twins', () => {
  const t = twin(
    scratch,
    'reads',
    `import { existsSync, readdirSync, readFileSync } from 'node:fs'\n` +
      `import { readFile } from 'node:fs/promises'\nawait import('./lib/m.mjs')\n` +
      `readFileSync('fixture.json', 'utf8')\nexistsSync('probe.json')\nreaddirSync('data')\n` +
      `await readFile('promised.txt')\n` +
      `if (process.env.TWIN_FLAG === undefined) process.exit(3)\n`,
    {
      'fixture.json': '{"a":1}',
      'data/a.json': '{}',
      'unread.txt': 'a',
      'promised.txt': '1',
      'lib/m.mjs': 'export {}\n',
    },
  )
  const flag = { TWIN_FLAG: 'one' }
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'no_entry' })
  // clean: a file the unit never read
  writeFileSync(join(t.root, 'unread.txt'), 'b')
  assert.equal(t.run(flag).would, 'hit')
  assert.match(
    t.lines.at(-1)!,
    /^GATE_UNIT_SHADOW unit=twin:unit would=hit reason=entry:[0-9a-f]{12} cpu_ms=\d+$/,
  )
  // content: a readFileSync fixture, a `node:fs/promises` named-import read
  writeFileSync(join(t.root, 'fixture.json'), '{"a":2}')
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'read_changed:fixture.json' })
  writeFileSync(join(t.root, 'promised.txt'), '2')
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'read_changed:promised.txt' })
  // negative probe: an existsSync-probed file appears
  writeFileSync(join(t.root, 'probe.json'), '{}')
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'read_changed:probe.json' })
  // directory: a readdir-listed dir gains a file
  writeFileSync(join(t.root, 'data', 'b.json'), '{}')
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'read_changed:dir:data' })
  // package scope: a package.json planted between a resolved module and the root changes how it loads
  writeFileSync(join(t.root, 'lib', 'package.json'), '{"type":"commonjs"}')
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'read_changed:lib/package.json' })
  // env: a read env var changes
  assert.deepEqual(t.run({ TWIN_FLAG: 'two' }), {
    would: 'miss',
    reason: 'read_changed:env:TWIN_FLAG',
  })
})

test('untraced child: a bash child makes the unit uncacheable and writes no entry', () => {
  const t = twin(
    scratch,
    'bash',
    `import { spawnSync } from 'node:child_process'\nspawnSync('bash', ['-c', 'cat x.txt'], { stdio: 'ignore' })\n`,
    { 'x.txt': 'x' },
  )
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'untraced_child:bash' })
  assert.deepEqual(entries(t), [])
})

test('dropped preload: a node child spawned with env {} never answers its startup handshake', () => {
  const t = twin(
    scratch,
    'dropped',
    `import { spawnSync } from 'node:child_process'\n` +
      `const r = spawnSync(process.execPath, ['-e', '0'], { env: {} })\nif (r.status !== 0) process.exit(4)\n`,
  )
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'worker_or_child_no_handshake:start' })
  assert.deepEqual(entries(t), [])
})

test('traced node child: editing a file only the child read is a miss', () => {
  const t = twin(
    scratch,
    'child',
    `import { spawnSync } from 'node:child_process'\n` +
      `const r = spawnSync(process.execPath, ['child.mjs'])\nif (r.status !== 0) process.exit(5)\n`,
    {
      'child.mjs': `import { readFileSync } from 'node:fs'\nreadFileSync('only-child.txt')\n`,
      'only-child.txt': '1',
    },
  )
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  writeFileSync(join(t.root, 'only-child.txt'), '2')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:only-child.txt' })
})

test('summary: counts, counterfactuals, overhead and the simulated p50 delta; a malformed mode throws', () => {
  const root = join(scratch, 'summary')
  mkdirSync(root, { recursive: true })
  const env = { KOVO_GATE_UNIT_CACHE: 'shadow', KOVO_CACHE_DIR: join(scratch, 'summary-cache') }
  const session = openGateUnitSession({ lane: 'twin', root, jobs: 2, env, log: () => {} })
  assert.ok(session)
  // A unit whose root never ran (no trace record) is logged uncacheable.
  const spec = { name: 'warm.test.ts', argv: [], env: {}, tempRoots: [], inputs: [], runs: [] }
  session.begin(spec).finish({ pass: true, wallMs: 10, attempt: 'first' })
  assert.match(
    session.summary(),
    /^GATE_UNIT_SHADOW_SUMMARY lane=twin role=local units=1 hit=0 skipped=0 mode=shadow miss=0 fresh=0 uncacheable=1 unsound=0 divergent=0 kernel_fresh=0 kernel_blob_eq_hit=0 hit_wall_ms=0 overhead_ms=\d+ delta_s=[\d.-]+ p50_delta_s=[\d.-]+ runs=1$/,
  )
  assert.throws(
    () =>
      openGateUnitSession({ lane: 'x', root, jobs: 1, env: { KOVO_GATE_UNIT_CACHE: 'on' } }),
    /must be off\|shadow\|enforce/,
  )
  assert.equal(openGateUnitSession({ lane: 'x', root, jobs: 1, env: {} }), null)
})
