/**
 * GATE-CACHE-S1 §4.3 planted-change twins: every run is one real traced unit root (`runTracedUnit`: the unit tracer
 * preloaded exactly as gate lanes preload it) over a synthetic checkout, merged and looked up by
 * `scripts/lib/gate-unit-cache.mts`. Each twin records a PASS, plants one change, and pins what the shadow cache
 * would do with the next run.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  openGateUnitSession,
  runGateUnitShadowed,
  runTracedUnit,
  type Lookup,
} from '../scripts/lib/gate-unit-cache.mts'

const TRACER_SRC = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'lib',
  'test-import-trace.mts',
)
const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-twins-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
// One type-stripped copy: every unit process loads plain JS instead of re-stripping the tracer.
const tracerJs = stripTypeScriptTypes(readFileSync(TRACER_SRC, 'utf8'))

interface Twin {
  readonly root: string
  readonly cache: string
  readonly lines: string[]
  run(env?: Readonly<Record<string, string>>): Lookup
}

/** A synthetic checkout (`app-a`) holding the tracer, `unit.mjs` and `files`. */
function twin(name: string, unit: string, files: Readonly<Record<string, string>> = {}): Twin {
  const root = join(scratch, name)
  const cache = join(scratch, `${name}-cache`)
  const tracer = join(root, 'scripts', 'lib', 'test-import-trace.mjs')
  mkdirSync(dirname(tracer), { recursive: true })
  writeFileSync(tracer, tracerJs)
  writeFileSync(join(root, 'unit.mjs'), unit)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const lines: string[] = []
  return {
    root,
    cache,
    lines,
    run(extra = {}) {
      const session = openGateUnitSession({
        lane: 'twin',
        root,
        jobs: 1,
        env: { KOVO_GATE_UNIT_CACHE: 'shadow', KOVO_CACHE_DIR: cache, KOVO_TMPDIR: scratch },
        log: l => lines.push(l),
      })
      assert.ok(session)
      const env = { PATH: process.env.PATH ?? '/usr/bin:/bin', ...extra }
      const u = session.begin({ name: 'unit', argv: ['unit.mjs'], env, tempRoots: [], inputs: [] })
      const r = runTracedUnit(u, {
        tracer,
        execArgv: [],
        script: 'unit.mjs',
        args: [],
        cwd: root,
        env,
      })
      assert.equal(r.status, 0, lines.join('\n'))
      return r.lookup
    },
  }
}

const entries = (t: Twin) =>
  readdirSync(join(t.cache, 'gate-unit-cache')).filter(f => /^[0-9a-f]{64}\.json$/.test(f))

// One recorded unit, five cumulative plants: each run re-records the PASS it just ran, so the next plant is isolated.
test('clean / content / negative probe / directory / env twins over one recorded unit', () => {
  const t = twin(
    'reads',
    `import { existsSync, readdirSync, readFileSync } from 'node:fs'\n` +
      `readFileSync('fixture.json', 'utf8')\nexistsSync('probe.json')\nreaddirSync('data')\n` +
      `if (process.env.TWIN_FLAG === undefined) process.exit(3)\n`,
    { 'fixture.json': '{"a":1}', 'data/a.json': '{}', 'unread.txt': 'a' },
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
  // content: a readFileSync fixture
  writeFileSync(join(t.root, 'fixture.json'), '{"a":2}')
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'read_changed:fixture.json' })
  // negative probe: an existsSync-probed file appears
  writeFileSync(join(t.root, 'probe.json'), '{}')
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'read_changed:probe.json' })
  // directory: a readdir-listed dir gains a file
  writeFileSync(join(t.root, 'data', 'b.json'), '{}')
  assert.deepEqual(t.run(flag), { would: 'miss', reason: 'read_changed:dir:data' })
  // env: a read env var changes
  assert.deepEqual(t.run({ TWIN_FLAG: 'two' }), {
    would: 'miss',
    reason: 'read_changed:env:TWIN_FLAG',
  })
})

test('untraced child: a bash child makes the unit uncacheable and writes no entry', () => {
  const t = twin(
    'bash',
    `import { spawnSync } from 'node:child_process'\nspawnSync('bash', ['-c', 'cat x.txt'], { stdio: 'ignore' })\n`,
    { 'x.txt': 'x' },
  )
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'untraced_child:bash' })
  assert.deepEqual(entries(t), [])
})

test('dropped preload: a node child spawned with env {} never answers its handshake', () => {
  const t = twin(
    'dropped',
    `import { spawnSync } from 'node:child_process'\n` +
      `const r = spawnSync(process.execPath, ['-e', '0'], { env: {} })\nif (r.status !== 0) process.exit(4)\n`,
  )
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'worker_or_child_no_handshake' })
  assert.deepEqual(entries(t), [])
})

test('traced node child: editing a file only the child read is a miss', () => {
  const t = twin(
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

test('kernel: reading a kernel-manifest member is fresh bedrock and never cached', () => {
  const t = twin(
    'kernel',
    `import { readFileSync } from 'node:fs'\nreadFileSync('src/server/core/k.ts')\n`,
    {
      'scripts/kernel-manifest.json': JSON.stringify({
        version: 1,
        files: ['src/server/core/k.ts'],
      }),
      'src/server/core/k.ts': 'export {}\n',
    },
  )
  assert.deepEqual(t.run(), { would: 'fresh', reason: 'bedrock:kernel_read:src/server/core/k.ts' })
  assert.deepEqual(entries(t), [])
  assert.equal(existsSync(join(t.cache, 'gate-unit-cache')), true)
})

test('in-process lane: a shadowed re-run keeps its exit status; the cache off or an already traced env skips it', () => {
  const dir = join(scratch, 'lane')
  mkdirSync(dir, { recursive: true })
  const env = {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    KOVO_GATE_UNIT_CACHE: 'shadow',
    KOVO_CACHE_DIR: dir,
  }
  const lines: string[] = []
  const lane = (script: string, e: NodeJS.ProcessEnv = env) =>
    runGateUnitShadowed({
      lane: 'lane',
      script,
      args: [],
      env: e,
      inputs: [],
      tempRoots: [],
      log: l => lines.push(l),
    })
  for (const [name, code] of [
    ['ok.mjs', 0],
    ['bad.mjs', 7],
  ] as const) {
    writeFileSync(join(dir, name), `process.exitCode = ${code}\n`)
    assert.equal(lane(join(dir, name)), code)
    // A lane script outside the checkout is an untraceable input: never cacheable.
    assert.match(
      lines.at(-2)!,
      new RegExp(`^GATE_UNIT_SHADOW unit=lane:- would=uncacheable reason=outside_tree:${dir}`),
    )
    assert.match(lines.at(-1)!, /^GATE_UNIT_SHADOW_SUMMARY lane=lane units=1 /)
  }
  assert.equal(lane(join(dir, 'ok.mjs'), { ...env, KOVO_GATE_UNIT_CACHE: 'off' }), null)
  assert.equal(lane(join(dir, 'ok.mjs'), { ...env, KOVO_GATE_UNIT_TRACE_DIR: dir }), null)
})

test('summary: counts, overhead and the simulated p50 delta; enforce is Slice 2', () => {
  const root = join(scratch, 'summary')
  mkdirSync(root, { recursive: true })
  const env = { KOVO_GATE_UNIT_CACHE: 'shadow', KOVO_CACHE_DIR: join(scratch, 'summary-cache') }
  const session = openGateUnitSession({ lane: 'twin', root, jobs: 2, env, log: () => {} })
  assert.ok(session)
  session.untraced('warm.test.ts', 'warm_pool_shared_process', 10)
  assert.match(
    session.summary(),
    /^GATE_UNIT_SHADOW_SUMMARY lane=twin units=1 hit=0 miss=0 fresh=0 uncacheable=1 unsound=0 hit_wall_ms=0 overhead_ms=\d+ delta_s=[\d.-]+ p50_delta_s=[\d.-]+ runs=1$/,
  )
  assert.throws(
    () =>
      openGateUnitSession({ lane: 'x', root, jobs: 1, env: { KOVO_GATE_UNIT_CACHE: 'enforce' } }),
    /Slice 2/,
  )
  assert.equal(openGateUnitSession({ lane: 'x', root, jobs: 1, env: {} }), null)
})
