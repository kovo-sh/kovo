/**
 * GATE-CACHE-S1 §4.3 planted-change twins: one real traced unit process per run (the unit tracer preloaded exactly
 * as gate lanes preload it), merged and looked up by `scripts/lib/gate-unit-cache.mts`. Each twin records a PASS,
 * plants one change, and pins what the shadow cache would do with the second run.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { openGateUnitSession, type Lookup } from '../scripts/lib/gate-unit-cache.mts'

const TRACER = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'lib', 'test-import-trace.mts')
const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-twins-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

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
  mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
  copyFileSync(TRACER, join(root, 'scripts', 'lib', 'test-import-trace.mts'))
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
      const tracer = join(root, 'scripts', 'lib', 'test-import-trace.mts')
      const r = spawnSync(process.execPath, [`--import=${tracer}`, 'unit.mjs'], {
        cwd: root,
        env: { ...env, ...u.env },
        encoding: 'utf8',
      })
      assert.equal(r.status, 0, r.stderr)
      return u.finish({ pass: true, wallMs: 1 })
    },
  }
}

const entries = (t: Twin) => readdirSync(join(t.cache, 'gate-unit-cache')).filter(f => /^[0-9a-f]{64}\.json$/.test(f))

test('clean: editing a file the unit never read is a hit', () => {
  const t = twin('clean', `import { readFileSync } from 'node:fs'\nreadFileSync('read.json', 'utf8')\n`, {
    'read.json': '{}',
    'unread.txt': 'a',
  })
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  writeFileSync(join(t.root, 'unread.txt'), 'b')
  assert.equal(t.run().would, 'hit')
  assert.match(t.lines.at(-1)!, /^GATE_UNIT_SHADOW unit=twin:unit would=hit reason=entry:[0-9a-f]{12} cpu_ms=\d+$/)
})

test('content: editing a readFileSync fixture is a miss naming it', () => {
  const t = twin('content', `import { readFileSync } from 'node:fs'\nreadFileSync('fixture.json', 'utf8')\n`, {
    'fixture.json': '{"a":1}',
  })
  t.run()
  writeFileSync(join(t.root, 'fixture.json'), '{"a":2}')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:fixture.json' })
})

test('negative probe: creating an existsSync-probed file is a miss', () => {
  const t = twin('probe', `import { existsSync } from 'node:fs'\nexistsSync('probe.json')\n`)
  t.run()
  writeFileSync(join(t.root, 'probe.json'), '{}')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:probe.json' })
})

test('directory: adding a file to a readdir-listed dir is a miss', () => {
  const t = twin('directory', `import { readdirSync } from 'node:fs'\nreaddirSync('data')\n`, { 'data/a.json': '{}' })
  t.run()
  writeFileSync(join(t.root, 'data', 'b.json'), '{}')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:dir:data' })
})

test('env: changing a read env var is a miss naming it', () => {
  const t = twin('env', `if (process.env.TWIN_FLAG === undefined) process.exit(3)\n`)
  t.run({ TWIN_FLAG: 'one' })
  assert.deepEqual(t.run({ TWIN_FLAG: 'one' }).would, 'hit')
  assert.deepEqual(t.run({ TWIN_FLAG: 'two' }), { would: 'miss', reason: 'read_changed:env:TWIN_FLAG' })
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

test('traced node child: its reads count, so editing what only the child read is a miss', () => {
  const t = twin(
    'child',
    `import { spawnSync } from 'node:child_process'\n` +
      `const r = spawnSync(process.execPath, ['child.mjs'])\nif (r.status !== 0) process.exit(5)\n`,
    { 'child.mjs': `import { readFileSync } from 'node:fs'\nreadFileSync('only-child.txt')\n`, 'only-child.txt': '1' },
  )
  assert.equal(t.run().would, 'miss')
  assert.equal(t.run().would, 'hit')
  writeFileSync(join(t.root, 'only-child.txt'), '2')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:only-child.txt' })
})

test('kernel: reading a kernel-manifest member is fresh bedrock and never cached', () => {
  const t = twin('kernel', `import { readFileSync } from 'node:fs'\nreadFileSync('src/server/core/k.ts')\n`, {
    'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: ['src/server/core/k.ts'] }),
    'src/server/core/k.ts': 'export {}\n',
  })
  assert.deepEqual(t.run(), { would: 'fresh', reason: 'bedrock:kernel_read:src/server/core/k.ts' })
  assert.deepEqual(entries(t), [])
  assert.equal(existsSync(join(t.cache, 'gate-unit-cache')), true)
})

test('summary: counts, overhead and the simulated p50 delta', () => {
  const t = twin('summary', `export {}\n`)
  const session = openGateUnitSession({
    lane: 'twin',
    root: t.root,
    jobs: 2,
    env: { KOVO_GATE_UNIT_CACHE: 'shadow', KOVO_CACHE_DIR: t.cache, KOVO_TMPDIR: scratch },
    log: () => {},
  })
  assert.ok(session)
  session.untraced('warm.test.ts', 'warm_pool_shared_process', 10)
  assert.match(
    session.summary(),
    /^GATE_UNIT_SHADOW_SUMMARY lane=twin units=1 hit=0 miss=0 fresh=0 uncacheable=1 unsound=0 hit_wall_ms=0 overhead_ms=\d+ delta_s=[\d.e-]+ p50_delta_s=[\d.e-]+ runs=1$/,
  )
  assert.throws(
    () => openGateUnitSession({ lane: 'x', root: t.root, jobs: 1, env: { KOVO_GATE_UNIT_CACHE: 'enforce' } }),
    /Slice 2/,
  )
  assert.equal(openGateUnitSession({ lane: 'x', root: t.root, jobs: 1, env: {} }), null)
})

test('static lane: run-static-checks re-runs as one traced unit and keeps the lane exit status', () => {
  const repo = join(dirname(fileURLToPath(import.meta.url)), '..')
  const dir = join(scratch, 'static-lane')
  mkdirSync(join(dir, 'logs'), { recursive: true })
  writeFileSync(join(dir, 'ok.mjs'), `export function main() { console.log('synthetic check ok') }\n`)
  writeFileSync(join(dir, 'bad.mjs'), `export function main() { process.exitCode = 1 }\n`)
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_GATE_UNIT_CACHE: 'shadow', KOVO_CACHE_DIR: join(dir, 'c') }
  for (const name of ['KOVO_GATE_BASE_REF', 'KOVO_CONTRACT_BASE', 'KOVO_MERGE_STREAM_BASE', 'NODE_TEST_CONTEXT'])
    delete env[name]
  for (const [check, status] of [['ok.mjs', 0], ['bad.mjs', 1]] as const) {
    writeFileSync(join(dir, 'specs.tsv'), `synthetic\tnode\t${join(dir, check)}\n`)
    const args = ['scripts/run-static-checks.ts', '--specs', join(dir, 'specs.tsv'), '--log-dir', join(dir, 'logs')]
    const r = spawnSync(process.execPath, args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, status, r.stderr)
    // The synthetic check sits outside the checkout: an untraceable input, so never cacheable.
    assert.match(
      r.stderr,
      new RegExp(`GATE_UNIT_SHADOW unit=static:--specs <unit-tmp> --log-dir <unit-tmp> would=uncacheable reason=outside_tree:${join(dir, check)}`),
    )
    assert.match(r.stderr, /GATE_UNIT_SHADOW_SUMMARY lane=static units=1 /)
  }
})
