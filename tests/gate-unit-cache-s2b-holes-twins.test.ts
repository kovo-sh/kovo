/**
 * GATE-CACHE-S2b-1 twins, tracer holes and lanes (each a real traced unit root over a synthetic checkout,
 * `tests/helpers/gate-unit-tracer-fixture.ts`): `node:sqlite` journals, symlink escapes, the warm driver's in-place
 * `process.env` swap + implicit `TZ` / `LANG` / `LC_*`, and in-process lanes split into several traced units.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, test } from 'node:test'
import { runGateUnitShadowed } from '../scripts/lib/gate-unit-cache.mts'
import { PRODUCTION_NODE_FLAGS } from '../scripts/runtime-profile.ts'
import { PATH, twin } from './helpers/gate-unit-tracer-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-s2b-holes-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

test('node:sqlite: opening a checkout database reads it and its -wal / -shm siblings', () => {
  const t = twin(
    scratch,
    'sqlite',
    `import { DatabaseSync } from 'node:sqlite'\n` +
      `const db = new DatabaseSync('data.db', { readOnly: true })\ndb.prepare('select a from t').all()\ndb.close()\n`,
  )
  const seed = new DatabaseSync(join(t.root, 'data.db'))
  seed.exec('create table t(a); insert into t values (1)')
  seed.close()
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.equal(t.run().would, 'hit')
  writeFileSync(join(t.root, 'data.db-wal'), '')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:data.db-wal' })
})

test('symlink: a checkout link that resolves outside the tree is an outside_tree read', () => {
  const outside = join(scratch, 'outside.txt')
  writeFileSync(outside, 'o')
  const t = twin(
    scratch,
    'symlink',
    `import { readFileSync } from 'node:fs'\nreadFileSync('link.txt')\n`,
  )
  symlinkSync(outside, join(t.root, 'link.txt'))
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: `outside_tree:${outside}` })
})

test('permission model: a read-only --permission node child runs untraced (unchanged output), the unit fails closed', () => {
  // The child cannot write its trace record, so the tracer must install nothing in it: a crash there would change the
  // unit's own verdict. Its unanswered start handshake makes the unit uncacheable.
  const t = twin(
    scratch,
    'permission',
    `import { spawnSync } from 'node:child_process'\n` +
      `const r = spawnSync(process.execPath, ['--permission', '--allow-fs-read=*', 'child.mjs'], { encoding: 'utf8' })\n` +
      `if (r.status !== 0 || JSON.parse(r.stdout).ok !== true) { process.stderr.write(r.stderr); process.exit(7) }\n`,
    {
      'child.mjs': `import { readFileSync } from 'node:fs'\nreadFileSync('child.mjs')\nconsole.log('{"ok":true}')\n`,
    },
  )
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'worker_or_child_no_handshake:start' })
})

test('Worker execArgv: process-wide flags are never forwarded, per-thread ones (--conditions) still are', () => {
  // A traced child run with the production process-wide / V8 flags (`PRODUCTION_NODE_FLAGS`): its Worker must start
  // (Node rejects those as Worker `execArgv`) and still inherit `--conditions`, so the worker resolves `#pick` alike.
  const flags = [...PRODUCTION_NODE_FLAGS, '--conditions=twin']
  const t = twin(
    scratch,
    'worker-execargv',
    `import { spawnSync } from 'node:child_process'\n` +
      `const r = spawnSync(process.execPath, ${JSON.stringify([...flags, 'child.mjs'])}, { encoding: 'utf8' })\n` +
      `if (r.status !== 0 || r.stdout.trim() !== 'twin') { process.stderr.write(r.stderr + r.stdout); process.exit(7) }\n`,
    {
      'package.json': JSON.stringify({
        imports: { '#pick': { twin: './twin.mjs', default: './def.mjs' } },
      }),
      'child.mjs':
        `import { Worker } from 'node:worker_threads'\n` +
        `await new Promise((res, rej) => new Worker(new URL('./w.mjs', import.meta.url)).on('exit', res).on('error', rej))\n`,
      'w.mjs': `import pick from '#pick'\nconsole.log(pick)\n`,
      'twin.mjs': `export default 'twin'\n`,
      'def.mjs': `export default 'def'\n`,
    },
  )
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.equal(t.run().would, 'hit')
  writeFileSync(join(t.root, 'twin.mjs'), `export default 'twin' // edited\n`)
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:twin.mjs' })
})

test('process.env swap: after an in-place swap + rebase, the swapped (and implicit) env is the keyed input', () => {
  // The warm driver's per-file swap: every key is rewritten in place, then the tracer re-keys against the result.
  const t = twin(
    scratch,
    'envswap',
    `const next = { ...process.env }\nfor (const k of Object.keys(process.env)) delete process.env[k]\n` +
      `Object.assign(process.env, next)\nglobalThis[Symbol.for('kovo.gate-unit-trace.env')].rebase()\n` +
      `if (!process.env.SWAP_FLAG) process.exit(6)\n`,
  )
  assert.deepEqual(t.run({ SWAP_FLAG: 'one' }), { would: 'miss', reason: 'no_entry' })
  assert.equal(t.run({ SWAP_FLAG: 'one' }).would, 'hit')
  assert.deepEqual(t.run({ SWAP_FLAG: 'two' }), {
    would: 'miss',
    reason: 'read_changed:env:SWAP_FLAG',
  })
  // Env ICU / libc read implicitly (TZ, never read from JS) is keyed all the same, re-keyed by the swap too.
  assert.deepEqual(t.run({ SWAP_FLAG: 'two', TZ: 'UTC' }), {
    would: 'miss',
    reason: 'read_changed:env:TZ',
  })
})

test('in-process lane: shadowed re-runs keep the combined exit status; the cache off or an already traced env skips it', () => {
  const dir = join(scratch, 'lane')
  mkdirSync(dir, { recursive: true })
  const env = { PATH, KOVO_GATE_UNIT_CACHE: 'shadow', KOVO_CACHE_DIR: dir }
  const lines: string[] = []
  type Units = { args: string[]; runs: string[] }[]
  const lane = (
    script: string,
    units: Units = [{ args: [], runs: [] }],
    e: NodeJS.ProcessEnv = env,
  ) =>
    runGateUnitShadowed({
      lane: 'lane',
      script,
      units,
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
    // A lane script outside the checkout (like a runner loader outside it) is an untraceable input: never cacheable.
    assert.match(
      lines.at(-2)!,
      /^GATE_UNIT_SHADOW unit=lane:- would=uncacheable reason=outside_tree:\//,
    )
    assert.match(lines.at(-1)!, /^GATE_UNIT_SHADOW_SUMMARY lane=lane role=local units=1 /)
  }
  // Two units (an isolated bedrock half and the rest): a real failure outranks an infra exit.
  writeFileSync(join(dir, 'argv.mjs'), `process.exitCode = Number(process.argv[2])\n`)
  const split = [
    { args: ['75'], runs: [] },
    { args: ['1'], runs: [] },
  ]
  assert.equal(lane(join(dir, 'argv.mjs'), split), 1)
  assert.match(lines.at(-1)!, /^GATE_UNIT_SHADOW_SUMMARY lane=lane role=local units=2 /)
  assert.equal(lane(join(dir, 'ok.mjs'), undefined, { ...env, KOVO_GATE_UNIT_CACHE: 'off' }), null)
  assert.equal(
    lane(join(dir, 'ok.mjs'), undefined, { ...env, KOVO_GATE_UNIT_TRACE_DIR: dir }),
    null,
  )
})
