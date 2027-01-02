/**
 * GATE-CACHE-S2b-2 coordinator verification, store hygiene and sweep backstop (loopback: temp dirs + git only; no
 * unit process is spawned):
 *  - admit re-derives every claim from the gated `<targetSha>^{tree}`: a forged / mismatched `blob` digest, a foreign
 *    producer tree, a forged harness digest or harness env claim, a kernel read (against the TREE's kernel manifest),
 *    a kernel / critical test unit, and a runtime that disagrees with the toolchain are each rejected, never signed;
 *    the unforged body is the negative control (installed);
 *  - lookup-time Bedrock: a stored entry whose reads the gate checkout's kernel manifest NOW names is fresh, never a hit;
 *  - hygiene: a replica hit refreshes atime (mtime kept), `maintain` removes only dead writers' orphan tmp files and
 *    skips while a live holder owns the lockfile;
 *  - backstop: the sweep env / command force `KOVO_GATE_UNIT_CACHE=off`; FULL_SWEEP_OVERDUE latches the consult off
 *    (no seeds shipped, the latch exported, a latched session never consults);
 *  - harness key per lane (`gate-unit-cache-tree.mts` `HARNESS_ROOTS`, design §3.2: the runner + preloads that RUN a
 *    unit, never selection code): the test lane ignores `run-static-checks.ts`, `test-tiers.ts`, the leak baseline (a
 *    traced read of the leak preload), unrelated scripts and modules reached only through `import type`, and changes
 *    on the runner, a preload or a preload's runtime import; the static lane changes on `run-static-checks.ts`; any
 *    other lane takes every lane's runner; verify re-derives an entry under its own unit's lane.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { currentOwner, ownerTag } from '../scripts/lib/boot-safe-lock.mts'
import { gateToolchain } from '../scripts/lib/gate-toolchain.mts'
import {
  ENTRY_VERSION,
  gateUnitCustodyDir,
  HOST_SYSTEM,
  lookupReplica,
  openCoordinatorStore,
  unitIndexDigest,
} from '../scripts/lib/gate-unit-cache-store.mts'
import { gateUnitCacheMode, openGateUnitSession } from '../scripts/lib/gate-unit-cache.mts'
import {
  readConsultLatch,
  sweepCacheOffCmd,
  sweepCacheOffEnv,
} from '../scripts/lib/gate-unit-cache-latch.mts'
import {
  harnessKey,
  verifyAgainstTree,
  worktreeReader,
  type BlobReader,
  type GitTree,
} from '../scripts/lib/gate-unit-cache-tree.mts'
import { syncConsultLatch } from '../scripts/lib/merge-queue-full-sweep-overdue.mts'
import { openRemoteGateUnit } from '../scripts/lib/remote-gate-memo.mts'
import { commitCheckout, plantLatchedHome, pulledBody } from './helpers/gate-unit-store-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-s2-store-'))
// Every case below runs under a HOME whose default custody dir is latched: one that inherits it fails on any host.
const latchedHome = plantLatchedHome(scratch)
after(() => {
  latchedHome.restore()
  rmSync(scratch, { recursive: true, force: true })
})
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

const repo = join(scratch, 'repo')
const FIXTURE = '{"a":1}\n'
const { sha } = commitCheckout(repo, {
  'fixture.json': FIXTURE,
  'src/k.ts': 'export {}\n',
  'scripts/kernel-manifest.json': JSON.stringify({ files: ['src/k.ts'] }),
})

let n = 0
function coordinator() {
  const dir = join(scratch, `coord-${n++}`)
  const env = {
    KOVO_GATE_UNIT_CACHE: 'enforce',
    KOVO_DATA_DIR: join(dir, 'data'),
    KOVO_CACHE_DIR: join(dir, 'cache'),
  }
  const lines: string[] = []
  const store = openCoordinatorStore({ env, repoDir: repo, log: l => lines.push(l) })
  store.recordDispatch('run-1', 'merge')
  return { env, lines, store }
}
const merge = { kind: 'dispatched', runId: 'run-1', role: 'merge' }
const body = (over: Record<string, unknown> = {}) => pulledBody(repo, sha, merge, over)
const blob = (path: string, digest: string) => ({ kind: 'blob', path, digest })

test('isolation: a latch in HOME/.config/kovo is live for a default env and never read by an isolated one', () => {
  // Negative control: an env naming no custody dir reads the planted latch.
  assert.deepEqual(readConsultLatch({}), {
    kind: 'latched',
    reason: 'full_sweep_regression',
    where: latchedHome.latch,
  })
  assert.deepEqual(readConsultLatch(coordinator().env), { kind: 'open' })
})

test('admit: a forged blob digest vs <targetSha>^{tree} is rejected; the true digest installs', () => {
  const c = coordinator()
  const truth = `100644:${sha256(FIXTURE)}`
  assert.equal(
    c.store.admit(body({ reads: [blob('fixture.json', `100644:${'0'.repeat(64)}`)] }), sha),
    'blob',
  )
  assert.match(
    c.lines.at(-1)!,
    /^GATE_UNIT_REJECT reason=blob entry=pull unit=\S+ target=[0-9a-f]+ path=fixture\.json$/,
  )
  assert.equal(
    c.store.admit(body({ reads: [blob('fixture.json', `100755:${sha256(FIXTURE)}`)] }), sha),
    'blob',
  )
  assert.equal(c.store.admit(body({ reads: [blob('not-in-tree.json', truth)] }), sha), 'blob')
  assert.equal(c.store.admit(body({ reads: [blob('fixture.json', truth)] }), sha), 'installed')
})

test('admit: a foreign producer tree, a forged harness and a runtime off its toolchain are rejected', () => {
  const c = coordinator()
  const real = JSON.parse(body()) as {
    producer: object
    harness: { digest: string }
    runtime: object
  }
  assert.equal(
    c.store.admit(body({ producer: { ...real.producer, tree: 'f'.repeat(40) } }), sha),
    'tree',
  )
  assert.equal(
    c.store.admit(body({ harness: { ...real.harness, digest: 'f'.repeat(64) } }), sha),
    'harness',
  )
  // The env claim is re-hashed with the tree: a digest computed for another KOVO_LEAK_DETECT never matches.
  const claim = { digest: real.harness.digest, env: { KOVO_LEAK_DETECT: 'enforce' } }
  assert.equal(c.store.admit(body({ harness: claim }), sha), 'harness')
  assert.equal(
    c.store.admit(body({ runtime: { ...real.runtime, node: 'v0.0.0' } }), sha),
    'runtime',
  )
  assert.equal(c.store.admit(body(), sha), 'installed')
})

test('admit: Bedrock against the tree: a kernel-manifest member read or a kernel test unit is never signed', () => {
  const c = coordinator()
  const kernelRead = { kind: 'untracked', path: 'src/k.ts', digest: 'x' }
  assert.equal(c.store.admit(body({ reads: [kernelRead] }), sha), 'bedrock')
  assert.match(c.lines.at(-1)!, / kernel_read:src\/k\.ts$/)
  assert.equal(c.store.admit(body({ unit: 'test:tests/x-oracle.test.ts' }), sha), 'bedrock')
  assert.match(c.lines.at(-1)!, / kernel_test:tests\/x-oracle\.test\.ts$/)
  assert.ok(!existsSync(join(c.store.root, 'b'.repeat(64))), 'nothing was signed')
})

test('lookup-time Bedrock: an entry reading a path the checkout manifest names NOW is fresh, never a hit', () => {
  const root = join(scratch, 'lookup')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(join(root, 'src.ts'), 'export {}\n')
  const env = {
    KOVO_GATE_UNIT_CACHE: 'shadow',
    KOVO_CACHE_DIR: join(scratch, 'lookup-cache'),
    KOVO_DATA_DIR: join(scratch, 'lookup-data'),
  }
  const toolchain = gateToolchain(root)
  const harness = harnessKey(worktreeReader(root), 'l', env)
  const inputs = sha256('')
  const key = sha256(
    JSON.stringify([ENTRY_VERSION, HOST_SYSTEM, 'l:u', 'u.mjs', toolchain, inputs, harness.digest]),
  )
  const index = unitIndexDigest('l:u', 'u.mjs', inputs)
  const entry = {
    ...(JSON.parse(body()) as object),
    unit: 'l:u',
    key,
    index,
    toolchain,
    harness,
    reads: [{ kind: 'untracked', path: 'src.ts', digest: `100644:${sha256('export {}\n')}` }],
  }
  const dir = join(env.KOVO_CACHE_DIR, 'gate-unit-cache', index)
  mkdirSync(dir, { recursive: true })
  writeFileSync(
    join(dir, `${'d'.repeat(64)}.json`),
    JSON.stringify({ body: entry, mac: 'e'.repeat(64) }),
  )
  const lookup = (extra: Record<string, string> = {}) => {
    const s = openGateUnitSession({
      lane: 'l',
      root,
      jobs: 1,
      env: { ...env, ...extra },
      log: () => {},
    })!
    const u = s.begin({ name: 'u', argv: ['u.mjs'], env: {}, tempRoots: [], inputs: [], runs: [] })
    return u.finish({ pass: false, wallMs: 1, attempt: 'first' })
  }
  // Negative control: before src.ts joins the kernel manifest, the entry's reads re-derive: a would-hit.
  assert.deepEqual(lookup(), { would: 'hit', entry: key })
  // A latched coordinator's gate never consults: the same entry is no hit (the untraced finish is then uncacheable).
  assert.deepEqual(lookup({ KOVO_GATE_UNIT_CONSULT: 'latched' }), {
    would: 'uncacheable',
    reason: 'trace_write_failed:no_root_record',
  })
  // A unit file carrying a leading `@kernel` header tag (no kernel name match) is Bedrock on the session side too.
  writeFileSync(join(root, 'u'), '/**\n * @kernel\n */\nexport {}\n')
  assert.deepEqual(lookup(), { would: 'fresh', reason: 'bedrock:kernel_test:u' })
  rmSync(join(root, 'u'))
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ files: ['src.ts'] }),
  )
  assert.deepEqual(lookup(), { would: 'fresh', reason: 'bedrock:kernel_read:src.ts' })
})

test('hygiene: a replica hit refreshes atime only; maintain sweeps dead writers and respects a live lock', () => {
  const c = coordinator()
  assert.equal(c.store.admit(body(), sha), 'installed')
  const index = 'b'.repeat(64)
  const dir = join(c.store.root, index)
  const [name] = readdirSync(dir).filter(f => f.endsWith('.json'))
  const rec = join(dir, name!)
  const old = new Date('2026-01-01T00:00:00Z')
  utimesSync(rec, old, old)
  const real = JSON.parse(body()) as { toolchain: never; harness: { digest: string } }
  const want = { unit: 'test:tests/a.test.ts', key: 'a'.repeat(64), toolchain: real.toolchain }
  assert.equal(
    lookupReplica(dir, { ...want, harness: real.harness.digest }, () => {}).kind,
    'entries',
  )
  assert.ok(statSync(rec).atimeMs > old.getTime())
  assert.equal(statSync(rec).mtimeMs, old.getTime())
  assert.deepEqual(
    lookupReplica(dir, { ...want, harness: 'x' }, () => {}),
    { kind: 'skew', reason: 'harness' },
  )

  const dead = join(dir, `${name}.2147480000-x.ab12cd34.tmp`)
  const live = join(dir, `${name}.${ownerTag()}.ab12cd34.tmp`)
  writeFileSync(dead, '')
  writeFileSync(live, '')
  const lockText = (owner: object) => JSON.stringify({ pid: process.pid, owner })
  writeFileSync(join(c.store.root, '.maintain.lock'), lockText(currentOwner()))
  c.store.maintain()
  assert.equal(c.lines.at(-1), 'GATE_UNIT_MAINTAIN skipped=lock_held')
  assert.ok(existsSync(dead))
  rmSync(join(c.store.root, '.maintain.lock'))
  c.store.maintain()
  assert.equal(c.lines.at(-1), 'GATE_UNIT_MAINTAIN orphan_tmp_removed=1')
  assert.ok(!existsSync(dead) && existsSync(live) && existsSync(rec))
  if (currentOwner().pidStart !== null) {
    // Power cut: a live PID recycled by another process (another start time) holds neither the lock nor its tmp.
    const recycled = join(dir, `${name}.${process.pid}-1.ab12cd34.tmp`)
    writeFileSync(recycled, '')
    writeFileSync(
      join(c.store.root, '.maintain.lock'),
      lockText({ ...currentOwner(), pidStart: '1' }),
    )
    c.store.maintain()
    assert.equal(c.lines.at(-1), 'GATE_UNIT_MAINTAIN orphan_tmp_removed=1')
    assert.ok(!existsSync(recycled) && existsSync(live))
  }
  assert.ok(!existsSync(join(c.store.root, '.maintain.lock')), 'the lockfile is released')

  // An older-version writer (pre-owner formats): a live `String(pid)` lock holds, a live bare-pid tmp and a name
  // without a PID tag are kept, and only the dead bare-pid writer's tmp is removed.
  writeFileSync(join(c.store.root, '.maintain.lock'), String(process.pid))
  const legacyLive = join(dir, `${name}.${process.pid}.ab12cd34.tmp`)
  const legacyDead = join(dir, `${name}.2147480000.ab12cd34.tmp`)
  const untagged = join(dir, `${name}.notapid.ab12cd34.tmp`)
  for (const f of [legacyLive, legacyDead, untagged]) writeFileSync(f, '')
  c.store.maintain()
  assert.equal(
    c.lines.at(-1),
    'GATE_UNIT_MAINTAIN skipped=lock_held',
    'a live legacy holder is not reclaimed',
  )
  rmSync(join(c.store.root, '.maintain.lock'))
  c.store.maintain()
  assert.equal(c.lines.at(-1), 'GATE_UNIT_MAINTAIN orphan_tmp_removed=1')
  assert.ok(existsSync(legacyLive) && existsSync(untagged) && !existsSync(legacyDead))
})

test('backstop: the sweep forces KOVO_GATE_UNIT_CACHE=off; FULL_SWEEP_OVERDUE latches every consult off', () => {
  const ambient = { KOVO_GATE_UNIT_CACHE: 'enforce', PATH: '/bin' }
  assert.equal(gateUnitCacheMode(sweepCacheOffEnv(ambient)), 'off')
  assert.equal(
    sweepCacheOffCmd('bash scripts/run-fast-tests.sh'),
    'export KOVO_GATE_UNIT_CACHE=off; bash scripts/run-fast-tests.sh',
  )

  const c = coordinator()
  const lines: string[] = []
  syncConsultLatch({ kind: 'on_time', backstop: { kind: 'green' } }, c.env, l => lines.push(l))
  assert.deepEqual(readConsultLatch(c.env), { kind: 'open' })
  const overdue = {
    kind: 'overdue',
    sha: 'a'.repeat(40),
    scheduledAt: 'x',
    ageMinutes: 120,
  } as const
  syncConsultLatch(overdue, c.env, l => lines.push(l))
  assert.match(
    lines.at(-1)!,
    /^GATE_UNIT_CACHE_UNSOUND latch=\S+consult-latch\.json reason=full_sweep_overdue /,
  )
  assert.equal(readConsultLatch(c.env).kind, 'latched')
  // A second sweep-state latch keeps the first reason; the latch lives in custody, outside the repo.
  syncConsultLatch({ kind: 'unreadable', fault: 'ledger', detail: 'x' }, c.env, () => {})
  const latch = readConsultLatch(c.env)
  assert.ok(latch.kind === 'latched' && latch.reason === 'full_sweep_overdue')
  assert.ok(latch.where.startsWith(gateUnitCustodyDir(c.env)))

  assert.equal(c.store.admit(body(), sha), 'installed')
  const say: string[] = []
  const unit = openRemoteGateUnit({
    role: 'merge',
    runId: 'run-l',
    repoDir: repo,
    targetSha: sha,
    env: c.env,
    log: l => say.push(l),
  })!
  assert.match(unit.summary(), / shipped=0 pulled=0$/)
  assert.ok(unit.seedLines.includes('export KOVO_GATE_UNIT_CONSULT=latched'))
  assert.match(say[0]!, /^GATE_UNIT_CACHE_UNSOUND consult=latched reason=full_sweep_overdue /)
})

// --- Harness key per lane ---

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const realTree = worktreeReader(REPO)

/** The real checkout with `edits` applied (a path mapped to null reads as absent). */
const edited =
  (edits: Readonly<Record<string, string | null>>): BlobReader =>
  paths => {
    const base = realTree(paths)
    return new Map(
      paths.map(p => {
        if (!(p in edits)) return [p, base.get(p) ?? null] as const
        const text = edits[p]
        return [p, text === null || text === undefined ? null : Buffer.from(text)] as const
      }),
    )
  }

/** `path`'s real text plus a trailing comment line (an edit that keeps every import edge). */
const appended = (path: string): Record<string, string> => {
  const text = realTree([path]).get(path)
  assert.ok(text, `${path} exists in this checkout`)
  return { [path]: `${text.toString('utf8')}\n// edited\n` }
}

const digest = (lane: string, read: BlobReader = realTree) => harnessKey(read, lane, {}).digest

test('test lane: the static runner and unrelated scripts are no input; the runner, tier tables and preloads are', () => {
  const base = digest('test')
  for (const path of [
    'scripts/run-static-checks.ts',
    'scripts/handle-leak-baseline.json',
    'scripts/check-unwired.ts',
    // Reached from the tracer only through `import type { Taint }`: erased before the tracer runs.
    'scripts/lib/gate-unit-cache.mts',
  ])
    assert.equal(digest('test', edited(appended(path))), base, `${path} must not key the test lane`)
  for (const path of [
    'scripts/run-fast-tests.sh',
    'scripts/lib/fast-test-runner-driver.mts',
    'scripts/runtime-profile.ts',
    'scripts/lib/leak-detector-preload.ts',
    'scripts/lib/fast-test-tap-reporter.mts',
    'scripts/lib/fast-test-cpu-preload.mts',
    'scripts/lib/fast-test-shared-program-hook.mts',
    // The quarantine manifest (`checkQuarantineManifest`) decides which failing cases the runner's pass bit absorbs.
    'scripts/test-tiers.ts',
    // Runtime imports of the preloads (loaded before the unit tracer installs, so never traced reads).
    'scripts/lib/gate-unit-metrology.mts',
    'scripts/lib/test-import-trace.mts',
    'scripts/lib/gate-unit-cache-tracer-hooks.mts',
    'scripts/lib/static-program-cache.mts',
  ])
    assert.notEqual(digest('test', edited(appended(path))), base, `${path} must key the test lane`)
  assert.notEqual(digest('test', edited({ 'scripts/run-fast-tests.sh': null })), base, 'absent')
})

test('static lane: the static-check runner keys it; the fast-test runner does not; any other lane takes both', () => {
  const base = digest('static')
  assert.notEqual(digest('static', edited(appended('scripts/run-static-checks.ts'))), base)
  assert.notEqual(digest('static', edited(appended('scripts/lib/static-program-cache.mts'))), base)
  assert.equal(digest('static', edited(appended('scripts/run-fast-tests.sh'))), base)
  assert.equal(digest('static', edited(appended('scripts/lib/leak-detector-preload.ts'))), base)
  const other = digest('fixture-lane')
  assert.notEqual(digest('fixture-lane', edited(appended('scripts/run-static-checks.ts'))), other)
  assert.notEqual(digest('fixture-lane', edited(appended('scripts/run-fast-tests.sh'))), other)
  assert.notEqual(other, base)
  assert.notEqual(other, digest('test'))
})

test('only runtime import edges are followed', () => {
  const root = 'scripts/lib/fast-test-cpu-preload.mts'
  const files: Record<string, string> = {
    [root]: [
      "import type { A } from './type-only.mts'",
      "export type { B } from './type-reexport.mts'",
      "import { type C } from './inline-type.mts'",
      "import { d } from './value.mts'",
      "export { e } from './reexport.mts'",
      "const f = await import('./dynamic.mts')",
      "const g = require('./required.cjs')",
      "import h = require('./import-equals.cjs')",
      "import pkg from 'bare-package'",
    ].join('\n'),
    'scripts/lib/value.mts':
      "import type { X } from './value-type-only.mts'\nimport './value-side.mts'\n",
  }
  const asked = new Set<string>()
  const read: BlobReader = paths => {
    paths.forEach(p => asked.add(p))
    return new Map(paths.map(p => [p, p in files ? Buffer.from(files[p]!) : null] as const))
  }
  harnessKey(read, 'test', {})
  for (const p of [
    'inline-type.mts',
    'value.mts',
    'reexport.mts',
    'dynamic.mts',
    'required.cjs',
    'import-equals.cjs',
    'value-side.mts',
  ])
    assert.ok(asked.has(`scripts/lib/${p}`), `${p} is a runtime edge`)
  for (const p of ['type-only.mts', 'type-reexport.mts', 'value-type-only.mts'])
    assert.ok(!asked.has(`scripts/lib/${p}`), `${p} is erased before it runs`)
  assert.ok(
    ![...asked].some(p => p.includes('bare-package')),
    'bare packages are the toolchain deps',
  )
})

test('verify: an entry is re-derived under the harness of its own unit lane', () => {
  const tree: GitTree = { tree: 'none', entry: () => null, read: realTree }
  const entry = (unit: string, lane: string) => ({
    unit,
    producer: { tree: 'none' },
    harness: harnessKey(realTree, lane, {}),
    reads: [],
  })
  assert.equal(verifyAgainstTree(tree, entry('static:--shard 1/4', 'static')), null)
  assert.equal(verifyAgainstTree(tree, entry('test:tests/a.test.ts', 'test')), null)
  assert.equal(verifyAgainstTree(tree, entry('static:--shard 1/4', 'test'))?.reason, 'harness')
  assert.equal(verifyAgainstTree(tree, entry('test:tests/a.test.ts', 'static'))?.reason, 'harness')
})

test('verify: a test unit tagged `@kernel` in the target tree is Bedrock (name match alone is not the definition)', () => {
  const unit = 'test:tests/tag-only-header.test.ts'
  const file = 'tests/tag-only-header.test.ts'
  const treeWith = (text: string): GitTree => ({
    tree: 'none',
    entry: () => null,
    read: paths => {
      const real = realTree(paths.filter(p => p !== file))
      return new Map(paths.map(p => [p, p === file ? Buffer.from(text) : (real.get(p) ?? null)]))
    },
  })
  const entry = {
    unit,
    producer: { tree: 'none' },
    harness: harnessKey(realTree, 'test', {}),
    reads: [],
  }
  // Negative control: the same file without the tag re-derives.
  assert.equal(verifyAgainstTree(treeWith('export {}\n'), entry), null)
  assert.deepEqual(verifyAgainstTree(treeWith('// @kernel\nexport {}\n'), entry), {
    reason: 'bedrock',
    detail: `kernel_test:${file}`,
  })
})

test('a PASS holds on its own system and CPU type only: another one has another store index', () => {
  const store = new URL('../scripts/lib/gate-unit-cache-store.mts', import.meta.url).href
  const indexOn = (platform: string, arch: string) => {
    const code =
      `Object.defineProperty(process, 'platform', { value: ${JSON.stringify(platform)} })\n` +
      `Object.defineProperty(process, 'arch', { value: ${JSON.stringify(arch)} })\n` +
      `const { unitIndexDigest } = await import(${JSON.stringify(store)})\n` +
      `process.stdout.write(unitIndexDigest('test:t', 'argv', ''))`
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
  }
  const here = unitIndexDigest('test:t', 'argv', '')
  assert.equal(indexOn(process.platform, process.arch), here)
  const others = [indexOn('darwin', 'arm64'), indexOn('linux', 'arm64'), indexOn('linux', 'x64')]
  assert.equal(new Set(others).size, 3)
})
