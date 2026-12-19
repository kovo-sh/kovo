/**
 * Gate-host toolchain binding of the merge train's two PASS caches: the pre-enqueue tree attestation
 * (scripts/lib/pre-enqueue-tree-attestation.mts) and the refs/notes/gate-cache PASS cache (scripts/lib/gate-tree-cache.mts).
 *
 * Both key on `gateToolchain`: installed-deps digest, TypeScript version, Node version and UTC date bucket. An identical
 * (tree, base tree, toolchain) reuses the pass; any toolchain drift or a UTC day boundary (a `tests/QUARANTINE.json`
 * expiry) misses fail closed, so the merge gate runs everything again.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import {
  gateCacheKey,
  gateToolchain,
  lookupGateCache,
  recordGatePass,
  utcDayBucket,
} from '../scripts/lib/gate-tree-cache.mts'
import {
  lookupTreeAttestations,
  readTreeAttestations,
  recordTreeAttestation,
  treeAttestationPath,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const TREES: Record<string, string> = { base: 'b'.repeat(40), merged: 'a'.repeat(40) }
/** 2026-12-13T23:50:00Z: 20 minutes before a UTC day boundary, inside the 30-minute attestation window. */
const LATE = Date.UTC(2026, 11, 13, 23, 50)
const NEXT_DAY = LATE + 20 * 60_000

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-tree-ttl-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo, { recursive: true })
  const env = { KOVO_STATE_DIR: join(root, 'state') }
  const notes = new Map<string, string>()
  /** Injected git: fixed trees, one blob id per tracked gate script, an in-memory refs/notes/gate-cache. */
  const run = (args: string[]): { ok: boolean; out: string } => {
    if (args[0] === 'notes' && args.includes('show')) {
      const note = notes.get(args.at(-1)!)
      return note === undefined ? { ok: false, out: '' } : { ok: true, out: note }
    }
    if (args[0] === 'notes') {
      notes.set(args.at(-1)!, args[args.indexOf('-m') + 1]!)
      return { ok: true, out: '' }
    }
    const ref = String(args.at(-1))
    if (ref.endsWith('^{tree}'))
      return { ok: true, out: TREES[ref.slice(0, -'^{tree}'.length)] ?? '' }
    return { ok: true, out: 'c'.repeat(40) } // `<sha>:<path>`: every gate script is present
  }
  const git: TreeGit = (_cwd, args) => run(args)
  const install = (rel: string, body: string) => {
    mkdirSync(join(repo, rel, '..'), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  install('node_modules/.package-lock.json', '{"packages":{"a":"1"}}')
  install('node_modules/typescript/package.json', '{"version":"5.9.3"}')
  const record = (now: number) =>
    recordTreeAttestation(
      {
        git,
        repoRoot: repo,
        baseSha: 'base',
        mergedSha: 'merged',
        branch: 'b1',
        headSha: 'd'.repeat(40),
        selection: 'scoped: graph',
        ran: ['tests/a.test.ts'],
      },
      { env, now },
    )
  const lookup = (now: number) =>
    lookupTreeAttestations({ git, repo, baseSha: 'base', tipSha: 'merged' }, { env, now })
  const cacheGit = (_cwd: string, args: string[]) => run(args)
  const req = { baseSha: 'base', tipSha: 'merged', gateCmd: 'bash scripts/worker-gate.sh' }
  return { repo, env, notes, install, record, lookup, cacheGit, req }
}

describe('pre-enqueue tree attestation: gate-host toolchain key', () => {
  test('an identical (tree, base tree, deps, TypeScript, Node, UTC day) reuses the attested pass', t => {
    const s = setup(t)
    const r = s.record(LATE)
    assert.equal(r.recorded, true, JSON.stringify(r))
    const [entry] = readTreeAttestations(treeAttestationPath(s.env))
    assert.deepEqual(entry!.toolchain, gateToolchain(s.repo, LATE))
    assert.equal(entry!.toolchain.ts, '5.9.3')
    assert.equal(entry!.toolchain.node, process.version)
    assert.equal(entry!.toolchain.day, '2026-12-13')
    const hit = s.lookup(LATE + 60_000)
    assert.equal(hit.ok, true, JSON.stringify(hit))
    assert.equal(hit.ok && hit.entries.length, 1)
  })

  test('a host npm ci (deps digest) misses fail closed', t => {
    const s = setup(t)
    s.record(LATE)
    s.install('worker/node_modules/.package-lock.json', '{"packages":{}}')
    assert.deepEqual(s.lookup(LATE), {
      ok: false,
      tree: TREES.merged,
      reason: 'toolchain_mismatch:deps',
    })
  })

  test('a TypeScript version bump misses fail closed', t => {
    const s = setup(t)
    s.record(LATE)
    s.install('node_modules/typescript/package.json', '{"version":"5.9.4"}')
    assert.deepEqual(s.lookup(LATE), {
      ok: false,
      tree: TREES.merged,
      reason: 'toolchain_mismatch:ts',
    })
  })

  test('a pass recorded under another Node version misses fail closed', t => {
    const s = setup(t)
    s.record(LATE)
    const file = treeAttestationPath(s.env)
    const text = readFileSync(file, 'utf8')
    writeFileSync(file, text.replace(`"node":"${process.version}"`, '"node":"v0.0.0-other"'))
    assert.deepEqual(s.lookup(LATE), {
      ok: false,
      tree: TREES.merged,
      reason: 'toolchain_mismatch:node',
    })
  })

  test('a UTC day boundary misses even inside the freshness window (quarantine expiry never goes stale)', t => {
    const s = setup(t)
    s.record(LATE)
    assert.equal(utcDayBucket(NEXT_DAY), '2026-12-14')
    assert.deepEqual(s.lookup(NEXT_DAY), {
      ok: false,
      tree: TREES.merged,
      reason: 'toolchain_mismatch:day',
    })
    // Re-attesting on the new day records a second toolchain; the old day's entry never matches it.
    assert.equal(s.record(NEXT_DAY).recorded, true)
    const hit = s.lookup(NEXT_DAY)
    assert.equal(hit.ok && hit.entries.map(e => e.toolchain.day).join(), '2026-12-14')
  })

  test('a v1 attestation (no toolchain) is no attestation', t => {
    const s = setup(t)
    s.record(LATE)
    const file = treeAttestationPath(s.env)
    const v1 = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>
    delete v1.toolchain
    writeFileSync(file, `${JSON.stringify({ ...v1, v: 'pre-enqueue-tree-v1' })}\n`)
    assert.deepEqual(readTreeAttestations(file), [])
    assert.equal(s.lookup(LATE).ok, false)
  })
})

describe('refs/notes/gate-cache PASS: gate-host toolchain key', () => {
  test('a PASS on the identical tree and toolchain is reused; PASS-only (nothing recorded, nothing hits)', t => {
    const s = setup(t)
    const key = gateCacheKey(s.cacheGit, s.repo, { ...s.req, now: LATE })
    assert.equal(lookupGateCache(s.cacheGit, s.repo, key, {}).hit, false)
    assert.ok(recordGatePass(s.cacheGit, s.repo, key, { kind: 'full' }))
    const again = gateCacheKey(s.cacheGit, s.repo, { ...s.req, now: LATE + 60_000 })
    assert.equal(again.digest, key.digest)
    assert.equal(lookupGateCache(s.cacheGit, s.repo, again, {}).hit, true)
    const note = s.notes.get(TREES.merged!)!
    assert.match(
      note,
      new RegExp(` ts=5\\.9\\.3 node=${process.version.replace(/\./g, '\\.')} day=2026-12-13 `),
    )
    assert.equal(
      lookupGateCache(s.cacheGit, s.repo, again, { KOVO_GATE_CACHE_BYPASS: '1' }).hit,
      false,
    )
  })

  test('UTC day, TypeScript and Node drift each miss fail closed', t => {
    const s = setup(t)
    const key = gateCacheKey(s.cacheGit, s.repo, { ...s.req, now: LATE })
    assert.ok(recordGatePass(s.cacheGit, s.repo, key, { kind: 'full' }))
    const nextDay = gateCacheKey(s.cacheGit, s.repo, { ...s.req, now: NEXT_DAY })
    assert.notEqual(nextDay.digest, key.digest)
    assert.equal(lookupGateCache(s.cacheGit, s.repo, nextDay, {}).hit, false)
    // Same digest, one tampered field: the per-field check still refuses it.
    assert.equal(
      lookupGateCache(s.cacheGit, s.repo, { ...key, node: 'v0.0.0-other' }, {}).hit,
      false,
    )
    assert.equal(lookupGateCache(s.cacheGit, s.repo, { ...key, day: '2026-12-14' }, {}).hit, false)
    s.install('node_modules/typescript/package.json', '{"version":"6.0.0"}')
    const bumped = gateCacheKey(s.cacheGit, s.repo, { ...s.req, now: LATE })
    assert.equal(bumped.ts, '6.0.0')
    assert.equal(lookupGateCache(s.cacheGit, s.repo, bumped, {}).hit, false)
  })

  test('a v2 note line (no toolchain fields) never hits', t => {
    const s = setup(t)
    const key = gateCacheKey(s.cacheGit, s.repo, { ...s.req, now: LATE })
    const v2 = `gate-cache: PASS ${key.digest} tree=${key.tree} base-tree=${key.baseTree} gate=${key.gate} deps=${key.deps} host=local`
    s.notes.set(key.tree, v2)
    assert.equal(lookupGateCache(s.cacheGit, s.repo, key, {}).hit, false)
  })
})
