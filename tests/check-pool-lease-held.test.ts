/**
 * check-pool-lease-held (QA bug-hunt f25ef5ceb): the static guard that every pool lease pick under scripts/ is handed
 * to pool-lease-hold `holdLeaseForWork`. The real script is spawned over a fixture root holding an unwrapped pick
 * (fails, naming the file) and over this repo's scripts/ (passes); `scanSource` pins the accepted and rejected shapes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { ALLOWLIST, scanSource } from '../scripts/check-pool-lease-held.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts', 'check-pool-lease-held.mts')

const UNWRAPPED = `
export function runRemote(call) {
  const pick = call(['pick', '--job', 'tsc', '--exclude-node', 'local', '--json'])
  try {
    return call(['remote-exec', '--cmd', 'true'])
  } finally {
    call(['release', '--lease-id', pick.leaseId, '--json'])
  }
}
`

const WRAPPED = `
import { holdLeaseForWork } from './pool-lease-hold.mts'
function dropLease(call, id) {
  return call(['release', '--lease-id', id, '--json']).status === 0
}
export function runRemote(call, env) {
  const pick = call(['pick', '--job', 'tsc', '--exclude-node', 'local', '--json'])
  const hold = {
    leaseId: pick.leaseId,
    jobKind: 'tsc',
    env,
    now: Date.now,
    tag: 'T',
    say: () => {},
    release: id => dropLease(call, id),
  }
  return holdLeaseForWork(hold, { kind: 'blocking', budgetMs: 1000, run: () => call(['remote-exec']) })
}
`

const kinds = (rel: string, text: string) => scanSource(rel, text).violations.map(v => v.kind)

test('scanSource: an unwrapped pick with a finally release is both unheld and a manual release', () => {
  assert.deepEqual(kinds('scripts/lib/x.mjs', UNWRAPPED), ['unheld_acquire', 'manual_release'])
})

test('scanSource: a pick held through holdLeaseForWork, released only by the hold transport, passes', () => {
  assert.deepEqual(kinds('scripts/lib/x.mts', WRAPPED), [])
})

test('scanSource: a release helper also called outside the hold transport is a manual release', () => {
  const leaky = `${WRAPPED}\nexport const cleanup = (call, id) => dropLease(call, id)\n`
  assert.deepEqual(kinds('scripts/lib/x.mts', leaky), ['manual_release'])
})

test('scanSource: a transactPlacement acquire without a hold fails; a --dry-run pick records no lease', () => {
  const txn = `export const take = env => transactPlacement({ env, select: () => ({}), lease: () => ({}) })\n`
  assert.deepEqual(kinds('scripts/lib/x.mts', txn), ['unheld_acquire'])
  const dry = `export const peek = call => call(['pick', '--job', 'tsc', '--dry-run', '--json'])\n`
  assert.deepEqual(kinds('scripts/lib/x.mts', dry), [])
})

test('the real script fails on a fixture with an unwrapped pick, naming the file and line', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lease-held-guard-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
  writeFileSync(join(root, 'scripts', 'lib', 'leaky.mjs'), UNWRAPPED)
  writeFileSync(join(root, 'scripts', 'lib', 'held.mts'), WRAPPED)
  const r = spawnSync(process.execPath, [CLI, '--root', root, '--json'], { encoding: 'utf8' })
  assert.equal(r.status, 1, r.stderr)
  const { violations } = JSON.parse(r.stdout) as {
    violations: { kind: string; file: string; line: number }[]
  }
  const own = violations
    .filter(v => v.kind !== 'stale_allowlist')
    .map(({ kind, file, line }) => ({ kind, file, line }))
  assert.deepEqual(own, [
    { kind: 'unheld_acquire', file: 'scripts/lib/leaky.mjs', line: 3 },
    { kind: 'manual_release', file: 'scripts/lib/leaky.mjs', line: 7 },
  ])
})

test('the real script passes on this repo (every pick held or reviewed in the allowlist)', () => {
  const r = spawnSync(process.execPath, [CLI], { cwd: ROOT, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  assert.ok(r.stdout.includes('check-pool-lease-held: PASS'), r.stdout)
})

test('QA 36471066e: cycle-landing claim and P0 awaitStart hold no pool lease, so no allowlist entry', () => {
  // Both hold pid-liveness claims (merge-queue in_flight tickets, pid / subsystem locks), never a TTL pool lease:
  // a lease pick added there must route through holdLeaseForWork, not an allowlist entry.
  for (const rel of [
    'scripts/lib/merge-batch-ticket-landing.mts',
    'scripts/lib/post-merge-p0-dispatch.mts',
  ]) {
    const scan = scanSource(rel, readFileSync(join(ROOT, rel), 'utf8'))
    assert.deepEqual(
      { acquires: scan.acquires, releases: scan.releases },
      { acquires: [], releases: [] },
      rel,
    )
    assert.equal(ALLOWLIST.has(rel), false, rel)
  }
})
