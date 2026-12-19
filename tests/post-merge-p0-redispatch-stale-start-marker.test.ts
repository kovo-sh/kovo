/**
 * The per-id dispatch log is append-only across attempts: a re-dispatch (dead claimant reclaimed) only counts a
 * `[kovo-dispatch] start` marker written after THIS attempt spawned. A silent second dispatcher must fail
 * (`p0_dispatch_error`, claim released), never be ledgered `p0_dispatched` on attempt 1's stale marker.
 * Hermetic: temp repo/state dirs; injected spawn (never a real dispatch).
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'p0-test',
  GIT_AUTHOR_EMAIL: 'p0@test.local',
  GIT_COMMITTER_NAME: 'p0-test',
  GIT_COMMITTER_EMAIL: 'p0@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const ID = 'pmr-abcdef012345'
const FINDING: ledger.FindingRecord = {
  kind: 'finding',
  id: ID,
  reviewId: 'r1',
  severity: 'P0',
  ruleId: 'R6',
  file: 'src/feature.ts',
  line: 1,
  edge: null,
  proof: 'p',
  branch: null,
  blame: '',
  landed: [],
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  status: 'open',
  ts: new Date().toISOString(),
}

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-marker-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-marker-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  // P0 dispatches base on the local main tip only (post-merge-review-p0.mts p0BaseAlignment).
  const git = (...args: string[]) =>
    assert.equal(spawnSync('git', args, { cwd: repo, env: GIT_ENV }).status, 0, `git ${args[0]}`)
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  ledger.appendLedger(ledger.ledgerPath(stateDir), [FINDING])
  return { repo, stateDir }
}

/** Attempt n writes the start marker iff `markers[n]`; the child never exits (pid 0 on silent attempts). */
function spawnSequence(markers: boolean[]) {
  let n = 0
  return ((_cmd: string, _argv: string[], opts: { stdio: [unknown, number, number] }) => {
    const marker = markers[n++]
    if (marker) writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1 pool=auto\n`)
    return Object.assign(new EventEmitter(), { pid: marker ? 900_000 + n : 0, unref() {} })
  }) as unknown as typeof spawn
}

async function dispatchTwice(t: TestContext, markers: boolean[]) {
  const { repo, stateDir } = setup(t)
  const deps = {
    env: { ...process.env, [p0.AUTODISPATCH_ENV]: '1' },
    spawn: spawnSequence(markers),
    isAlive: () => false, // attempt 1's dispatcher died without branch progress: reclaimable once
    startTimeoutMs: 150,
    pollMs: 5,
    say: () => {},
  }
  const run = () => p0.dispatchOpenP0s({ repo, stateDir, findings: [FINDING] }, deps)
  const first = await run()
  const second = await run()
  const kinds = ledger
    .readLedger(ledger.ledgerPath(stateDir))
    .records.filter(r => r.kind.startsWith('p0_'))
    .map(r => r.kind)
  return { stateDir, first, second, kinds }
}

test('a silent re-dispatch fails on its own output, not on the previous attempt start marker', async t => {
  const { stateDir, first, second, kinds } = await dispatchTwice(t, [true, false])
  assert.equal(first[0]!.status, 'dispatched')
  const log = readFileSync(p0.p0DispatchLogPath(stateDir, ID), 'utf8')
  assert.ok(log.includes(p0.START_MARKER), 'attempt 1 marker is still in the append-only log')
  assert.equal(second[0]!.status, 'error')
  assert.match(second[0]!.reason!, /no start marker: dispatcher silent for 150ms/)
  assert.deepEqual(kinds, ['p0_claimed', 'p0_dispatched', 'p0_claimed', 'p0_dispatch_error'])
  assert.equal(existsSync(p0.p0ClaimPaths(stateDir, ID).pidFile), false, 'claim released')
})

test('a re-dispatch that prints its own start marker is dispatched', async t => {
  const { second, kinds } = await dispatchTwice(t, [true, true])
  assert.equal(second[0]!.status, 'dispatched')
  assert.deepEqual(kinds, ['p0_claimed', 'p0_dispatched', 'p0_claimed', 'p0_dispatched'])
})
