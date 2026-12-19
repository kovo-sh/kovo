/**
 * R305-FLOOD-HOLISTIC-FIX (b): a purely additive parity-pin `agents/r305-close-*` closer batch runs ONE scoped
 * parity gate in the merge train (`parityPinShardRequest`: a `residual` request over the routed `kernel-metadata`
 * parity suites of test-impact.ts `dataFileRoute`), never the 5-shard full gate. Anything else gets
 * DEFAULT_SHARD_REQUEST (the full gate: fail closed): a non-closer branch in the batch, a modified / deleted pin, a
 * non-parity path, or a git fault; a regate keeps its own request.
 * Real git in a temp repo + the real runSpeculativeBatches head pass with an in-memory queue.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  DEFAULT_SHARD_REQUEST,
  type ShardRequest,
} from '../scripts/lib/merge-batch-shard-request.mts'
import {
  parityPinShardRequest,
  runSpeculativeBatches,
  type GateRequest,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'

const CLOSER = 'agents/r305-close-r305-x-1700000000'
const PIN = 'tests/parity/corpus/r305-x-fp.json'
const SIG = 'tests/parity/pin-signatures/r305-x-fp.json'

function repo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-parity-pin-gate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@t',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@t',
    },
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: dir, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  /** Commit `files` (null = delete) on top of HEAD; returns the new sha. */
  const commit = (files: Record<string, string | null>) => {
    for (const [f, body] of Object.entries(files)) {
      if (body === null) git('rm', '-q', f)
      else {
        mkdirSync(dirname(join(dir, f)), { recursive: true })
        writeFileSync(join(dir, f), body)
      }
    }
    git('add', '-A')
    git('commit', '-q', '-m', 'c')
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit({
    'src/k.ts': 'export const k = 1\n',
    'tests/parity/corpus/old.json': '{}\n',
  })
  return { dir, git, commit, base }
}

const req = (
  baseSha: string,
  tipSha: string,
  branches: string[],
  shardRequest = DEFAULT_SHARD_REQUEST,
) => ({
  baseSha,
  tipSha,
  branches,
  shardRequest,
})
const SUITES = [
  'tests/check-contract-change-history.test.ts',
  'tests/kernel-parity-pin-per-file-directory.test.ts',
  'tests/kernel-parity-pin.test.ts',
]

test('an additive pin-only closer batch gets the scoped parity request; anything else the default', t => {
  const r = repo(t)
  const logs: string[] = []
  const log = (l: string) => void logs.push(l)
  const ask = (q: ReturnType<typeof req>) => parityPinShardRequest(r.dir, q, log)
  const pins = r.commit({ [PIN]: '{"id":"x"}\n', [SIG]: '{"id":"x"}\n' })
  assert.deepEqual(ask(req(r.base, pins, [CLOSER])), { kind: 'residual', files: SUITES })
  assert.ok(logs.some(l => l.startsWith('PARITY_PIN_GATE scoped files=2')))
  // Fail closed to the full gate:
  assert.equal(ask(req(r.base, pins, ['agents/feat'])), DEFAULT_SHARD_REQUEST, 'not a closer')
  const regate: ShardRequest = { kind: 'select_base', selectBaseRef: 'abc123' }
  assert.equal(ask(req(r.base, pins, [CLOSER], regate)), regate, 'a regate keeps its own request')
  const modified = r.commit({ 'tests/parity/corpus/old.json': '{"changed":1}\n' })
  assert.equal(ask(req(pins, modified, [CLOSER])), DEFAULT_SHARD_REQUEST, 'modified pin')
  const deleted = r.commit({ 'tests/parity/corpus/old.json': null })
  assert.equal(ask(req(modified, deleted, [CLOSER])), DEFAULT_SHARD_REQUEST, 'deleted pin')
  const prod = r.commit({ [`tests/parity/corpus/y.json`]: '{}\n', 'src/k2.ts': 'export {}\n' })
  assert.equal(ask(req(deleted, prod, [CLOSER])), DEFAULT_SHARD_REQUEST, 'prod path')
  const nested = r.commit({ 'tests/parity/corpus/sub/z.json': '{}\n' })
  assert.equal(ask(req(prod, nested, [CLOSER])), DEFAULT_SHARD_REQUEST, 'unrouted nested path')
  assert.equal(ask(req(r.base, 'f'.repeat(40), [CLOSER])), DEFAULT_SHARD_REQUEST, 'git fault')
  assert.ok(logs.some(l => /^PARITY_PIN_GATE full reason=git_diff_exit_/.test(l)))
})

test('a mixed batch (a closer plus another branch) gets the default request', t => {
  const r = repo(t)
  const pins = r.commit({ [PIN]: '{"id":"x"}\n' })
  const got = parityPinShardRequest(r.dir, req(r.base, pins, [CLOSER, 'agents/feat']), () => {})
  assert.equal(got, DEFAULT_SHARD_REQUEST)
})

test('the speculative head pass hands the scoped parity request to the merge-batch gate', async t => {
  const r = repo(t)
  const pins = r.commit({ [PIN]: '{"id":"x"}\n' })
  const seen: GateRequest[] = []
  let claimed = false
  const io: SpeculativeIo = {
    runMergeBatch: async (o, deps) => {
      const wrap = deps.wrapGate as (
        g: (q: GateRequest) => Promise<{ ok: boolean }>,
      ) => typeof inner
      const inner = async (q: GateRequest) => (seen.push(q), { ok: true })
      const branches = o.branches as string[]
      await wrap(inner)({
        ...req(r.base, pins, branches),
        label: 'head',
        hint: 'any',
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      const results = branches.map(branch => ({ branch, status: 'MERGED' }))
      return {
        base: 'main',
        baseSha: pins,
        gateCalls: 1,
        landings: 1,
        elapsedMs: 1,
        results,
        merged: branches,
        failed: [],
      }
    },
    gate: async () => ({ ok: true }),
    buildTip: () => ({ tip: pins, included: [] }),
    revParse: () => pins,
    treeOf: (_repo, s) => `tree-${s}`,
    queue: {
      dequeueReadyBatch: o =>
        claimed || o.criticalOnly
          ? []
          : ((claimed = true),
            [{ branch: CLOSER, sha: pins, priority: 'normal', nonKernel: true }]),
      claimableCount: () => 0,
      criticalClaimable: () => false,
      passRate: lane => ({ lane, p: null, samples: 0 }),
      releaseClaims: () => {},
      applyBatchResults: claims => ({
        landed: claims.map(c => c.branch),
        requeued: [],
        failed: [],
        stale: [],
      }),
    },
    redLockPath: join(r.dir, 'main-red.lock'),
    recordCriticalLane: () => {},
    pollMs: 10,
    log: () => {},
  }
  await runSpeculativeBatches({ repo: r.dir, base: 'main' }, {}, {}, io)
  assert.equal(seen.length, 1)
  assert.deepEqual(seen[0]!.shardRequest, { kind: 'residual', files: SUITES })
})
