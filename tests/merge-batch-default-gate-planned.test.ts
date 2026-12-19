// pmr-8f1be93ba5b6: the default gate's held tip plan and its sharded gate's selection share ONE registry. The seam takes
// them as one `io.planned` pair; a lone `shardedGate` (the old split seam merge-batch.mjs's speculative gate used) is refused.
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { makeDefaultGate } from '../scripts/lib/merge-batch-default-gate.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import type { TipPlanAt, TipPlans } from '../scripts/lib/merge-tip-plan.mts'
import type { ShardedGateRequest } from '../scripts/lib/remote-sharded-gate.mts'

function gitRepo(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'mb-planned-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...a: string[]) =>
    spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      cwd: repo,
      encoding: 'utf8',
    }).stdout.trim()
  git('init', '-qb', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a')
  git('add', '.')
  git('commit', '-qm', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'b.txt'), 'b')
  git('add', '.')
  git('commit', '-qm', 'tip')
  return { repo, baseSha, tipSha: git('rev-parse', 'HEAD') }
}

const opts = (repo: string) => ({
  repo,
  base: 'main',
  remoteGate: 'auto',
  stateDir: join(repo, '.state'),
  dryRun: true,
})

test('makeDefaultGate refuses the split seam: a lone shardedGate / tipPlans fails closed at construction', () => {
  const shardedGate = async () => null
  for (const io of [{ shardedGate }, { shardedGate, tipPlans: {} }, { tipPlans: {} }])
    assert.throws(
      () => makeDefaultGate(opts('/nonexistent'), io as never),
      /io\.(shardedGate|tipPlans) is retired; pass io\.planned/,
    )
})

test('the sharded gate runs while the SAME tip plans it selects from hold the (base, tip) plan', async t => {
  const prev = process.env.KOVO_GATE_CACHE_BYPASS
  process.env.KOVO_GATE_CACHE_BYPASS = '1'
  t.after(() =>
    prev === undefined
      ? delete process.env.KOVO_GATE_CACHE_BYPASS
      : (process.env.KOVO_GATE_CACHE_BYPASS = prev),
  )
  const { repo, baseSha, tipSha } = gitRepo(t)
  const held = new Set<string>()
  const opened: TipPlanAt[] = []
  const tipPlans: TipPlans = {
    open(at) {
      const k = `${at.baseSha}..${at.tipSha}`
      opened.push(at)
      held.add(k)
      return { close: async () => void held.delete(k) }
    },
    required: async () => ({ ok: false, reason: 'test' }) as never,
    selection: async () => ({ kind: 'full', reason: 'test' }) as never,
    shardedSuites: async () => null,
  }
  const heldDuringShard: boolean[] = []
  const gate = makeDefaultGate(opts(repo), {
    spawnSync: ((_c: string, argv: string[]) => ({
      status: 0,
      stdout:
        argv[1] === 'pick'
          ? `${JSON.stringify({ action: 'place', local: false, host: 'w9', leaseId: 'L9' })}\n`
          : '',
    })) as never,
    runLogged: async () => 0,
    planned: {
      tipPlans,
      shardedGate: async (req: ShardedGateRequest) => {
        heldDuringShard.push(held.has(`${req.baseSha}..${req.tipSha}`))
        return { ok: true, host: 'sharded:a', rc: 0, logPath: req.logPath } as never
      },
    },
  })
  const r = await gate({
    baseSha,
    tipSha,
    label: 'lbl',
    hint: 'any',
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
  })
  assert.equal(r.host, 'sharded:a')
  assert.deepEqual(
    opened.map(a => [a.baseSha, a.tipSha, a.baseRef]),
    [[baseSha, tipSha, 'main']],
    'the gate holds its plan on the planned pair',
  )
  assert.deepEqual(
    heldDuringShard,
    [true],
    'the sharded selection reads a registry this gate holds',
  )
  assert.equal(held.size, 0, 'the hold is released after the gate call')
})
