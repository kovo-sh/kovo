/**
 * R3-05 Gemini spillover AgY ladder (scripts/lib/kernel-review-spillover-fallback.mts `spilloverNodeFallback` +
 * scripts/lib/agy-node-registry.mts `geminiSpilloverLadder`): an automatic spillover reviewer whose pinned AgY node
 * cannot place the session hops to the next qualified AgY node (remote by quota, then `local` when the pool admits a
 * kernel-review session there) on `gemini-4-neon-high` before it ever falls back to unpinned `claude-opus-5-5`.
 * `spilloverLadderDeps.localRefusal` runs the REAL pool-scheduler CLI (`pick --node-name local --dry-run`).
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { geminiSpilloverLadder, selectGeminiSpillover } from '../scripts/lib/agy-node-registry.mts'
import type { AgyNodeRecord } from '../scripts/lib/agy-node-registry.mts'
import {
  spilloverLadderDeps,
  spilloverNodeFallback,
  type KernelReviewer,
  type SpilloverLadderDeps,
} from '../scripts/lib/kernel-review-spillover-fallback.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const OPUS = 'claude-opus-5-5'
const NEON = 'gemini-4-neon-high'
const record = (node: string, account: string, pct: number | null): AgyNodeRecord => ({
  node,
  online: true,
  agyVersion: '1.0.0',
  signedIn: true,
  account,
  accountMasked: null,
  geminiRemainingPct: pct,
  updatedAt: '2026-12-11T00:00:00.000Z',
})
const saturated = (node: string) => ({
  status: 1,
  stderr: `POST_JOB_NODE_PIN_UNAVAILABLE job=feat kind=kernel-review node=${node} reason=pick: pool_saturated (a node-pinned session never moves to another host)`,
})
const spillover = (node: string, sumPct: number): KernelReviewer => ({
  kind: 'neon',
  model: NEON,
  reason: 'summed_gemini_quota_spillover',
  sumPct,
  node,
})
type TestDeps = SpilloverLadderDeps & { asked: number; nodes: () => readonly AgyNodeRecord[] }
const deps = (nodes: AgyNodeRecord[], local: string | null): TestDeps => {
  const d: { -readonly [K in keyof TestDeps]: TestDeps[K] } = {
    asked: 0,
    nodes: () => nodes,
    localRefusal: () => (d.asked++, local),
  }
  return d
}

describe('kernel review spillover AgY ladder', () => {
  // The operator snapshot: kovo-worker-1 + local sum to 160.86% Gemini quota.
  const nodes = [record('kovo-worker-1', 'acct-a', 100), record('local', 'acct-b', 60.86)]

  test('saturated kovo-worker-1 hops to local AgY on gemini-4-neon-high before any Opus fallback', () => {
    const pick = selectGeminiSpillover(nodes)
    assert.equal(pick.useGemini, true)
    assert.equal(pick.node, 'kovo-worker-1')
    const d = deps(nodes, null)
    const hop = spilloverNodeFallback(
      'feat',
      spillover('kovo-worker-1', pick.sumPct),
      saturated('kovo-worker-1'),
      OPUS,
      d,
    )
    assert.ok(hop)
    assert.equal(
      hop.line,
      '[kovo-dispatch] KERNEL_REVIEW_SPILLOVER_NODE_FALLBACK job=feat from=kovo-worker-1 to=local model=gemini-4-neon-high reason=pool_saturated',
    )
    assert.equal(hop.reviewer.kind, 'neon')
    assert.equal(hop.reviewer.model, NEON)
    assert.equal(hop.reviewer.node, 'local')
    assert.equal(d.asked, 1)
  })

  test('remote AgY nodes are tried by quota before local; a laddered reviewer never re-reads the registry', () => {
    const many = [
      record('local', 'acct-l', 90),
      record('kw-c', 'acct-c', 20),
      record('kw-a', 'acct-a', 70),
      record('kw-b', 'acct-b', 50),
    ]
    assert.deepEqual(geminiSpilloverLadder(many, 'kw-a'), ['kw-b', 'kw-c', 'local'])
    assert.deepEqual(geminiSpilloverLadder([...many, record('kw-z', 'acct-z', 0)], 'kw-a'), [
      'kw-b',
      'kw-c',
      'local',
    ])
    const d = deps(many, null)
    const first = spilloverNodeFallback('feat', spillover('kw-a', 230), saturated('kw-a'), OPUS, d)
    assert.equal(first?.reviewer.node, 'kw-b')
    d.nodes = () => assert.fail('the ladder is computed once')
    const second = spilloverNodeFallback('feat', first!.reviewer, saturated('kw-b'), OPUS, d)
    assert.match(
      second?.line ?? '',
      /SPILLOVER_NODE_FALLBACK job=feat from=kw-b to=kw-c model=gemini-4-neon-high/,
    )
    const third = spilloverNodeFallback('feat', second!.reviewer, saturated('kw-c'), OPUS, d)
    assert.equal(third?.reviewer.node, 'local')
    // Local never reports a pin failure, but a laddered reviewer at the end of the ladder still lands on Opus.
    const last = spilloverNodeFallback('feat', third!.reviewer, saturated('local'), OPUS, d)
    assert.equal(last?.reviewer.kind, 'opus')
  })

  test('saturated kovo-worker-1 + saturated local falls back to unpinned claude-opus-5-5', () => {
    const d = deps(nodes, 'pool_saturated')
    const fb = spilloverNodeFallback(
      'feat',
      spillover('kovo-worker-1', 160.86),
      saturated('kovo-worker-1'),
      OPUS,
      d,
    )
    assert.deepEqual(fb?.reviewer, {
      kind: 'opus',
      model: OPUS,
      reason: 'spillover_node_saturated_fallback',
      sumPct: 160.86,
      node: null,
    })
    assert.equal(
      fb?.line,
      '[kovo-dispatch] KERNEL_REVIEW_SPILLOVER_FALLBACK job=feat from=kovo-worker-1 to=claude-opus-5-5 reason=pool_saturated skipped=local:pool_saturated',
    )
    // local without Gemini quota or unqualified is not on the ladder at all.
    const noQuota = deps(
      [record('kovo-worker-1', 'acct-a', 170), record('local', 'acct-b', 0)],
      null,
    )
    const fb2 = spilloverNodeFallback(
      'feat',
      spillover('kovo-worker-1', 170),
      saturated('kovo-worker-1'),
      OPUS,
      noQuota,
    )
    assert.equal(fb2?.reviewer.kind, 'opus')
    assert.equal(noQuota.asked, 0)
  })

  test('summed Gemini quota < 100% stays Opus-first; explicit neon and non-pin failures stay fail-closed', () => {
    const low = [record('kovo-worker-1', 'acct-a', 40), record('local', 'acct-b', 30)]
    assert.equal(selectGeminiSpillover(low).useGemini, false)
    const d = deps(low, null)
    const opusFirst: KernelReviewer = {
      kind: 'opus',
      model: OPUS,
      reason: 'conserve_gemini_below_100pct',
      sumPct: 70,
      node: null,
    }
    assert.equal(
      spilloverNodeFallback('feat', opusFirst, saturated('kovo-worker-1'), OPUS, d),
      null,
    )
    const explicit = { ...spillover('kovo-worker-1', 160), reason: 'explicit_neon' }
    assert.equal(spilloverNodeFallback('feat', explicit, saturated('kovo-worker-1'), OPUS, d), null)
    const ran = { status: 1, stderr: 'agy crashed' }
    assert.equal(spilloverNodeFallback('feat', spillover('kovo-worker-1', 160), ran, OPUS, d), null)
    assert.equal(d.asked, 0)
  })

  test('production localRefusal asks the real pool-scheduler CLI and reads its pick answer', () => {
    const state = mkdtempSync(join(tmpdir(), 'kovo-agy-ladder-'))
    try {
      writeFileSync(join(state, 'agy-nodes.json'), JSON.stringify({ nodes }))
      const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
      const live = spilloverLadderDeps({ env, repoRoot: REPO_ROOT })
      assert.deepEqual(
        live.nodes().map(n => n.node),
        ['kovo-worker-1', 'local'],
      )
      const seen: string[][] = []
      const scripted = spilloverLadderDeps({
        env,
        repoRoot: REPO_ROOT,
        spawnSync: (_cmd, args) => {
          seen.push([...args.slice(1)])
          return {
            status: 0,
            stdout: `${JSON.stringify({ action: 'wait', reason: 'local_busy' })}\n`,
            stderr: '',
          }
        },
      })
      assert.equal(scripted.localRefusal(), 'local_busy')
      assert.deepEqual(seen[0], [
        'pick',
        '--job',
        'kernel-review',
        '--node-name',
        'local',
        '--dry-run',
        '--json',
      ])
      // The real CLI answers with a placement or a wait reason, never an unparsed failure.
      const real = live.localRefusal()
      assert.ok(real === null || /^[\w.:-]+$/.test(real), String(real))
    } finally {
      rmSync(state, { recursive: true, force: true })
    }
  })
})
