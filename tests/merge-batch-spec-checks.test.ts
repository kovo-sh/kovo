/**
 * Post-gate checks beside the speculative gate (scripts/lib/merge-batch-spec-checks.mts): a candidate's tip checks
 * (merge-stream.sh parity lanes + R3-05 landing-tip review) start once ITS gate runs, on exactly the (base, tip) it
 * gates, and the landing pass reuses them when base, tip and refs match exactly, instead of re-running them serially
 * after the head landed. Hermetic: temp git repo, injected gates / landing checks / kernel review; no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  withSpecChecks,
  type RunTipChecks,
  type TipChecks,
} from '../scripts/lib/merge-batch-spec-checks.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import type { GateRequest } from '../scripts/lib/merge-train-speculative.mts'

const q = await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)
const { runQueuedBatch } = await import(new URL('../scripts/merge-batch.mjs', import.meta.url).href)

const REQ: GateRequest = {
  baseSha: 'b'.repeat(40),
  tipSha: 't'.repeat(40),
  label: 'spec',
  hint: 'any',
  branches: ['agents/x'],
  priorityLane: 'speculative',
  shardRequest: DEFAULT_SHARD_REQUEST,
}
const settledChecks = (base: string, tip: string, refs: readonly string[]): TipChecks => ({
  baseSha: base,
  tip,
  refs: refs.join(','),
  kr: { kind: 'pass', note: '' } as unknown as TipChecks['kr'],
  lc: { ok: true, reason: '' },
})

test('the tip checks start only once the candidate gate runs, on its exact base + tip, and ride its result', async () => {
  const calls: [string, string, string][] = []
  const run: RunTipChecks = async (base, tip, refs) => {
    calls.push([base, tip, refs.join(',')])
    return settledChecks(base, tip, refs)
  }
  let sawCallsBeforeStart = -1
  const gate = withSpecChecks(
    async req => {
      sawCallsBeforeStart = calls.length
      req.onStarted?.()
      return { ok: true }
    },
    run,
    () => {},
  )
  const r = await gate(REQ)
  assert.equal(sawCallsBeforeStart, 0, 'never before the gate child runs')
  assert.deepEqual(calls, [[REQ.baseSha, REQ.tipSha, 'agents/x']])
  assert.deepEqual(await r.checks, settledChecks(REQ.baseSha, REQ.tipSha, ['agents/x']))

  const neverStarted = await withSpecChecks(
    async () => ({ ok: false, unavailable: true }),
    run,
    () => {},
  )(REQ)
  assert.equal(neverStarted.checks, undefined, 'a gate that never started starts no checks')
  assert.equal(calls.length, 1)
})

test('a tip check that throws is logged and resolves null, so the landing re-runs it', async () => {
  const logs: string[] = []
  const gate = withSpecChecks(
    async req => (req.onStarted?.(), { ok: true }),
    async () => {
      throw new Error('worktree add failed')
    },
    l => void logs.push(l),
  )
  const r = await gate(REQ)
  assert.equal(await r.checks, null)
  assert.deepEqual(logs, [
    `SPEC_CHECKS_FAILED tip=${REQ.tipSha} on=${REQ.baseSha} error="worktree add failed" (re-run at landing)`,
  ])
})

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'spec-checks',
  GIT_AUTHOR_EMAIL: 'spec-checks@test.local',
  GIT_COMMITTER_NAME: 'spec-checks',
  GIT_COMMITTER_EMAIL: 'spec-checks@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  KOVO_POOL_OFF: '1',
}

function setupRepo(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-spec-checks-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(stateDir)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '-b', 'main')
  commit('README.md')
  for (const b of ['agents/head', 'agents/late']) {
    git('checkout', '-q', '-b', b, 'main')
    commit(`${b}.txt`)
  }
  git('checkout', '-q', 'main')
  const file = join(stateDir, 'merge-train-queue.json')
  const enqueue = (b: string) => q.enqueueBranch({ branch: b, sha: git('rev-parse', b) }, { file })
  return { repo, stateDir, file, git, enqueue }
}

test('the landing pass reuses the checks started beside its speculative gate (no serial re-run after the head)', async t => {
  const env = setupRepo(t)
  env.enqueue('agents/head')
  const logs: string[] = []
  const lateChecks: { tip: string; duringHead: boolean }[] = []
  let headGating = false
  let lateChecked: () => void = () => {}
  const checkedLate = new Promise<void>(r => (lateChecked = r))
  let calls = 0
  const gate = async (req: GateRequest) => {
    calls += 1
    if (calls === 1) {
      headGating = true
      env.enqueue('agents/late')
      // The head gate holds until the late candidate's checks ran beside the speculative gate (bounded on main).
      await Promise.race([checkedLate, new Promise(r => setTimeout(r, 1500))])
      headGating = false
      return { ok: true, host: 'mock' }
    }
    req.onStarted?.() // the candidate's gate child runs
    return { ok: true, host: 'mock' }
  }
  const landingChecks = async ({ tipSha, refs }: { tipSha: string; refs: readonly string[] }) => {
    if (refs.includes('agents/late')) {
      lateChecks.push({ tip: tipSha, duringHead: headGating })
      lateChecked()
    }
    return { ok: true as const, reason: '' as const }
  }
  const s = await runQueuedBatch(
    { base: 'main', repo: env.repo, remoteGate: 'off', stateDir: env.stateDir, opusReview: false },
    {
      gate,
      landingChecks,
      kernelReview: () => ({ ok: true }),
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      skipSync: true,
      speculative: { pollMs: 2, log: (l: string) => logs.push(l) },
    },
    { file: env.file },
  )
  assert.deepEqual(s.merged, ['agents/head', 'agents/late'])
  const spec = logs.map(l => /^SPECULATIVE gate=2 on=\S+ tip=(\S+) /.exec(l)?.[1]).find(Boolean)
  assert.ok(spec, logs.join('\n'))
  assert.ok(
    logs.some(l => /^SPECULATIVE_REUSE gate=2 /.test(l)),
    logs.join('\n'),
  )
  assert.equal(env.git('rev-parse', 'main'), spec, 'landed the exact speculatively gated tip')
  assert.deepEqual(
    lateChecks,
    [{ tip: spec, duringHead: true }],
    'ran once, beside the speculative gate',
  )
})
