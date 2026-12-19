/**
 * Critical lane (scripts/lib/merge-train-critical-lane.mts) wired through merge-train-speculative.mts and
 * merge-batch.mjs runQueuedBatch(): a critical ticket queued while a normal batch gates is gated stacked on the
 * head's candidate and lands right after it (zero REGATE); a failed head costs it one solo re-gate on main; a head
 * already carrying a critical ticket gets no lane. Hermetic temp git repos with an injected gate. No network, no
 * Docker.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseMergeBatchResultV1 } from '../scripts/lib/harness-contracts.mts'
import { readCriticalLaneRecord } from '../scripts/lib/merge-train-critical-lane.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'lane-test',
  GIT_AUTHOR_EMAIL: 'lane@test.local',
  GIT_COMMITTER_NAME: 'lane-test',
  GIT_COMMITTER_EMAIL: 'lane@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  KOVO_POOL_OFF: '1',
}

interface GateReq {
  baseSha: string
  tipSha: string
  branches: string[]
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setupRepo(t: TestContext, branches: string[]) {
  const repo = tmp(t, 'kovo-lane-repo-')
  const stateDir = tmp(t, 'kovo-lane-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', `touch ${file}`)
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'base\n')
  for (const b of branches) {
    git('checkout', '-q', '-b', b, 'main')
    commit(`${b}.txt`, b)
  }
  git('checkout', '-q', 'main')
  const file = join(stateDir, 'merge-train-queue.json')
  const head = (ref: string) => git('rev-parse', ref)
  const enqueue = (b: string, priority = 'normal') =>
    q.enqueueBranch({ branch: b, sha: head(b), priority, criticalReason: 'p0' }, { file })
  const tickets = (): { branch: string; state: string }[] => q.readQueue(file).entries
  return { repo, stateDir, file, git, head, enqueue, tickets }
}

function runCycle(
  env: ReturnType<typeof setupRepo>,
  gate: (req: GateReq) => Promise<object>,
  logs: string[],
): Promise<{ readonly merged: readonly string[] }> {
  return mb.runQueuedBatch(
    { base: 'main', repo: env.repo, remoteGate: 'off', stateDir: env.stateDir, opusReview: false },
    {
      gate,
      kernelReview: () => ({ ok: true }),
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      skipSync: true,
      speculative: { pollMs: 2, log: (l: string) => logs.push(l) },
    },
    { file: env.file },
  )
}

const until = async (cond: () => boolean) => {
  for (let i = 0; i < 2500 && !cond(); i++) await delay(2)
  assert.ok(cond(), 'condition never became true')
}

/** Run `fn` capturing this process's stderr lines (merge-batch's REGATE / LANDING_TIMING lines go there). */
async function withStderr<T>(fn: () => Promise<T>): Promise<{ value: T; err: string }> {
  const chunks: string[] = []
  const orig = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => (
    chunks.push(String(chunk)),
    true
  )) as typeof orig
  try {
    return { value: await fn(), err: chunks.join('') }
  } finally {
    process.stderr.write = orig
  }
}

describe('merge train: critical lane beside a normal batch', () => {
  test('head in flight + critical ticket: gated stacked on the head candidate, both land, zero REGATE', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/fix'])
    env.enqueue('agents/a')
    const main0 = env.head('main')
    const logs: string[] = []
    const calls: GateReq[] = []
    const gate = async (req: GateReq) => {
      calls.push(req)
      if (calls.length === 1) {
        env.enqueue('agents/fix', 'critical')
        await until(() => calls.length >= 2) // the critical gate runs beside the head gate
      }
      return { ok: true, host: 'mock' }
    }
    const { value: s, err } = await withStderr(() => runCycle(env, gate, logs))
    assert.ok(parseMergeBatchResultV1(JSON.stringify(s)).ok)
    assert.deepEqual([...s.merged].sort(), ['agents/a', 'agents/fix'])
    const headTip = calls[0].tipSha
    assert.equal(calls[0].baseSha, main0)
    assert.deepEqual(calls[1].branches, ['agents/fix'], 'the critical ticket is gated alone')
    assert.equal(calls[1].baseSha, headTip, "stacked on the head's composed tree")
    assert.equal(calls.length, 2, 'neither the head nor the critical ticket re-gates')
    assert.doesNotMatch(err, /^REGATE /m)
    assert.equal(env.head('main^1'), headTip, 'the head lands first, untouched')
    assert.equal(
      env.head('main'),
      calls[1].tipSha,
      'the critical ticket lands its stacked verdict right after',
    )
    assert.ok(
      logs.some(l =>
        /^CRITICAL_LANE start branch=agents\/fix sha=\w{12} behind=agents\/a /.test(l),
      ),
    )
    assert.ok(logs.some(l => l.startsWith(`CRITICAL_LANE stacked on=${headTip} `)))
    assert.ok(logs.some(l => l.startsWith(`CRITICAL_LANE reuse on=${headTip} ok=true `)))
    assert.ok(
      logs.some(l =>
        /^CRITICAL_LANE land branch=agents\/fix status=MERGED .* gate=stacked /.test(l),
      ),
    )
    assert.ok(
      !logs.some(l => l.startsWith('SPECULATIVE ')),
      'never claimed into a speculative batch',
    )
    const rec = readCriticalLaneRecord(env.stateDir)
    assert.equal(rec?.start?.branch, 'agents/fix')
    assert.deepEqual(
      [rec?.land?.status, rec?.land?.landedSha, rec?.land?.gate],
      ['MERGED', calls[1].tipSha, 'stacked'],
    )
    assert.ok(env.tickets().every(e => e.state === 'landed'))
  })

  test('head fails: the critical ticket lands after one solo re-gate on main', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/fix'])
    env.enqueue('agents/a')
    const main0 = env.head('main')
    const logs: string[] = []
    const calls: GateReq[] = []
    const gate = async (req: GateReq) => {
      calls.push(req)
      if (calls.length === 1) {
        env.enqueue('agents/fix', 'critical')
        await until(() => calls.length >= 2)
      }
      return { ok: !req.branches.includes('agents/a'), host: 'mock' }
    }
    const { value: s } = await withStderr(() => runCycle(env, gate, logs))
    assert.deepEqual(s.merged, ['agents/fix'])
    const fixCalls = calls.filter(c => c.branches.includes('agents/fix'))
    assert.equal(fixCalls.length, 2, 'one stacked gate + one solo re-gate')
    assert.equal(fixCalls[0].baseSha, calls[0].tipSha)
    assert.deepEqual(fixCalls[1].branches, ['agents/fix'])
    assert.equal(fixCalls[1].baseSha, main0, 're-gated alone on the actual main')
    assert.equal(env.head('main'), fixCalls[1].tipSha, 'only the solo-gated tip lands')
    assert.ok(
      logs.some(l =>
        l.startsWith(`CRITICAL_LANE regate reason=head_not_landed on=${calls[0].tipSha} `),
      ),
    )
    assert.ok(
      logs.some(l => /^CRITICAL_LANE land branch=agents\/fix status=MERGED .* gate=solo /.test(l)),
    )
    assert.equal(readCriticalLaneRecord(env.stateDir)?.land?.gate, 'solo')
  })

  test('a head that already carries a critical ticket gets no lane: the next critical rides the speculative batch', async t => {
    const env = setupRepo(t, ['agents/fix1', 'agents/fix2'])
    env.enqueue('agents/fix1', 'critical')
    const logs: string[] = []
    const calls: GateReq[] = []
    const gate = async (req: GateReq) => {
      calls.push(req)
      if (calls.length === 1) {
        env.enqueue('agents/fix2', 'critical')
        await until(() => calls.length >= 2)
      }
      return { ok: true }
    }
    const s = await runCycle(env, gate, logs)
    assert.deepEqual(s.merged, ['agents/fix1', 'agents/fix2'])
    assert.ok(!logs.some(l => l.startsWith('CRITICAL_LANE')))
    assert.ok(logs.some(l => /^SPECULATIVE gate=2 .*branches=agents\/fix2$/.test(l)))
  })

  test('criticalOnly claim takes only a critical ticket, never an older normal one', t => {
    const env = setupRepo(t, ['agents/old', 'agents/fix'])
    env.enqueue('agents/old')
    assert.equal(q.criticalClaimable(env.file, 'emergency'), false)
    assert.deepEqual(q.dequeueReadyBatch({ file: env.file, criticalOnly: 'emergency', max: 1 }), [])
    env.enqueue('agents/fix', 'p0')
    assert.equal(q.criticalClaimable(env.file, 'emergency'), true)
    const claimed = q.dequeueReadyBatch({ file: env.file, criticalOnly: 'emergency', max: 1 })
    assert.deepEqual(
      claimed.map((c: { branch: string }) => c.branch),
      ['agents/fix'],
    )
    assert.deepEqual(
      env.tickets().map(e => [e.branch, e.state]),
      [
        ['agents/old', 'queued'],
        ['agents/fix', 'in_flight'],
      ],
    )
  })
})
