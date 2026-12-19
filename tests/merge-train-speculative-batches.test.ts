/**
 * Speculative (pipelined, depth-2) merge-train batches: scripts/lib/merge-train-speculative.mts wired through
 * merge-batch.mjs runQueuedBatch() and the real `merge-train-queue.mjs consume` CLI.
 * Hermetic: temp git repos, injected gate / landing checks / kernel review; the real-process case runs the actual
 * consume cycle with a shell gate command (KOVO_MERGE_BATCH_GATE_CMD). No network, no Docker, no worker-gate.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseMergeBatchResultV1 } from '../scripts/lib/harness-contracts.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'spec-test',
  GIT_AUTHOR_EMAIL: 'spec@test.local',
  GIT_COMMITTER_NAME: 'spec-test',
  GIT_COMMITTER_EMAIL: 'spec@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  // Spawned `enqueue` CLIs run the pre-enqueue check: pin it local (a loaded host would place it on a pool node).
  KOVO_POOL_OFF: '1',
}

interface GateReq {
  baseSha: string
  tipSha: string
  branches: string[]
}
interface Ticket {
  branch: string
  state: string
  attempts: number
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setupRepo(t: TestContext, branches: string[]) {
  const repo = tmp(t, 'kovo-spec-repo-')
  const stateDir = tmp(t, 'kovo-spec-state-')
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
    return git('rev-parse', 'HEAD')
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
  const enqueue = (b: string) => q.enqueueBranch({ branch: b, sha: head(b) }, { file })
  /** Move main outside the train (an external push): one commit on top of the current main. */
  const pushExternal = () => {
    const tree = git('rev-parse', 'main^{tree}')
    const sha = git('commit-tree', tree, '-p', head('main'), '-m', 'external push')
    git('update-ref', 'refs/heads/main', sha)
    return sha
  }
  const tickets = (): Ticket[] => q.readQueue(file).entries
  return { repo, stateDir, file, git, head, enqueue, pushExternal, tickets }
}

/** Gate whose first (head) call enqueues `late` and holds until the speculative call has started. */
function pipelineGate(
  onHead: () => void,
  verdicts: (call: number, req: GateReq) => Promise<object>,
) {
  const calls: GateReq[] = []
  let specStarted: () => void = () => {}
  const started = new Promise<void>(res => (specStarted = res))
  const gate = async (req: GateReq) => {
    calls.push(req)
    const n = calls.length
    if (n === 1) {
      onHead()
      await started
    }
    if (n === 2) specStarted()
    return verdicts(n, req)
  }
  return { gate, calls }
}

function runCycle(
  env: ReturnType<typeof setupRepo>,
  deps: Record<string, unknown>,
  logs: string[],
  opusReview = false,
) {
  return mb.runQueuedBatch(
    { base: 'main', repo: env.repo, remoteGate: 'off', stateDir: env.stateDir, opusReview },
    {
      kernelReview: () => ({ ok: true }),
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      skipSync: true,
      speculative: { pollMs: 2, log: (l: string) => logs.push(l) },
      ...deps,
    },
    { file: env.file },
  )
}

const pass = async () => ({ ok: true, host: 'mock' })
const contractOk = (s: unknown) => {
  const parsed = parseMergeBatchResultV1(JSON.stringify(s))
  assert.ok(parsed.ok, `merge-batch summary contract: ${parsed.ok ? '' : parsed.reason}`)
}

describe('merge train: speculative depth-2 pipelined batches', () => {
  test('N and N+1 both pass: both land in order, N+1 reuses its speculative gate', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/b', 'agents/late'])
    for (const b of ['agents/a', 'agents/b']) env.enqueue(b)
    const logs: string[] = []
    const { gate, calls } = pipelineGate(() => env.enqueue('agents/late'), pass)
    const s = await runCycle(env, { gate }, logs)
    contractOk(s)
    assert.deepEqual(s.merged, ['agents/a', 'agents/b', 'agents/late'])
    assert.equal(calls.length, 2, 'N+1 lands without a re-gate')
    const cN = calls[0].tipSha
    assert.equal(calls[1].baseSha, cN, 'C_{N+1} is built on C_N')
    assert.deepEqual(calls[1].branches, ['agents/late'])
    assert.equal(env.head('main^1'), cN, 'N landed first; N+1 fast-forwarded C_N -> C_{N+1}')
    assert.equal(env.head('main'), calls[1].tipSha, 'the exact speculative commit lands')
    assert.equal(
      env.git('rev-parse', 'main^{tree}'),
      env.git('rev-parse', `${calls[1].tipSha}^{tree}`),
    )
    assert.equal(s.landings, 2)
    assert.equal(s.queue.dequeued, 3)
    // Reuse / discard are carried by their log lines only (no hollow summary block: pmr-dfbe52e07ff2).
    assert.equal('speculative' in s, false)
    assert.equal(logs.filter(l => l.startsWith('SPECULATIVE_REUSE ')).length, 1)
    assert.equal(logs.filter(l => l.startsWith('SPECULATIVE_DISCARD ')).length, 0)
    assert.ok(
      logs.includes(`SPECULATIVE gate=2 on=${cN} tip=${calls[1].tipSha} branches=agents/late`),
    )
    assert.ok(logs.some(l => l.startsWith(`SPECULATIVE_REUSE gate=2 on=${cN} ok=true`)))
    assert.ok(env.tickets().every(e => e.state === 'landed' && e.attempts === 1))
  })

  test('sliding window: N+2 speculates on the reused N+1 tip and all three land without re-gates', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/late1', 'agents/late2'])
    env.enqueue('agents/a')
    const logs: string[] = []
    const calls: GateReq[] = []
    const started: (() => void)[] = []
    const waitFor = (n: number) => new Promise<void>(res => (started[n] = res))
    const gate = async (req: GateReq) => {
      calls.push(req)
      const n = calls.length
      started[n]?.()
      if (n <= 2) {
        const next = waitFor(n + 1)
        env.enqueue(n === 1 ? 'agents/late1' : 'agents/late2')
        await next
      }
      return { ok: true, host: 'mock' }
    }
    const s = await runCycle(env, { gate }, logs)
    contractOk(s)
    assert.deepEqual(s.merged, ['agents/a', 'agents/late1', 'agents/late2'])
    assert.equal(calls.length, 3)
    assert.equal(calls[1].baseSha, calls[0].tipSha)
    assert.equal(calls[2].baseSha, calls[1].tipSha, 'N+2 is built on the exact N+1 speculative tip')
    assert.equal(env.head('main'), calls[2].tipSha)
    assert.equal(env.head('main^1'), calls[1].tipSha)
    assert.equal(env.head('main^1^1'), calls[0].tipSha)
    // Reuse / discard are carried by their log lines only (no hollow summary block: pmr-dfbe52e07ff2).
    assert.equal('speculative' in s, false)
    assert.equal(logs.filter(l => l.startsWith('SPECULATIVE_REUSE ')).length, 2)
    assert.equal(logs.filter(l => l.startsWith('SPECULATIVE_DISCARD ')).length, 0)
  })

  test('N fails: N+1 speculative result discarded, released attempt-free, re-gated on main in the same cycle', async t => {
    const env = setupRepo(t, ['agents/bad', 'agents/late'])
    env.enqueue('agents/bad')
    const main0 = env.head('main')
    const logs: string[] = []
    const { gate, calls } = pipelineGate(
      () => env.enqueue('agents/late'),
      async n => (n === 1 ? { ok: false, host: 'mock', logPath: '' } : { ok: true }),
    )
    const s = await runCycle(env, { gate }, logs)
    contractOk(s)
    assert.deepEqual(
      s.results.map((r: { branch: string; status: string }) => [r.branch, r.status]),
      [
        ['agents/bad', 'GATE_FAILED'],
        ['agents/late', 'MERGED'],
      ],
    )
    assert.ok(logs.some(l => l.startsWith('SPECULATIVE_DISCARD reason=head_not_landed gate=2')))
    // Released attempt-free, then the pipeline stays open: the next head of the SAME cycle, gated fresh on main.
    assert.ok(
      logs.includes(`PIPELINE_CONTINUE gate=2 on=${main0} branches=agents/late`),
      logs.join('\n'),
    )
    assert.equal(calls.length, 3)
    assert.equal(calls[2].baseSha, main0)
    assert.equal(env.head('main^1'), main0, 're-gated and landed on the actual main')
    assert.equal(
      env.tickets().find(e => e.branch === 'agents/late')?.attempts,
      1,
      'the fresh gate only',
    )
  })

  test('main moved externally during N+1 landing: no C_N fast-forward (CAS), re-gated on new main', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/late'])
    env.enqueue('agents/a')
    const logs: string[] = []
    const { gate, calls } = pipelineGate(() => env.enqueue('agents/late'), pass)
    let external = ''
    const landingChecks = async ({ refs }: { refs: string[] }) => {
      if (refs.includes('agents/late') && !external) external = env.pushExternal()
      return { ok: true }
    }
    const s = await runCycle(env, { gate, landingChecks }, logs)
    contractOk(s)
    assert.deepEqual(s.merged, ['agents/a', 'agents/late'])
    assert.equal(calls.length, 3, 'the reused speculative verdict is not landed on a moved base')
    assert.equal(calls[2].baseSha, external, 're-gated on the externally moved main')
    assert.equal(env.head('main^1'), external)
  })

  test('main moved externally between N and N+1: speculative claims released, re-gated on the new main', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/late'])
    env.enqueue('agents/a')
    const logs: string[] = []
    const { gate, calls } = pipelineGate(() => env.enqueue('agents/late'), pass)
    let external = ''
    const postMergeReview = () => {
      external ||= env.pushExternal()
      return { started: false, skipped: 'test' }
    }
    const s = await runCycle(env, { gate, postMergeReview }, logs, true)
    assert.ok(
      logs.some(l =>
        l.startsWith(`SPECULATIVE_DISCARD reason=base_mismatch:main=${external.slice(0, 12)}`),
      ),
    )
    // Released (no attempt for the discarded verdict), re-claimed in the same cycle and gated on the moved main.
    assert.deepEqual(s.merged, ['agents/a', 'agents/late'])
    assert.equal(calls.length, 3)
    assert.equal(calls[2].baseSha, external)
    assert.equal(env.head('main^1'), external)
    assert.equal(
      env.tickets().find(e => e.branch === 'agents/late')?.attempts,
      1,
      'the fresh gate only',
    )
  })

  test('kernel branch in N+1 without an R3-05 PASS is still BLOCKED_KERNEL_REVIEW', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/kern', 'agents/late'])
    env.enqueue('agents/a')
    const logs: string[] = []
    const { gate, calls } = pipelineGate(() => {
      env.enqueue('agents/kern')
      env.enqueue('agents/late')
    }, pass)
    const kernelReview = ({ branch }: { branch: string }) =>
      branch === 'agents/kern' ? { ok: false, note: 'R3-05 review missing' } : { ok: true }
    const s = await runCycle(env, { gate, kernelReview }, logs)
    contractOk(s)
    const status = Object.fromEntries(
      s.results.map((r: { branch: string; status: string }) => [r.branch, r.status]),
    )
    assert.deepEqual(status, {
      'agents/a': 'MERGED',
      'agents/kern': 'BLOCKED_KERNEL_REVIEW',
      'agents/late': 'MERGED',
    })
    assert.deepEqual(calls[1].branches, ['agents/kern', 'agents/late'])
    assert.equal(
      calls.length,
      3,
      'the shrunken group re-gates; the speculative tree is never reused',
    )
    assert.ok(!logs.some(l => l.startsWith('SPECULATIVE_REUSE')))
    assert.equal(
      spawnSync('git', ['merge-base', '--is-ancestor', env.head('agents/kern'), 'main'], {
        cwd: env.repo,
      }).status,
      1,
    )
  })

  test('real consume cycle: a ticket arriving mid-gate is gated speculatively and lands', t => {
    const env = setupRepo(t, ['agents/a', 'agents/late'])
    env.enqueue('agents/a')
    const marker = JSON.stringify(join(env.stateDir, 'head-gated'))
    const specMarker = JSON.stringify(join(env.stateDir, 'spec-gated'))
    const enqueueLate = `${JSON.stringify(process.execPath)} ${JSON.stringify(LIB)} enqueue --branch agents/late --repo ${JSON.stringify(env.repo)}`
    // Handshake, not a wall-clock window: the head gate holds until the speculative gate has started (it touches
    // `spec-gated`), like pipelineGate() above. The 20s bound only turns a never-started speculation into the
    // SPECULATIVE assertion failure below instead of an orphaned shell loop.
    const waitSpec = `i=0; while [ ! -e ${specMarker} ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done`
    const gateCmd = `if [ ! -e ${marker} ]; then touch ${marker}; ${enqueueLate} >/dev/null; ${waitSpec}; else touch ${specMarker}; fi; exit 0`
    const r = spawnSync(
      process.execPath,
      [LIB, 'consume', '--base', 'main', '--remote-gate', 'off'],
      {
        cwd: env.repo,
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...GIT_ENV,
          KOVO_STATE_DIR: seedThisHostTrainRecord(env.stateDir),
          KOVO_GATE_STATE_DIR: env.stateDir,
          KOVO_MERGE_LOCK_DIR: join(env.stateDir, 'merge.lock'),
          KOVO_MERGE_BATCH_GATE_CMD: gateCmd,
          KOVO_NO_OPUS_REVIEW: '1',
          KOVO_MERGE_NO_PUSH: '1',
          KOVO_GATE_CACHE_BYPASS: '1',
        },
      },
    )
    const [out, err] = [r.stdout, r.stderr]
    assert.equal(r.status, 0, err)
    const parsed = parseMergeBatchResultV1(out)
    assert.ok(parsed.ok, out)
    assert.deepEqual(parsed.value.merged, ['agents/a', 'agents/late'])
    assert.match(
      err,
      /^SPECULATIVE gate=2 on=[0-9a-f]{40} tip=[0-9a-f]{40} branches=agents\/late$/m,
    )
    assert.match(err, /^SPECULATIVE_REUSE gate=2 on=[0-9a-f]{40} ok=true/m)
    assert.ok(env.tickets().every(e => e.state === 'landed'))
  })
})
