import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { withReviewHostUnit } from './helpers/review-host-unit.ts'

const scripts = new URL('../scripts/', import.meta.url)

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-train-preflight-'))
  // Landings start the detached post-merge review child, which can still be writing under state/ at teardown.
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 50, retryDelay: 100 }))
  const repo = join(root, 'repo')
  const scratch = join(root, 'scratch')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(scratch)
  const env = withReviewHostUnit(t, {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'train-fixture',
    GIT_AUTHOR_EMAIL: 'train@localhost',
    GIT_COMMITTER_NAME: 'train-fixture',
    GIT_COMMITTER_EMAIL: 'train@localhost',
    KOVO_TMPDIR: scratch,
    KOVO_TSC_CACHE_DIR: join(root, 'tsc-cache'),
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_MERGE_NO_PUSH: '1',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
  })
  const git = (args: string[], input?: string) =>
    execFileSync('git', args, { cwd: repo, env, input, encoding: 'utf8' }).trim()
  const write = (path: string, body: string) => {
    const dest = join(root, path)
    writeFileSync(dest, body)
    return dest
  }
  git(['init', '-q', '-b', 'main'])
  write(
    'repo/scripts/kernel-manifest.json',
    readFileSync(new URL('kernel-manifest.json', scripts), 'utf8'),
  )
  git(['add', 'scripts/kernel-manifest.json'])
  const base = git(['commit-tree', git(['write-tree']), '-m', 'base'])
  git(['update-ref', 'refs/heads/main', base])
  return { root, repo, scratch, env, git, write, base }
}

test('dispatcher and lease scheduler admit twelve local Sol lanes alongside remote Opus', async t => {
  const fx = fixture(t)
  const load = (name: string) => import(new URL(name, scripts).href)
  const dispatch = await load('kovo-dispatch.mjs')
  const { createInflightLedger } = await load('lib/run-batch-leases.mjs')
  const { createMemoryLeaseStore } = await load('lib/pool-leases.mjs')
  const ctx = dispatch.resolveRepoContext(fx.repo)
  const plan = (model: string, stream: string) =>
    dispatch.buildJobPlan({ stream, model, mode: 'implement' }, ctx, {
      prompt: 'Update a test fixture.',
      pool: 'auto',
    })
  const workstation = {
    name: 'local',
    local: true,
    interactive: true,
    online: true,
    hasClaude: true,
    nproc: 32,
    memTotalKb: 92 * 1024 ** 2,
    memAvailKb: 82 * 1024 ** 2,
    load1: 10,
  }
  const remote = {
    ...workstation,
    name: 'kovo-worker-1',
    local: false,
    interactive: false,
  }
  const ledger = createInflightLedger({ store: createMemoryLeaseStore(), now: () => 1000 })
  t.after(() => ledger.entries().forEach((job: unknown) => ledger.remove(job)))
  const opus = plan('opus', 'opus')
  const remoteLease = ledger.place(opus.runBatchJob, { nodes: [workstation, remote] }).lease
  assert.equal(remoteLease?.node, remote.name)
  assert.equal(remoteLease?.jobKind, 'coding-worker')
  for (let i = 0; i < 12; i++) {
    const sol = plan('sol', 'sol-' + i)
    assert.equal(sol.serviceTier, null, 'sol runs on the standard (non-fast) tier by default')
    assert.equal(sol.runBatchJob.remoteBundle, false)
    const { decision, lease } = ledger.place(sol.runBatchJob, { nodes: [workstation] })
    assert.equal(decision.action, 'place', JSON.stringify(decision))
    assert.deepEqual(
      [lease?.node, lease?.jobKind, lease?.cores, lease?.ramGb],
      ['local', 'codex-worker', 0.4, 2],
    )
  }
})
