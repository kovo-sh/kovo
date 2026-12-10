import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const scripts = new URL('../scripts/', import.meta.url)

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-train-preflight-'))
  // Landings start the detached post-merge review child, which can still be writing under state/ at teardown.
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 50, retryDelay: 100 }))
  const repo = join(root, 'repo')
  const scratch = join(root, 'scratch')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(scratch)
  const env = {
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
  }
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
  const branch = (name: string, file: string, content: string) => {
    const blob = git(['hash-object', '-w', '--stdin'], content)
    git(['read-tree', base])
    git(['update-index', '--add', '--cacheinfo', ['100644', blob, file].join(',')])
    const tip = git(['commit-tree', git(['write-tree']), '-p', base, '-m', name])
    git(['update-ref', 'refs/heads/' + name, tip])
    git(['read-tree', base])
    return tip
  }
  const run = (script: string, args: string[], extra: NodeJS.ProcessEnv) =>
    spawnSync(process.execPath, [fileURLToPath(new URL(script, scripts)), ...args], {
      cwd: repo,
      env: { ...env, ...extra },
      encoding: 'utf8',
      timeout: 4500,
    })
  return { root, repo, scratch, env, git, write, base, branch, run }
}

test('merge-batch fans a red batch out solo, lands the passers on a rolling basis, then reviews the landed range (detached)', async t => {
  const fx = fixture(t)
  const lanes = ['01', '02', '03']
  for (const id of lanes) fx.branch('lane-' + id, 'src/lane-' + id + '.ts', 'export {}\n')
  const trace = fx.write('trace.jsonl', '')
  const gate = [
    'files=$(git diff --name-only "$KOVO_GATE_BASE_REF" "$KOVO_MERGE_BATCH_TIP") || exit',
    'lanes=$(sed -E "s|src/lane-([0-9]+).ts|\\1|" <<< "$files" | paste -sd,)',
    'pass=true; if [[ ",$lanes," == *,01,* ]]; then pass=false; fi',
    'printf \'{"stage":"gate","base":"%s","tip":"%s","lanes":"%s","pass":%s}\n\' \\',
    '  "$KOVO_GATE_BASE_REF" "$KOVO_MERGE_BATCH_TIP" "$lanes" "$pass" >> "$TRAIN_TRACE"',
    '"$pass"',
  ].join('\n')
  const review = [
    'printf \'{"stage":"review","base":"%s","tip":"%s"}\n\' \\',
    '  "$KOVO_REVIEW_BASE" "$KOVO_REVIEW_HEAD" >> "$TRAIN_TRACE"',
    'printf \'{"verdict":"BLOCK","findings":[{"severity":"P0","ruleId":"R1","file":"src/lane-02.ts","line":1,"proof":"p"}]}\n\'',
  ].join('\n')
  const run = fx.run(
    'merge-batch.mjs',
    [...lanes.map(id => 'lane-' + id), '--remote-gate', 'off', '--json'],
    {
      TRAIN_TRACE: trace,
      KOVO_MERGE_BATCH_GATE_CMD: gate,
      KOVO_OPUS_REVIEW_CMD: review,
      KOVO_NO_OPUS_REVIEW: '0',
      KOVO_GATE_CACHE_BYPASS: '1',
    },
  )
  assert.equal(run.status, 1, run.error?.message || run.stderr)
  const batch = JSON.parse(run.stdout)
  assert.deepEqual(batch.failed, ['lane-01'], JSON.stringify(batch.results))
  assert.deepEqual(
    batch.merged,
    lanes.slice(1).map(id => 'lane-' + id),
  )
  // batch + 3 solos; lane-03 is re-gated once more only when lane-02 landed while lane-03's solo was in flight.
  assert.ok([4, 5].includes(batch.gateCalls), String(batch.gateCalls))

  const events = readFileSync(trace, 'utf8')
    .trim()
    .split('\n')
    .map(line => JSON.parse(line))
  // Lanes are diffed against each gate's own base: rolling landings move it, so passers gate as their own lane.
  const groups = events.filter(event => event.stage === 'gate').map(event => event.lanes)
  assert.equal(groups[0], lanes.join(','), 'the red batch gate')
  assert.deepEqual([...new Set(groups.slice(1))].sort(), lanes)
  const passed = events.filter(event => event.stage === 'gate' && event.pass)
  assert.equal(passed.length, batch.gateCalls - 2, 'only the batch gate and lane-01 solo are red')
  assert.match(run.stderr, /^ROLLING_LAND group=\d+ passers=1 wait_ms=\d+$/m)
  assert.match(run.stderr, /^SOLO_FANOUT batch=3 nodes=2 passed=2 failed=1 wall_ms=\d+$/m)
  assert.equal(
    events.filter(event => event.stage === 'review').length,
    0,
    'no pre-merge review: the train never waits on Opus',
  )
  const head = fx.git(['rev-parse', 'main'])
  assert.equal(batch.postMergeReview.started, true, JSON.stringify(batch.postMergeReview))
  assert.equal(batch.postMergeReview.base, fx.base)
  assert.equal(batch.postMergeReview.head, head)
  // The detached child reviews pre-batch base..landed main exactly once and ledgers the P0 (blamed to lane-02).
  const ledgerFile = join(fx.root, 'state', 'post-merge-reviews.jsonl')
  const readLedger = () =>
    readFileSync(ledgerFile, 'utf8')
      .trim()
      .split('\n')
      .map(line => JSON.parse(line))
  for (let i = 0; i < 100 && !readLedger().some(r => r.kind !== 'review_started'); i++)
    await new Promise(r => setTimeout(r, 50))
  const ledger = readLedger()
  const finding = ledger.find(r => r.kind === 'finding')
  assert.ok(finding, JSON.stringify(ledger))
  assert.deepEqual(
    [finding.severity, finding.branch, finding.status, finding.proof],
    ['P0', 'lane-02', 'open', 'p'],
  )
  assert.ok(ledger.some(r => r.kind === 'review_done' && r.openP0 === 1))
  const reviews = readFileSync(trace, 'utf8')
    .trim()
    .split('\n')
    .map(line => JSON.parse(line))
    .filter(event => event.stage === 'review')
  assert.deepEqual(reviews, [{ stage: 'review', base: fx.base, tip: head }])
  const p0Log = readFileSync(join(fx.root, 'state', 'merge-logs', 'post-merge-p0.log'), 'utf8')
  assert.match(
    p0Log,
    new RegExp(`POST_MERGE_P0 id=${finding.id} branch=lane-02 file=src/lane-02.ts:1`),
  )
})

test('job-done tests a pulled-back branch before deferring it to the merge train', t => {
  const fx = fixture(t)
  const resultsDir = join(fx.root, 'results')
  mkdirSync(resultsDir)
  const jobs = Object.fromEntries(
    ['broken', 'clean'].map(stream => {
      const branch = 'agents/' + stream
      const assertion =
        stream === 'broken' ? "  throw new Error('remote touched test failed')\n" : ''
      fx.branch(
        branch,
        'tests/pulled back.test.ts',
        "import test from 'node:test'\n\ntest('pulled-back test', () => {\n" + assertion + '})\n',
      )
      return [
        stream,
        {
          stream,
          branch,
          mode: 'implement',
          baseSha: fx.base,
          localWorktree: join(fx.root, stream),
          autoMerge: true,
          deferMerge: true,
        },
      ]
    }),
  )
  const ctx = fx.write('ctx.json', JSON.stringify({ repoRoot: fx.repo, resultsDir, jobs }))
  const log = fx.write('job.log', '')
  for (const stream of Object.keys(jobs)) {
    const run = fx.run('kovo-dispatch.mjs', ['job-done', '--ctx', ctx], {
      JOB_NAME: stream,
      JOB_EXIT: '0',
      JOB_NODE: 'kovo-worker-1',
      JOB_LOG: log,
    })
    assert.equal(run.status, 0, run.error?.message || run.stderr)
    const row = JSON.parse(readFileSync(join(resultsDir, stream + '.json'), 'utf8'))
    if (stream === 'broken') {
      assert.match(run.stderr, /PRE_ENQUEUE_FAIL job=broken reason=fast-test/)
      assert.doesNotMatch(run.stderr, /MERGE_DEFERRED|MERGE_START/)
      assert.deepEqual([row.exit, row.detail, row.mergePending], [1, 'merge-failed', undefined])
      assert.match(row.merge.summary, /remote touched test failed/)
    } else {
      assert.match(run.stderr, /PRE_ENQUEUE_CHECK job=clean ok=1 elapsed_ms=\d+ tests=1/)
      assert.match(run.stderr, /MERGE_DEFERRED job=clean/)
      assert.deepEqual([row.exit, row.mergePending], [0, true])
    }
    assert.deepEqual(readdirSync(fx.scratch), [])
    assert.equal(fx.git(['worktree', 'list', '--porcelain']).match(/^worktree /gm)?.length, 1)
  }
})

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
    assert.equal(sol.serviceTier, 'ultrafast')
    assert.equal(sol.runBatchJob.remoteBundle, false)
    const { decision, lease } = ledger.place(sol.runBatchJob, { nodes: [workstation] })
    assert.equal(decision.action, 'place', JSON.stringify(decision))
    assert.deepEqual(
      [lease?.node, lease?.jobKind, lease?.cores, lease?.ramGb],
      ['local', 'codex-worker', 0.4, 2],
    )
  }
})
