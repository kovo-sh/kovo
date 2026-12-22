/**
 * infra-c073c781d6: a dispatch (or DAG node) whose queue wait fails closed with exit 75 never spawns a worker, so it
 * used to leave no owner and no ledger row. Real-process cases spawn scripts/kovo-dispatch.mjs end to end in a
 * hermetic host (a never-landing `--after-branch`, `--queue-max-wait-sec 0`) and read the dispatch-rejection ledger
 * `merge-queue-daemon.mjs --status` reports under silent_failures; in-process cases pin the waiter wrapper.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  QUEUE_WAIT_TIMEOUT_REASON,
  ledgerNodeWaitFailures,
  type WaitingHost,
} from '../scripts/lib/kovo-dispatch-queue-timeout-ledger.mts'
import {
  readDispatchRejections,
  silentFailureLines,
} from '../scripts/lib/merge-queue-silent-failures.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')

function realHost(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kdq-ledger-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo })
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Map the module graph and report the seams.\n')
  const gate = join(root, 'gate')
  const env = { ...hermeticHostEnv(join(root, 'host'), { CI: '' }), KOVO_GATE_STATE_DIR: gate }
  const ledger = () => {
    const file = join(gate, 'dispatch-rejections.jsonl')
    if (!existsSync(file)) return []
    return readFileSync(file, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as Record<string, unknown>)
  }
  return { root, repo, env, gate, ledger }
}

const run = (t: TestContext, h: ReturnType<typeof realHost>, args: string[]) =>
  spawnAsync(
    t,
    process.execPath,
    [DISPATCH, ...args, '--pool', 'local', '--queue-max-wait-sec', '0'],
    {
      cwd: h.repo,
      env: h.env,
      signal: t.signal,
    },
  )

describe(
  'kovo-dispatch.mjs exit 75 queue waits are ledgered (real process)',
  { concurrency: true },
  () => {
    test('a dispatch-wide --after-branch park that fails closed appends a queue_wait_timeout row', async t => {
      const h = realHost(t)
      const brief = join(h.root, 'brief.md')
      const r = await run(t, h, [
        '--stream',
        'feat-q',
        '--prompt-file',
        brief,
        '--after-branch',
        'agents/never-lands',
      ])
      assert.equal(r.status, 75, `${r.stdout}\n${r.stderr}`)
      const rows = h.ledger()
      assert.deepEqual(
        rows.map(x => [x.stream, x.reason]),
        [['feat-q', QUEUE_WAIT_TIMEOUT_REASON]],
      )
      assert.match(
        String(rows[0]!.message),
        /dispatch-queue-wait exit=75 after_branches=agents\/never-lands/,
      )
      assert.ok(!existsSync(join(h.root, 'worktrees', 'feat-q')), 'no worker worktree')
      const lines = silentFailureLines({
        ...{
          unownedFailed: [],
          unpushedMain: [],
          postMergeReviewGaps: [],
          postMergeLedgerMalformed: 0,
        },
        ...{
          postMergeReviewBlind: null,
          postMergeReplayStopped: [],
          strayConsumers: [],
          jobDoneHookFailures: [],
        },
        ...{
          jobDoneHookFailuresMalformed: 0,
          silentFailureCount: 1,
          dispatchRejectionsMalformed: 0,
        },
        dispatchRejections: readDispatchRejections(h.gate, Date.now()).list,
      })
      assert.match(
        lines.join('\n'),
        /SILENT dispatch_rejections\(24h\): 1 — feat-q:queue_wait_timeout@/,
      )
    })

    test('a DAG node whose afterBranches wait fails closed appends a row naming its stream and node', async t => {
      const h = realHost(t)
      writeFileSync(join(h.root, 'n.md'), '# Task n\n\nAdd a small helper and one focused test.\n')
      const jobs = [
        { id: 'n', stream: 'dag-q-n', promptFile: 'n.md', afterBranches: ['agents/never-lands'] },
      ]
      const dag = join(h.root, 'dag.json')
      writeFileSync(dag, JSON.stringify(jobs))
      const r = await run(t, h, ['--dag', dag])
      assert.equal(r.status, 75, `${r.stdout}\n${r.stderr}`)
      const rows = h.ledger()
      assert.deepEqual(
        rows.map(x => [x.stream, x.reason]),
        [['dag-q-n', QUEUE_WAIT_TIMEOUT_REASON]],
      )
      assert.match(String(rows[0]!.message), /^queue-wait node=n reason=\S+ waited=\d+s pending=/)
    })

    test('a jobless (cmd) DAG node whose afterBranches wait fails closed names its node id, not []', async t => {
      const h = realHost(t)
      const jobs = [{ id: 'gate-c', cmd: 'true', afterBranches: ['agents/never-lands'] }]
      const dag = join(h.root, 'dag.json')
      writeFileSync(dag, JSON.stringify(jobs))
      const r = await run(t, h, ['--dag', dag])
      assert.equal(r.status, 75, `${r.stdout}\n${r.stderr}`)
      const rows = h.ledger()
      assert.deepEqual(
        rows.map(x => [x.stream, x.reason]),
        [['gate-c', QUEUE_WAIT_TIMEOUT_REASON]],
      )
      assert.match(String(rows[0]!.message), /^queue-wait node=gate-c reason=/)
    })
  },
)

describe('ledgerNodeWaitFailures', () => {
  test('records failed non-aborted waits only and returns every result unchanged', async () => {
    const seen: [readonly { stream: string; promptFile?: string }[], string][] = []
    type R = { ok: true } | { ok: false; reason: string; waitedSec: number; pending: string }
    const results: R[] = [
      { ok: true },
      { ok: false, reason: 'aborted', waitedSec: 1, pending: 'x' },
      { ok: false, reason: 'timeout', waitedSec: 7200, pending: 'branch:agents/up' },
    ]
    let i = 0
    const host: WaitingHost<R, R, { id: string }> = {
      queueWait: async () => results[i++]!,
      exclusiveWait: async () =>
        ({ ok: false, reason: 'timeout', waitedSec: 5, pending: 'lease' }) as R,
    }
    const dag: { id: string; job?: { stream: string; promptFile?: string } }[] = [
      { id: 'a', job: { stream: 's-a' } },
      { id: 'cmd' },
    ]
    ledgerNodeWaitFailures(host, dag, (jobs, message) => seen.push([jobs, message]))
    // An --append node joins the live dag after the waiters were wrapped; its job is never in the argv jobs.
    dag.push({ id: 'late', job: { stream: 's-late', promptFile: 'late.md' } })
    const signal = new AbortController().signal
    for (let k = 0; k < 3; k += 1)
      assert.deepEqual(await host.queueWait(['agents/up'], { id: 'a', signal }), results[k])
    await host.exclusiveWait({ id: 'cmd' }, signal)
    await host.exclusiveWait({ id: 'late' }, signal)
    assert.deepEqual(seen, [
      [
        [{ stream: 's-a' }],
        'queue-wait node=a reason=timeout waited=7200s pending=branch:agents/up',
      ],
      [[{ stream: 'cmd' }], 'exclusive-wait node=cmd reason=timeout waited=5s pending=lease'],
      [
        [{ stream: 's-late', promptFile: 'late.md' }],
        'exclusive-wait node=late reason=timeout waited=5s pending=lease',
      ],
    ])
  })
})
