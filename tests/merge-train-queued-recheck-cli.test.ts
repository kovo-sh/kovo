/**
 * pmr-f9a22a381fdc: the real `merge-train-queued-recheck.mts` CLI, spawned end to end (`main()` -> `recheckQueue` ->
 * `recheckUnverifiedTickets` -> the real `runPlacedPreEnqueueCheck`), over a real git repo and a temp queue. No pool,
 * no network: each ticket's head is already contained in main, so the static batch never runs and the placed
 * pre-enqueue check settles on the head's own (empty) diff before any placement.
 *   - the queued `unverified` ticket is re-checked: one `PRE_ENQUEUE_RECHECK start` + `still_unverified` line, its
 *     fact back to `unverified` (never left `recheck_pending`), `unverified_rechecked=1` in the tally line, exit 0;
 *   - the EMERGENCY critical `unverified` ticket is never re-checked (pmr-44b737736710): its fact stays `unverified`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'

const q = await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)
const CLI = fileURLToPath(new URL('../scripts/lib/merge-train-queued-recheck.mts', import.meta.url))

type Entry = {
  branch: string
  preEnqueue?: { kind: string; diagnostic?: string }
  priority?: string
  laneAdmission?: unknown
}

test('the real queued-recheck CLI re-checks an unverified ticket and skips an emergency one', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-queued-recheck-cli-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  const file = join(state, 'merge-train-queue.json')
  const heads = new Map<string, string>()
  for (const branch of ['agents/unverified', 'agents/emergency']) {
    git('commit', '-q', '--allow-empty', '-m', branch)
    const head = git('rev-parse', 'HEAD')
    heads.set(branch, head)
    git('branch', branch, head)
    q.enqueueBranch({ branch, sha: head, nonKernel: true }, { file, env })
  }
  git('commit', '-q', '--allow-empty', '-m', 'main moved')
  q.withQueue(file, (d: { entries: Entry[] }) => {
    const e = d.entries.find(x => x.branch === 'agents/emergency')!
    for (const x of d.entries)
      // the head's latest check reached no verdict (no free host)
      x.preEnqueue = {
        kind: 'unverified',
        diagnostic: 'setup pre-enqueue unplaced: local_disabled',
      }
    e.priority = 'critical'
    e.laneAdmission = { kind: 'critical', via: { kind: 'main_red' } }
  })
  const factOf = (branch: string) =>
    (q.readQueue(file).entries as Entry[]).find(e => e.branch === branch)?.preEnqueue?.kind
  assert.deepEqual(
    [factOf('agents/unverified'), factOf('agents/emergency')],
    ['unverified', 'unverified'],
  )

  const r = spawnSync(
    process.execPath,
    [CLI, '--repo', repo, '--base', 'refs/heads/main', '--queue', file],
    { cwd: repo, env, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  const sha12 = heads.get('agents/unverified')!.slice(0, 12)
  assert.match(
    r.stdout,
    new RegExp(`^PRE_ENQUEUE_RECHECK start branch=agents/unverified sha=${sha12} `, 'm'),
  )
  assert.match(
    r.stdout,
    new RegExp(`^PRE_ENQUEUE_RECHECK still_unverified branch=agents/unverified sha=${sha12}$`, 'm'),
  )
  assert.doesNotMatch(r.stdout, /PRE_ENQUEUE_RECHECK \S+ branch=agents\/emergency /)
  assert.match(r.stdout, /^queued-recheck: base=\S+ queued=2 .* unverified_rechecked=1 /m)
  assert.deepEqual(
    [factOf('agents/unverified'), factOf('agents/emergency')],
    ['unverified', 'unverified'],
  )
})
