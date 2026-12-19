/**
 * kovo-dispatch agy job start through the real CLI (power-cut G3, post-merge P0 pmr-c54a011c8c91): spawns
 * scripts/kovo-dispatch.mjs end to end in a hermetic host (temp HOME / KOVO_STATE_DIR, fixture git repo). The cached
 * agy registry still says remote node `w0` is online and signed in, but the live pool probe at job start
 * (KOVO_POOL_PROBE_FIXTURE, the scheduler's fixed probe source) finds it offline. The registry refresh probes
 * through an `ssh` shim (KOVO_SSH_BIN) that always fails, like a dead host. The pool has no `local` node, so no
 * case can fall back to a local agy worker. No worker, Docker, or real ssh is ever reached.
 *
 *  - Unpinned: executePlan maps startAgyBatch `nodes-offline` to infra exit 75. executeDispatch's
 *    retryAgyNodeLostRows re-plans once with --agy-move-session against the refreshed registry. Nothing qualifies
 *    there, so the retry is refused and the run settles exit 75 (never a second retry, never a local spawn).
 *  - Pinned to the offline node (negative control): AGY_PINNED_NODE_UNAVAILABLE, a plain failure (exit 1). It is
 *    never re-placed silently, and no session pin moves.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const STREAM = 'feat-agy-lost'

function agyHost(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kd-agy-lost-')))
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
  const ssh = join(root, 'bin', 'ssh')
  mkdirSync(dirname(ssh))
  writeFileSync(ssh, '#!/bin/sh\nexit 255\n') // a dead host: every BatchMode ssh fails
  chmodSync(ssh, 0o755)
  const env = hermeticHostEnv(join(root, 'host'), {
    CI: '',
    KOVO_SSH_BIN: ssh,
    KOVO_POOL_PROBE_FIXTURE: JSON.stringify({ w0: null }), // live probe at job start: w0 offline
  })
  const state = env.KOVO_STATE_DIR
  const now = new Date().toISOString()
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify([{ name: 'w0', host: 'w0' }]))
  writeFileSync(join(state, 'housekeeping.last-run'), `${now}\n`) // not due: no detached child
  const w0 = { node: 'w0', online: true, agyVersion: '1.0.0', signedIn: true, account: 'acct-w0' }
  const cached = { ...w0, accountMasked: null, geminiRemainingPct: 80, updatedAt: now }
  writeFileSync(
    join(state, 'agy-nodes.json'),
    JSON.stringify({ updatedAt: now, nodes: [cached] }), // fresh: no stale refresh at plan time
  )
  const dispatch = () =>
    spawnAsync(
      t,
      process.execPath,
      [DISPATCH, '--stream', STREAM, '--prompt-file', join(root, 'brief.md')].concat([
        '--model',
        'neon',
        '--mode',
        'review',
      ]),
      { cwd: repo, env, signal: t.signal },
    )
  const registry = () =>
    JSON.parse(readFileSync(join(state, 'agy-nodes.json'), 'utf8')).nodes as Array<{
      node: string
      online: boolean
    }>
  const pinsDir = join(state, 'agy-session-pins')
  const pin = (node: string) => {
    mkdirSync(pinsDir, { recursive: true })
    const doc = { key: STREAM, node, account: `acct-${node}`, pinnedAt: now }
    writeFileSync(join(pinsDir, `${STREAM}.json`), JSON.stringify(doc))
  }
  const pins = () => readdirSync(pinsDir, { withFileTypes: false })
  return { dispatch, registry, pin, pins }
}

const count = (text: string, re: RegExp) => text.split('\n').filter(l => re.test(l)).length

describe(
  'kovo-dispatch.mjs real process: agy job start with every placed node offline',
  {
    concurrency: true,
  },
  () => {
    test('unpinned: exit 75 at job start, registry refreshed, one move-session re-placement, refused', async t => {
      const h = agyHost(t)
      const r = await h.dispatch()
      const out = `${r.stdout}\n${r.stderr}`
      assert.equal(r.status, 75, out)
      assert.match(
        r.stderr,
        /AGY_REMOTE job=feat-agy-lost model=neon requested_pool=auto nodes=w0\(acct-w0\)/,
      )
      assert.match(
        r.stderr,
        /AGY_NODE_OFFLINE job=feat-agy-lost nodes=w0 pinned=false refresh=immediate/,
      )
      assert.match(
        r.stderr,
        /AGY_REGISTRY_AUTO_REFRESH status=refreshed trigger=offline .*offline_nodes=w0/,
      )
      assert.match(
        r.stderr,
        /AGY_SESSION_START_FAILED AGY_NODES_OFFLINE: feat-agy-lost: every placed agy node/,
      )
      assert.equal(
        count(r.stderr, /AGY_NODE_LOST_RETRY job=feat-agy-lost from_node=- exit=75 \(1\/1\)/),
        1,
        out,
      )
      // The re-plan reads the refreshed registry (w0 now offline) and the pool parks local: refused, never spawned.
      assert.match(
        r.stderr,
        /AGY_NODE_LOST_RETRY_SKIPPED job=feat-agy-lost reason="AGY_LOCAL_DISABLED/,
      )
      assert.doesNotMatch(
        r.stderr,
        /AGY_NODE_LOST_RETRY_DONE|AGY_SESSION_PIN|AGY_REMOTE_FALLBACK_LOCAL job=/,
      )
      assert.match(r.stdout, /feat-agy-lost \| review \| neon \| - \| 75 \| agy-session-start/)
      assert.deepEqual(
        h.registry().map(n => [n.node, n.online]),
        [['w0', false]],
        'the offline trigger rewrote the cached registry from the live (failed) probe',
      )
    })

    test('pinned to the offline node: AGY_PINNED_NODE_UNAVAILABLE, exit 1, never re-placed', async t => {
      const h = agyHost(t)
      h.pin('w0')
      const r = await h.dispatch()
      const out = `${r.stdout}\n${r.stderr}`
      assert.equal(r.status, 1, out)
      assert.match(r.stderr, /AGY_PINNED_REMOTE job=feat-agy-lost/)
      assert.match(
        r.stderr,
        /AGY_NODE_OFFLINE job=feat-agy-lost nodes=w0 pinned=true refresh=immediate/,
      )
      assert.match(
        r.stderr,
        /AGY_SESSION_START_FAILED AGY_PINNED_NODE_UNAVAILABLE: feat-agy-lost: agy session pinned/,
      )
      assert.doesNotMatch(r.stderr, /AGY_NODE_LOST_RETRY/, 'a pinned failure is not an infra exit')
      assert.match(r.stdout, /feat-agy-lost \| review \| neon \| - \| 1 \| agy-session-start/)
      assert.deepEqual(h.pins(), [`${STREAM}.json`], 'the pin never moves')
    })
  },
)
