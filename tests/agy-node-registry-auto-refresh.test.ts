/**
 * agy-node-registry auto refresh + shared-account quota groups: a stale agy-nodes.json (> 45 min) is re-probed once
 * under a single-flight lock and a 15 min cooldown (a fresh one costs zero `agy models` probes), a failed / timed-out
 * refresh keeps the cached registry, and nodes signed into one Google account (same masked email on two hosts) are
 * ONE quota group: never double-counted, never preferred over a higher-quota independent account. The CLI runs end to
 * end over an ssh PATH shim. Zero live ssh / network / LLM.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as reg from '../scripts/lib/agy-node-registry.mts'
import * as auto from '../scripts/lib/agy-node-registry-auto-refresh.mts'
import type { ExecCmd } from '../scripts/lib/pool-remote-run.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'lib', 'agy-node-registry-auto-refresh.mts')
const NOW = new Date('2026-12-16T12:00:00.000Z')
const minutesAgo = (m: number) => new Date(NOW.getTime() - m * 60_000).toISOString()

const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-agy-auto-')))
  roots.push(d)
  return d
}

const record = (o: Partial<reg.AgyNodeRecord> & { node: string }): reg.AgyNodeRecord => ({
  online: true,
  agyVersion: 'agy 1.5.30',
  signedIn: true,
  account: reg.defaultAgyAccount(o.node),
  accountMasked: null,
  geminiRemainingPct: null,
  updatedAt: NOW.toISOString(),
  ...o,
})

function stateWithRegistry(updatedAt: string | null) {
  const state = tmp()
  const doc = {
    ...(updatedAt ? { updatedAt } : {}),
    nodes: [record({ node: 'kw-1', geminiRemainingPct: 12 })],
  }
  writeFileSync(join(state, reg.AGY_NODES_FILE), `${JSON.stringify(doc)}\n`)
  const env = { KOVO_STATE_DIR: state, KOVO_COMPUTE_POOL: 'kw-1,kw-2', PATH: '/usr/bin:/bin' }
  return { state, env, registry: () => readFileSync(join(state, reg.AGY_NODES_FILE), 'utf8') }
}

/** Counting execCmd: every node probe script runs `agy models` once; `mode` decides how the ssh hop ends. */
function probes(mode: 'offline' | 'reject' | 'hang' = 'offline') {
  const calls: string[] = []
  const execCmd: ExecCmd = (_cmd, args) => {
    if (args.some(a => a.includes('available models'))) calls.push(String(args.at(-2)))
    if (mode === 'reject') return Promise.reject(new Error('ssh exploded'))
    if (mode === 'hang') return new Promise(() => {})
    return Promise.resolve({ code: 255, stdout: '', stderr: 'unreachable' })
  }
  return { calls, execCmd }
}

const deps = (env: Record<string, string>, execCmd: ExecCmd, now = NOW, timeoutMs = 5_000) => ({
  env,
  now: () => now,
  execCmd,
  timeoutMs,
})

describe('auto refresh of a stale agy-nodes.json', () => {
  it('a fresh registry (< 45 min) is used as is: zero agy models probes', async () => {
    const { env } = stateWithRegistry(minutesAgo(44))
    const p = probes()
    const out = await auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd))
    assert.equal(out.status, 'fresh')
    assert.deepEqual(p.calls, [])
    assert.equal(auto.agyAutoRefreshLine(out), null, 'quiet: nothing logged')
  })

  it('a stale registry (> 45 min) triggers exactly one single-flight refresh, then reads fresh', async () => {
    const { env, state, registry } = stateWithRegistry(minutesAgo(3 * 24 * 60))
    const p = probes()
    const [a, b] = await Promise.all([
      auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd)),
      auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd)),
    ])
    assert.deepEqual([a.status, b.status].sort(), ['in-flight', 'refreshed'])
    assert.deepEqual(p.calls.sort(), ['kw-1', 'kw-2'], 'one probe per pool node, once')
    assert.equal(JSON.parse(registry()).updatedAt, NOW.toISOString())
    assert.ok(!existsSync(join(state, auto.AGY_REFRESH_LOCK_FILE)), 'lock released')
    const again = await auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd))
    assert.equal(again.status, 'fresh')
    assert.equal(p.calls.length, 2)
    assert.match(
      auto.agyAutoRefreshLine(a.status === 'refreshed' ? a : b) ?? '',
      /status=refreshed age_min=4320 nodes=2/,
    )
  })

  it('without a top-level updatedAt the file mtime decides staleness', async () => {
    const { env, state } = stateWithRegistry(null)
    const p = probes()
    assert.equal(
      (await auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd, new Date()))).status,
      'fresh',
    )
    const old = new Date(Date.now() - 46 * 60_000)
    utimesSync(join(state, reg.AGY_NODES_FILE), old, old)
    assert.equal(
      (await auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd, new Date()))).status,
      'refreshed',
    )
    assert.equal(p.calls.length, 2)
  })

  it('a missing registry is never auto-created', async () => {
    const state = tmp()
    const p = probes()
    const out = await auto.autoRefreshStaleAgyNodes(deps({ KOVO_STATE_DIR: state }, p.execCmd))
    assert.equal(out.status, 'no-registry')
    assert.deepEqual(p.calls, [])
    assert.ok(!existsSync(join(state, reg.AGY_NODES_FILE)))
  })

  for (const mode of ['reject', 'hang'] as const) {
    it(`a ${mode === 'reject' ? 'failed' : 'timed-out'} refresh falls back to the cached registry, then cools down`, async () => {
      const { env, registry } = stateWithRegistry(minutesAgo(60))
      const before = registry()
      const p = probes(mode)
      const out = await auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd, NOW, 50))
      assert.equal(out.status, 'failed')
      assert.match(
        out.status === 'failed' ? out.error : '',
        mode === 'reject' ? /ssh exploded/ : /timed out after 50ms/,
      )
      assert.equal(registry(), before, 'cached agy-nodes.json untouched')
      assert.match(auto.agyAutoRefreshLine(out) ?? '', /status=failed age_min=60 fallback=cached/)
      const store = reg.openAgyNodeStore({ env })
      assert.equal(store.nodes()[0]?.geminiRemainingPct, 12, 'placement still reads the cache')
      // 14 min later: still inside the 15 min cooldown -> no new probe storm.
      const n = p.calls.length
      const soon = await auto.autoRefreshStaleAgyNodes(
        deps(env, p.execCmd, new Date(NOW.getTime() + 14 * 60_000), 50),
      )
      assert.equal(soon.status, 'cooldown')
      assert.equal(p.calls.length, n)
      const later = await auto.autoRefreshStaleAgyNodes(
        deps(env, probes().execCmd, new Date(NOW.getTime() + 16 * 60_000)),
      )
      assert.equal(later.status, 'refreshed', 'after the cooldown a new attempt runs')
    })
  }

  it('a live lock means in-flight (cache); a crashed holder lock is reclaimed', async () => {
    const { env, state } = stateWithRegistry(minutesAgo(60))
    const lock = join(state, auto.AGY_REFRESH_LOCK_FILE)
    writeFileSync(lock, JSON.stringify({ pid: 1, at: minutesAgo(0.05) }))
    const p = probes()
    assert.equal((await auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd))).status, 'in-flight')
    assert.deepEqual(p.calls, [])
    writeFileSync(lock, JSON.stringify({ pid: 1, at: minutesAgo(30) }))
    assert.equal((await auto.autoRefreshStaleAgyNodes(deps(env, p.execCmd))).status, 'refreshed')
    assert.ok(!existsSync(lock))
  })

  it('KOVO_AGY_REGISTRY_STALE_MS overrides the 45 min default but never undercuts the 15 min cooldown', () => {
    assert.equal(auto.agyRegistryStaleAfterMs({}), 45 * 60_000)
    assert.equal(
      auto.agyRegistryStaleAfterMs({ [auto.AGY_REGISTRY_STALE_ENV]: String(90 * 60_000) }),
      90 * 60_000,
    )
    assert.equal(
      auto.agyRegistryStaleAfterMs({ [auto.AGY_REGISTRY_STALE_ENV]: '60000' }),
      15 * 60_000,
    )
    assert.equal(
      auto.agyRegistryStaleAfterMs({ [auto.AGY_REGISTRY_STALE_ENV]: 'soon' }),
      45 * 60_000,
    )
  })

  it('the dispatch hook skips non-agy dispatches and hermetic test runners', async () => {
    const { env } = stateWithRegistry(minutesAgo(60))
    const lines: string[] = []
    const say = (l: string) => lines.push(l)
    assert.equal(await auto.refreshStaleAgyNodesForDispatch({ env, placesAgy: false, say }), null)
    const { KOVO_STATE_DIR: _drop, ...noState } = env
    assert.equal(
      await auto.refreshStaleAgyNodesForDispatch({
        env: { ...noState, NODE_TEST_CONTEXT: 'child' },
        placesAgy: true,
        say,
      }),
      null,
    )
    assert.deepEqual(lines, [])
  })
})

describe('shared-account quota groups', () => {
  const MASK = 'so***@example.com'
  // kovo-worker-0 + kovo-devbox share one Google account; kovo-worker-1 is independent.
  const fleet = (w0: number, devbox: number, w1: number) => [
    record({ node: 'kovo-worker-0', accountMasked: MASK, geminiRemainingPct: w0 }),
    record({ node: 'kovo-devbox', accountMasked: MASK, geminiRemainingPct: devbox }),
    record({ node: 'kovo-worker-1', accountMasked: 'pi***@example.org', geminiRemainingPct: w1 }),
  ]
  const store = (nodes: reg.AgyNodeRecord[]): reg.AgyNodeStore => ({
    nodes: () => nodes,
    remotePoolNodes: () => nodes.map(n => n.node).filter(n => n !== reg.LOCAL_NODE),
    localDisabled: () => false,
    pin: () => null,
    pins: () => [],
    writePin: p => p,
    removePin: () => false,
  })
  const place = (nodes: reg.AgyNodeRecord[]) =>
    reg.placeAgyJob({
      key: 's',
      pool: 'auto',
      localPin: null,
      store: store(nodes),
      moveSession: false,
      ErrorClass: Error,
    })

  it('same masked account on two hosts = one group with the same-instant minimum as shared quota', () => {
    const q = reg.accountQuota(fleet(94, 30, 12))
    assert.deepEqual([...q].sort(), [
      ['acct-kovo-devbox', 30],
      ['acct-kovo-worker-0', 30],
      ['acct-kovo-worker-1', 12],
    ])
    const s = reg.selectGeminiSpillover(fleet(94, 30, 12), { minSumPct: 50, now: NOW.getTime() })
    assert.equal(s.accounts, 2, 'two upstream quota pools, not three')
    assert.equal(s.sumPct, 42, 'the shared pool counts once')
    assert.equal(s.useGemini, false)
  })

  it('the freshest reading of a group wins over an older sibling snapshot', () => {
    const nodes = fleet(94, 30, 12).map(r =>
      r.node === 'kovo-devbox' ? { ...r, updatedAt: minutesAgo(60) } : r,
    )
    assert.equal(reg.accountQuota(nodes).get('acct-kovo-devbox'), 94)
  })

  it('a higher-quota independent group wins over a saturated shared pair', () => {
    const p = place(fleet(94, 30, 70))
    assert.deepEqual(p.kind === 'remote' && [p.candidates.map(c => c.node), p.quotaPct], [
      ['kovo-worker-1'],
      70,
    ])
    const s = reg.selectGeminiSpillover(fleet(94, 30, 70), { now: NOW.getTime() })
    assert.equal(s.node, 'kovo-worker-1')
    assert.equal(s.sumPct, 100)
  })

  it('the highest-quota distinct group places cleanly; its hosts tie for the live-headroom break', () => {
    const p = place(fleet(94, 94, 12))
    assert.deepEqual(p.kind === 'remote' && [p.candidates.map(c => c.node), p.quotaPct], [
      ['kovo-devbox', 'kovo-worker-0'],
      94,
    ])
  })

  it('the spillover ladder tries independent groups before a sibling of the exhausted node', () => {
    const nodes = [
      ...fleet(60, 60, 50),
      record({ node: reg.LOCAL_NODE, accountMasked: MASK, geminiRemainingPct: 60 }),
    ]
    assert.deepEqual(reg.geminiSpilloverLadder(nodes, 'kovo-worker-0', NOW.getTime()), [
      'kovo-worker-1',
      'kovo-devbox',
      reg.LOCAL_NODE,
    ])
    const best = reg.selectGeminiSpillover(nodes, { now: NOW.getTime() })
    assert.notEqual(best.node, reg.LOCAL_NODE, 'a headless remote outranks local inside one group')
  })
})

describe('auto-refresh CLI (real process over an ssh PATH shim)', () => {
  it('refreshes a 3-day-stale registry once, then reports fresh without probing', () => {
    const root = tmp()
    const nodes = join(root, 'nodes')
    const state = join(root, 'state')
    mkdirSync(state, { recursive: true })
    for (const n of ['kw-1', 'kw-2']) mkdirSync(join(nodes, n), { recursive: true })
    const ssh = join(root, 'ssh-shim')
    writeFileSync(
      ssh,
      `#!/usr/bin/env bash
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift; echo "$1" >> "$NODES/ssh.log"; exit 255
`,
    )
    chmodSync(ssh, 0o755)
    const stale = new Date(Date.now() - 3 * 24 * 3600_000).toISOString()
    writeFileSync(
      join(state, reg.AGY_NODES_FILE),
      JSON.stringify({ updatedAt: stale, nodes: [record({ node: 'kw-1' })] }),
    )
    const env = {
      PATH: '/usr/bin:/bin',
      HOME: root,
      NODES: nodes,
      KOVO_SSH_BIN: ssh,
      KOVO_STATE_DIR: state,
      KOVO_COMPUTE_POOL: 'kw-1,kw-2',
    }
    const run = () =>
      spawnSync(process.execPath, [CLI, '--json'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env,
        timeout: 15_000,
      })
    const first = run()
    assert.equal(first.status, 0, first.stderr)
    assert.equal(JSON.parse(first.stdout).status, 'refreshed')
    assert.match(first.stderr, /AGY_REGISTRY_AUTO_REFRESH status=refreshed/)
    assert.deepEqual(readFileSync(join(nodes, 'ssh.log'), 'utf8').trim().split('\n').sort(), [
      'kw-1',
      'kw-2',
    ])
    const second = run()
    assert.equal(JSON.parse(second.stdout).status, 'fresh')
    assert.equal(second.stderr, '', 'a fresh registry is quiet')
    assert.equal(
      readFileSync(join(nodes, 'ssh.log'), 'utf8').trim().split('\n').length,
      2,
      'no second probe',
    )
  })
})
