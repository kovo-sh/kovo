/**
 * DEVBOX-OVERLOAD (Fleet Offload PR E): a compute-pool registry that parks `local` (`local.disabled: true`,
 * post-job-remote-offload `isLocalNodeDisabled`) never places a Codex or AgY job on the dispatcher host.
 *
 * - Codex (`placeCodexJob`): attested remote nodes only; none left -> CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE, never
 *   `{ kind: 'local' }` (the real kovo-dispatch CLI refuses before any spawn).
 * - AgY (`openAgyNodeStore` + `placeAgyJob`): the parked local record is invisible to placement, the spillover pick
 *   and the spillover ladder; every local fallback fails closed with AGY_LOCAL_DISABLED and a local session pin with
 *   AGY_PINNED_NODE_UNAVAILABLE.
 * Zero live LLM / ssh / network.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as reg from '../scripts/lib/agy-node-registry.mts'
import { loadPoolConfig } from '../scripts/lib/pool-registry.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const codex = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'dispatch-codex.mjs')).href
)) as Record<string, any>

const ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-local-disabled-')))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}

const PARKED = { name: 'local', disabled: true }
const poolEnv = (nodes: unknown[]) => ({ KOVO_COMPUTE_POOL: JSON.stringify(nodes) })
const placeCodex = (nodes: unknown[], pool = 'auto') =>
  codex.placeCodexJob('sol', {
    pool,
    registry: () => loadPoolConfig({ env: poolEnv(nodes), warn: () => {} }),
    env: poolEnv(nodes),
  })

describe('codex placement with local.disabled: true', () => {
  it('routes to the attested remote node, never local', () => {
    for (const pool of ['auto', 'remote']) {
      const p = placeCodex([PARKED, { name: 'kw-1', codexAttested: true }, 'kw-2'], pool)
      assert.equal(p.kind, 'remote', `pool=${pool}`)
      assert.deepEqual(p.nodes, ['kw-1'])
      assert.match(p.reason, /disabled in the compute pool/)
    }
  })

  it('zero attested remotes (or --pool local) fail closed with a typed refusal, never local', () => {
    const cases: [unknown[], string][] = [
      [[PARKED, 'kw-1', 'kw-2'], 'auto'],
      [[PARKED, { name: 'kw-1', codexAttested: false }], 'remote'],
      [['kw-1'], 'auto'], // no local entry parks local too
      [[PARKED, { name: 'kw-1', codexAttested: true }], 'local'],
      // an attested local entry that is parked still never runs codex
      [[{ name: 'local', disabled: true, codexAttested: true }, 'kw-1'], 'auto'],
    ]
    for (const [nodes, pool] of cases) {
      const p = placeCodex(nodes, pool)
      assert.equal(p.kind, 'refused', JSON.stringify(nodes))
      assert.equal(p.code, codex.CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE)
      assert.ok(p.reason.startsWith(`${codex.CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE}: `))
    }
  })

  it('the real kovo-dispatch CLI refuses before any spawn', async t => {
    const repo = fresh('repo')
    const git = (...args: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
    git('init', '-q', '-b', 'main')
    mkdirSync(join(repo, 'scripts'))
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    const brief = join(fresh('brief'), 'brief.md')
    writeFileSync(brief, 'Summarize the pool node uptime table.\n')
    const args = ['--stream', 'cx', '--prompt-file', brief, '--model', 'sol', '--mode', 'research']
    const r = await spawnAsync(
      t,
      process.execPath,
      [KOVO_DISPATCH, ...args, '--out', 'o.md', '--dry-run'],
      {
        cwd: repo,
        env: {
          ...process.env,
          KOVO_POOL_OFF: '',
          CI: '',
          KOVO_STATE_DIR: fresh('state'),
          ...poolEnv([PARKED, 'kw-1']),
        },
        signal: t.signal,
      },
    )
    assert.equal(r.status, 2, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /cx: CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE: /)
    assert.equal(r.stdout, '')
  })
})

describe('agy placement + spillover with local.disabled: true', () => {
  const record = (node: string, pct: number, online = true): reg.AgyNodeRecord => ({
    node,
    online,
    agyVersion: 'agy 1.4.2',
    signedIn: true,
    account: `acct-${node}`,
    accountMasked: null,
    geminiRemainingPct: pct,
    updatedAt: '2026-12-11T00:00:00.000Z',
  })
  const storeOf = (records: reg.AgyNodeRecord[], nodes: unknown[] = [PARKED, 'kw-1', 'kw-2']) => {
    const state = fresh('agy-state')
    writeFileSync(join(state, reg.AGY_NODES_FILE), JSON.stringify({ nodes: records }))
    const env = { KOVO_STATE_DIR: state, ...poolEnv(nodes) }
    return { store: reg.openAgyNodeStore({ env }), env }
  }
  const place = (store: reg.AgyNodeStore, o: { pool?: string; localPin?: string | null } = {}) =>
    reg.placeAgyJob({
      key: 'g-1',
      pool: o.pool ?? 'auto',
      localPin: o.localPin ?? null,
      store,
      moveSession: false,
      ErrorClass: Error,
    })

  it('the parked local record leaves placement, the spillover pick and the spillover ladder', () => {
    const records = [record('local', 99), record('kw-1', 40), record('kw-2', 30)]
    const { store } = storeOf(records)
    assert.equal(store.localDisabled(), true)
    assert.deepEqual(
      store.nodes().map(n => n.node),
      ['kw-1', 'kw-2'],
    )
    assert.deepEqual(reg.geminiSpilloverLadder(store.nodes(), 'kw-1'), ['kw-2'])
    assert.equal(reg.selectGeminiSpillover(store.nodes(), { minSumPct: 0 }).node, 'kw-1')
    const p = place(store)
    assert.equal(p.kind, 'remote')
    assert.deepEqual(p.kind === 'remote' && p.candidates.map(c => c.node), ['kw-1'])
    // Same snapshot with local enabled: the ladder still ends on local (control).
    const enabled = storeOf(records, ['local', 'kw-1', 'kw-2']).store
    assert.equal(enabled.localDisabled(), false)
    assert.deepEqual(reg.geminiSpilloverLadder(enabled.nodes(), 'kw-1'), ['kw-2', 'local'])
  })

  it('every local fallback fails closed with AGY_LOCAL_DISABLED', () => {
    const qualified = storeOf([record('local', 99), record('kw-1', 40)]).store
    const unqualified = storeOf([record('local', 99), record('kw-1', 40, false)]).store
    const empty = storeOf([record('local', 99)]).store
    const refusals: [reg.AgyNodeStore, { pool?: string; localPin?: string | null }][] = [
      [qualified, { pool: 'local' }],
      [qualified, { localPin: 'dirty resume worktree' }],
      [unqualified, {}],
      [empty, {}],
    ]
    for (const [store, o] of refusals)
      assert.throws(
        () => place(store, o),
        /^Error: AGY_LOCAL_DISABLED: g-1: .*never spawned locally/,
      )
  })

  it('a session pinned to local fails closed; --agy-move-session re-places it remotely', () => {
    const { store } = storeOf([record('local', 99), record('kw-1', 40)])
    store.writePin(
      { key: 'g-1', node: 'local', account: 'acct-local', pinnedAt: '2026-12-11T00:00:00.000Z' },
      { replace: false },
    )
    assert.throws(() => place(store), /AGY_PINNED_NODE_UNAVAILABLE: g-1: .*local is disabled/)
    const moved = reg.placeAgyJob({
      key: 'g-1',
      pool: 'auto',
      localPin: null,
      store,
      moveSession: true,
      ErrorClass: Error,
    })
    assert.equal(moved.kind, 'remote')
    assert.equal(moved.movedFrom, 'local')
  })
})
