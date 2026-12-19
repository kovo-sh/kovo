/**
 * R305-FLOOD-HOLISTIC-FIX (d): kernel P0 fix-forwards chained up to depth 6. Now:
 *   - the async kernel review's P0 rows carry `branch` from the landing's merge subject (rejectKernelReview), so the
 *     dispatcher sees a P0 blamed on `agents/fix-p0-<id>` as a chain link (p0ChainOf);
 *   - at same-file chain depth >= 2 `dispatchOpenP0s` files ONE structural coord-backlog ticket and defers the P0
 *     under it (no point-patch worker); depth 1 and cross-file links still dispatch normally.
 * Hermetic: temp state dir + a real temp git repo; injected spawn that must never run for a deferred P0.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { BACKLOG_FILENAME, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { p0DeferRuleFor } from '../scripts/lib/post-merge-p0-chain-breaker.mts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import { rejectKernelReview } from '../scripts/lib/post-merge-review-kernel-settle.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { parseVerdict } from '../scripts/lib/redblue-verdict.mts'

const ts = new Date().toISOString()
const [A, B, C, D] = [
  'pmr-00000000000a',
  'pmr-00000000000b',
  'pmr-00000000000c',
  'pmr-00000000000d',
]
const row = (id: string, file: string, blamedOn: string | null): ledger.FindingRecord => ({
  ...{
    kind: 'finding',
    id,
    reviewId: `kernel-r-${id}`,
    severity: 'P0',
    ruleId: 'R3-05',
    file,
    line: 1,
  },
  ...{
    edge: null,
    proof: 'p',
    branch: blamedOn ? `agents/${p0.p0Stream(blamedOn)}` : null,
    blame: '',
  },
  ...{ landed: [], base: 'a'.repeat(40), head: 'b'.repeat(40), status: 'open', ts },
})
const FILE = 'src/server/kernel/alpha.ts'
const ROWS = [
  row(A, FILE, null),
  row(B, FILE, A),
  row(C, FILE, B),
  row(D, 'src/server/kernel/beta.ts', B),
]

function stateDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p0-chain-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  ledger.appendLedger(ledger.ledgerPath(dir), ROWS)
  return dir
}
const folded = (dir: string) =>
  ledger.foldLedger(ledger.readLedger(ledger.ledgerPath(dir)).records).findings

test('only a same-file chain at depth >= 2 gets the structural rule; an operator rule still wins', t => {
  const dir = stateDir(t)
  const fs = folded(dir)
  const at = (id: string) => fs.find(f => f.id === id)!
  const ctx = { stateDir: dir, nowMs: Date.now() }
  assert.equal(p0DeferRuleFor([], at(A), fs, ctx), null, 'root')
  assert.equal(
    p0DeferRuleFor([], at(B), fs, ctx),
    null,
    'depth 1: one point patch with the chain brief',
  )
  assert.equal(p0DeferRuleFor([], at(D), fs, ctx), null, 'cross-file link')
  const rule = p0DeferRuleFor([], at(C), fs, ctx)
  assert.match(rule?.ticket ?? '', /^p0-chain-[0-9a-f]{16}$/)
  assert.match(
    rule?.reason ?? '',
    /chain depth 2 on src\/server\/kernel\/alpha\.ts \(root pmr-00000000000a\)/,
  )
  const op = { ticket: 'OPS-1', pathPrefixes: ['src/'], reason: 'ops', untilMs: null }
  assert.equal(p0DeferRuleFor([op], at(C), fs, ctx)?.ticket, 'OPS-1')
  const items = readBacklog(join(dir, BACKLOG_FILENAME))
  assert.equal(items.length, 1, 'one structural ticket')
  assert.deepEqual(
    [items[0]!.priority, items[0]!.track, items[0]!.files],
    ['p0', 'systemic', [FILE]],
  )
})

test('dispatchOpenP0s defers the depth-2 link under ONE ticket across passes, never spawning a worker', async t => {
  const dir = stateDir(t)
  const env = { ...process.env, KOVO_GATE_STATE_DIR: dir, [p0.AUTODISPATCH_ENV]: '1' }
  const noSpawn = (() => {
    throw new Error('a chain-broken P0 must never dispatch a point patch')
  }) as unknown as p0.P0DispatchDeps['spawn']
  const said: string[] = []
  const c = folded(dir).find(f => f.id === C)!
  for (let pass = 0; pass < 2; pass++) {
    const out = await p0.dispatchOpenP0s(
      { repo: dir, stateDir: dir, findings: [c] },
      { env, spawn: noSpawn, isAlive: () => false, say: m => said.push(m) },
    )
    assert.deepEqual(
      out.map(o => o.status),
      ['deferred'],
    )
  }
  const items = readBacklog(join(dir, BACKLOG_FILENAME))
  assert.equal(items.length, 1)
  const kinds = ledger.readLedger(ledger.ledgerPath(dir)).records.map(r => r.kind)
  assert.equal(kinds.filter(k => k === 'p0_deferred').length, 1, 'ledgered once per id + ticket')
  assert.ok(!kinds.includes('p0_deferral_lifted'))
  assert.ok(said.some(l => l.startsWith(`POST_MERGE_P0_DEFERRED id=${C} ticket=${items[0]!.id}`)))
})

test('a rejected async kernel review files its P0 rows with the landing merge branch', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-p0-chain-git-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state] = [join(root, 'repo'), join(root, 'state')]
  mkdirSync(repo)
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@t',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@t',
    },
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
    ...{ KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a'), '1')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const stream = p0.p0Stream(A)
  git('checkout', '-q', '-b', `agents/${stream}`)
  writeFileSync(join(repo, 'a'), '2')
  git('commit', '-qam', 'fix')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', `Merge agents/${stream} (merge batch)`, `agents/${stream}`)
  const head = git('rev-parse', 'HEAD')
  const o = {
    ...{
      id: 'r305-chain',
      pendingSha: git('rev-parse', 'HEAD^2'),
      base: git('rev-parse', 'HEAD^1'),
      head,
    },
    ...{ repoDir: repo, stateDir: state, env, say: () => {} },
  }
  const range = { reviewId: 'kernel-r305-chain', base: o.base, head, landed: [o.pendingSha] }
  const verdict = {
    verdict: 'REJECTED',
    findings: [{ file: FILE, summary: 's', classification: 'new_oracle_fp' }],
  }
  const f = parseVerdict({ verdictFileText: JSON.stringify(verdict) })!.findings
  const d = rejectKernelReview(o, range, f, [], [])
  const minted = d.rows.find(r => r.kind === 'finding')
  assert.equal(minted?.kind === 'finding' && minted.branch, `agents/${stream}`)
})
