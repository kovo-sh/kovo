/**
 * QA bug-hunt 05f8bdf44: stream names are reused (repair rounds, re-dispatched waves), so an OLD landed tip of a name
 * must never read as "landed now". One real git repo; every landing site is asked about the same reused name:
 * its past use landed (committed 2001) before the caller's anchor (2010), and the name now holds a NEW, unlanded tip.
 * Every site must say "not landed", and must flip to landed once the new tip merges.
 *   - dispatch queue `--after-branch` (kovo-dispatch-lease-queue.mts isBranchLandedOnMain);
 *   - DAG `waitForMergedBranch` checker (kovo-dispatch-wait-merged.mts createGitMergeChecker);
 *   - post-land triggers (post-land-orchestrator.mts evaluateTriggers over createGitLandingLookup);
 *   - wave ledger (wave-ledger.mts createGitLookup + registerWave's anchor).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { isBranchLandedOnMain } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { createGitMergeChecker } from '../scripts/lib/kovo-dispatch-wait-merged.mts'
import { spawnGitRun } from '../scripts/lib/landed-on-main.mts'
import {
  createGitLandingLookup,
  evaluateTriggers,
  parseTriggersFile,
  TRIGGERS_SCHEMA,
} from '../scripts/post-land-orchestrator.mts'
import { createGitLookup, emptyLedger, registerWave } from '../scripts/wave-ledger.mts'

const OLD_COMMIT = '2001-01-01T00:00:00Z'
const ANCHOR = '2010-01-01T00:00:00.000Z'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function repo() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-reused-landing-')))
  roots.push(root)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  const git = (args: string[], committedAt: string | null = null) =>
    execFileSync('git', ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
      env: committedAt === null ? env : { ...env, GIT_COMMITTER_DATE: committedAt },
    }).trim()
  git(['init', '-q', '-b', 'main'])
  git(['config', 'core.logAllRefUpdates', 'true'])
  writeFileSync(join(root, 'base'), 'base\n')
  git(['add', '-A'])
  git(['commit', '-q', '-m', 'base'])
  /** Cut `agents/<name>` from main with one own commit; returns its tip. */
  const cut = (name: string, file: string, committedAt: string | null) => {
    git(['switch', '-q', '-C', `agents/${name}`, 'main'])
    writeFileSync(join(root, file), `${file}\n`)
    git(['add', '-A'])
    git(['commit', '-q', '-m', file], committedAt)
    git(['switch', '-q', 'main'])
    return git(['rev-parse', `agents/${name}`])
  }
  const land = (name: string) => {
    git(['merge', '-q', '--no-ff', '-m', `Merge agents/${name} (merge batch)`, `agents/${name}`])
    return git(['rev-parse', 'main'])
  }
  return { root, git, cut, land }
}

/** The reused name: its past use landed before ANCHOR; the ref now names a new unlanded tip. */
function reusedName() {
  const r = repo()
  const oldTip = r.cut('reuse', 'old-use', OLD_COMMIT)
  r.land('reuse')
  const newTip = r.cut('reuse', 'new-use', null)
  return { ...r, oldTip, newTip }
}

test('control: the old landing (ref still on the old tip) reads stale at every anchored site', async () => {
  const r = repo()
  const oldTip = r.cut('reuse', 'old-use', OLD_COMMIT)
  r.land('reuse')
  const queue = isBranchLandedOnMain('reuse', {
    git: spawnGitRun(r.root),
    landingRecords: [],
    witnessed: new Map(),
    registeredAt: ANCHOR,
  })
  assert.deepEqual(queue, {
    kind: 'pending',
    reason: 'stale_tip',
    tip: oldTip,
    branch: 'agents/reuse',
  })
  const check = createGitMergeChecker({
    repoDir: r.root,
    mainBranch: 'main',
    remote: 'none',
    fetch: false,
    registeredAt: ANCHOR,
    landingRecords: async () => [],
    log: () => {},
  })
  r.git(['update-ref', 'refs/remotes/none/main', 'main'])
  assert.deepEqual(await check('agents/reuse', 1), { kind: 'pending', tip: oldTip })
  assert.deepEqual(createGitLookup(r.root, 'main', [])('reuse', ANCHOR), {
    stream: 'reuse',
    landed: false,
  })
  assert.deepEqual(
    createGitLandingLookup(r.root, r.git(['rev-parse', 'main']), [])('reuse', ANCHOR),
    {
      landed: false,
    },
  )
})

test('dispatch queue: old landing + new unlanded tip is not landed; the new tip landing is', () => {
  const r = reusedName()
  const ctx = {
    git: spawnGitRun(r.root),
    landingRecords: [],
    witnessed: new Map(),
    registeredAt: ANCHOR,
  }
  assert.deepEqual(isBranchLandedOnMain('reuse', ctx), {
    kind: 'pending',
    reason: 'not_on_main',
    tip: r.newTip,
    branch: 'agents/reuse',
  })
  // Even a train record naming the OLD tip does not land the name.
  const records = [{ branch: 'agents/reuse', sha: r.oldTip }]
  assert.equal(isBranchLandedOnMain('reuse', { ...ctx, landingRecords: records }).kind, 'pending')
  r.land('reuse')
  const v = isBranchLandedOnMain('reuse', ctx)
  assert.equal(v.kind === 'landed' && v.tip, r.newTip)
})

test('DAG wait-merged checker: old landing + new unlanded tip is pending; the new tip landing merges', async () => {
  const r = reusedName()
  r.git(['update-ref', 'refs/remotes/none/main', 'main'])
  const check = createGitMergeChecker({
    repoDir: r.root,
    remote: 'none',
    fetch: false,
    registeredAt: ANCHOR,
    landingRecords: async () => [{ branch: 'agents/reuse', sha: r.oldTip }],
    log: () => {},
  })
  assert.deepEqual(await check('agents/reuse', 1), { kind: 'pending', tip: r.newTip })
  r.land('reuse')
  r.git(['update-ref', 'refs/remotes/none/main', 'main'])
  assert.deepEqual(await check('agents/reuse', 2), {
    kind: 'merged',
    via: 'ancestry',
    tip: r.newTip,
  })
})

test('post-land trigger: old merge subject + new unlanded tip waits; it fires at the new landing commit', () => {
  const r = reusedName()
  const decoded = parseTriggersFile({
    schema: TRIGGERS_SCHEMA,
    triggers: [{ id: 't', registeredAt: ANCHOR, kind: 'single_stream', stream: 'reuse' }],
  })
  assert.equal(decoded.kind, 'ok')
  const triggers = decoded.kind === 'ok' ? decoded.value : []
  const at = (sha: string) =>
    evaluateTriggers(triggers, createGitLandingLookup(r.root, sha, []), {})
  const [waiting] = at(r.git(['rev-parse', 'main']))
  assert.deepEqual(waiting!.kind === 'waiting' && waiting!.missingStreams, ['reuse'])
  const landing = r.land('reuse')
  r.cut('later', 'later', null)
  const head = r.land('later')
  const [fire] = at(head)
  assert.equal(
    fire!.kind === 'fire' && fire!.sha,
    landing,
    'fires at the commit that landed the new tip',
  )
})

test('wave ledger: old landing + new unlanded tip is pending; a re-registered id with other streams re-anchors', () => {
  const r = reusedName()
  const lookup = createGitLookup(r.root, 'main', [{ branch: 'agents/reuse', sha: r.oldTip }])
  assert.deepEqual(lookup('reuse', ANCHOR), { stream: 'reuse', landed: false })
  r.land('reuse')
  const v = lookup('reuse', ANCHOR)
  assert.equal(v.landed && v.sha, r.newTip)

  // A wave id reused for different streams must not inherit the old anchor (it would credit their old landings).
  const t0 = '2000-01-01T00:00:00.000Z'
  const t1 = '2026-12-15T00:00:00.000Z'
  const w = registerWave(emptyLedger(), { wave: 'w', room: 'r', streams: ['a'] }, t0)
  assert.equal(
    registerWave(w, { wave: 'w', room: 'r', streams: ['b'] }, t1).waves.w.registeredAt,
    t1,
  )
  assert.equal(
    registerWave(w, { wave: 'w', room: 'r', streams: ['a', 'b'] }, t1).waves.w.registeredAt,
    t0,
  )
  assert.equal(
    registerWave(w, { wave: 'w', room: 'r', streams: ['a'] }, t1).waves.w.registeredAt,
    t0,
  )
})
