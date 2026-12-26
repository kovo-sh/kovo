/**
 * `<5s` real-process pins for a design-jam room that lands another milestone after its recall hunt: the real
 * `next-council-gate.mjs` and `pending-signoffs.mts` CLIs, and the real hunt runner, over a real git repo and ledgers.
 * Only `kovo-dispatch.mjs` (LLM / pool boundary) is a script shim.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { promisify } from 'node:util'
import {
  markSignoffDue,
  recordSignoffAccepted,
  registerPendingSignoff,
} from '../scripts/pending-signoffs.mts'

const SCRIPTS = resolve(import.meta.dirname, '../scripts')
const root = mkdtempSync(join(tmpdir(), 'fn-hunt-room-reuse-'))
after(() => rmSync(root, { recursive: true, force: true }))

const at = (minutes: number) =>
  new Date(Date.parse('2026-01-01T00:00:00Z') + minutes * 60_000).toISOString()

const DISPATCH_SHIM = `
import { readFileSync, writeFileSync } from 'node:fs'
const argv = process.argv.slice(2)
const flag = name => argv[argv.indexOf(name) + 1]
if (argv.includes('--dag')) {
  const { recordAuditDeliveries } = await import('${join(SCRIPTS, 'lib/kovo-dispatch-signoff.mts')}')
  const { jobs } = JSON.parse(readFileSync(flag('--dag'), 'utf8'))
  for (const j of jobs) writeFileSync(j.out, 'row')
  recordAuditDeliveries(jobs.map(j => ({ ...j, exit: 0 })), { env: process.env, say: () => {} })
} else writeFileSync(flag('--out'), 'SHARD engine: TAKE=1\\nSHARD verify: TAKE=1\\n')
`

function world(name: string) {
  const dir = join(root, name)
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    NODE_COMPILE_CACHE: process.env.NODE_COMPILE_CACHE ?? join(root, 'compile-cache'),
    ...{ HOME: dir, KOVO_STATE_DIR: state, KOVO_CACHE_DIR: join(dir, 'cache') },
  }
  const git = (args: string[], minutes = 0) =>
    execFileSync('git', ['-c', 'user.email=qa@example.test', '-c', 'user.name=qa', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...env, GIT_AUTHOR_DATE: at(minutes), GIT_COMMITTER_DATE: at(minutes) },
    }).trim()
  const commit = (file: string, minutes: number) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), 'one\ntwo\n')
    git(['add', file], minutes)
    git(['commit', '-qm', `change ${file}`], minutes)
    return git(['rev-parse', 'HEAD'])
  }
  git(['init', '-q', '-b', 'main'])
  const base = commit('base.txt', 0)
  const node = async (script: string, args: string[]) =>
    (
      await promisify(execFile)(process.execPath, [join(SCRIPTS, script), ...args], {
        cwd: repo,
        env,
      })
    ).stdout
  const signoffs = join(state, 'pending-signoffs.jsonl')
  const accept = (milestoneId: string, sha: string, baseSha = base) => {
    const row = { originRoom: 'council-a', milestoneId, now: at(1) }
    const none = { expectedBranches: [], dagRunIds: [], note: null }
    registerPendingSignoff({ ...row, ...none, baseSha }, signoffs)
    const scope = { kind: 'milestone', milestoneId } as const
    markSignoffDue({ ...row, scope, landedShas: [sha], dagRunIds: [] }, signoffs)
    recordSignoffAccepted({ ...row, sha: null }, signoffs)
  }
  const ledger = join(state, 'next-council-ledger.json')
  const record = (sha: string, minutes: number) =>
    node('next-council-gate.mjs', [
      ...['--record-fn-hunt', 'council-a', '--sha', sha, '--now', at(minutes)],
    ])
  const pool = join(dir, 'pool.json')
  const nodes = [{ name: 'w1', online: true, headroom: { effectiveFreeRatio: 0.9 } }]
  writeFileSync(pool, JSON.stringify({ nodes }))
  const hunt = async (minutes: number) => {
    const flags = ['--pool-json', pool, '--red-lock', join(state, 'red.lock')]
    const args = ['--json', '--now', at(minutes), ...flags]
    return JSON.parse(await node('next-council-gate.mjs', args)).fnHunt
  }
  return { dir, repo, state, ledger, git, commit, node, signoffs, accept, record, hunt }
}

const subdirs = (hunt: { shards: { subdir: string }[] }) => hunt.shards.map(s => s.subdir)

describe('fn-hunt room reuse', { concurrency: true }, () => {
  test('a milestone landed after the hunt fires again, over its own commits only', async () => {
    const w = world('later')
    const m1 = w.commit('src/server/engine/a.ts', 10)
    w.accept('m1', m1)
    assert.deepEqual(subdirs(await w.hunt(60)), ['engine'])
    await w.record(m1, 60)
    const done = await w.hunt(61)
    assert.equal(done.reason, 'no_hunt_due')
    assert.deepEqual(done.skipped, [{ slug: 'council-a', reason: 'already_hunted' }])

    // m2 shares m1's base, so its landed range still contains the hunted commit.
    const m2 = w.commit('src/server/verify/b.ts', 70)
    w.accept('m2', m2)
    const tail = await w.hunt(80)
    assert.deepEqual([tail.reason, tail.retryAt], ['quiet_tail', at(100)])
    const due = await w.hunt(100)
    assert.deepEqual([due.trigger, due.slug, due.sha], ['post_council', 'council-a', m2])
    assert.deepEqual(subdirs(due), ['verify'])
    await w.record(m2, 101)
    assert.equal((await w.hunt(200)).reason, 'no_hunt_due')
  })

  test('clean twins: work the hunt contained, other work and an unusable hunt sha never re-fire', async () => {
    const w = world('contained')
    const m1 = w.commit('src/server/engine/a.ts', 10)
    const m2 = w.commit('src/server/verify/b.ts', 11)
    w.accept('m1', m1)
    await w.record(m2, 60)
    w.accept('m2', m2)
    const other = w.commit('src/server/runtime/unrelated.ts', 61)
    assert.deepEqual((await w.hunt(200)).skipped, [
      { slug: 'council-a', reason: 'already_hunted' },
    ])
    w.accept('m3', w.commit('src/server/engine/a.test.ts', 62), other)
    assert.deepEqual((await w.hunt(200)).skipped, [{ slug: 'council-a', reason: 'no_recall_loc' }])

    w.accept('m4', w.commit('src/server/engine/c.ts', 63))
    await w.record('0'.repeat(40), 64)
    assert.deepEqual((await w.hunt(200)).skipped, [
      { slug: 'council-a', reason: 'hunted_sha_unreachable' },
    ])
  })

  test("a repeat hunt's pack is due again although the first one was accepted", async () => {
    const w = world('pack')
    const scripts = join(w.repo, 'scripts')
    for (const [file, run] of [
      ['next-council-gate.mjs', 'await main()'],
      ['pending-signoffs.mts', 'main()'],
    ] as const)
      writeFileSync(
        join(scripts, file),
        `import { main } from '${join(SCRIPTS, file)}'\nprocess.exitCode = ${run}\n`,
      )
    writeFileSync(join(scripts, 'kovo-dispatch.mjs'), DISPATCH_SHIM)
    const pipeline = async (minutes: number) => {
      const { slug, sha, trigger, shards } = await w.hunt(minutes)
      const dir = join(w.dir, `hunt-${sha}`)
      const task = { slug, sha, trigger, shards, dir, repoDir: w.repo, councilLedger: w.ledger }
      const file = join(w.dir, 'task.json')
      writeFileSync(file, JSON.stringify(task))
      await w.node('lib/auto-fn-hunt-runner.mts', ['--task', file])
      assert.equal(JSON.parse(readFileSync(w.ledger, 'utf8')).huntedCouncils[slug].sha, sha)
      assert.equal((await w.hunt(minutes)).reason, 'undisposed_fn_hunt_pack')
      await w.node('pending-signoffs.mts', [
        ...['accept', '--room', 'coordinator', '--milestone', `fn-hunt-${slug}`],
      ])
      assert.equal((await w.hunt(minutes)).reason, 'no_hunt_due')
    }
    w.accept('m1', w.commit('src/server/engine/a.ts', 10))
    await pipeline(60)
    w.accept('m2', w.commit('src/server/verify/b.ts', 70))
    await pipeline(120)
  })
})
