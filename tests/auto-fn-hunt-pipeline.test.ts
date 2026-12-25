/**
 * `<5s` real-process pins for `AUTO_FN_HUNT`: the real `next-council-gate.mjs` CLI over real git repos and ledgers, the
 * real dispatcher's `--dry-run` admission of the emitted manifests, and the real detached backfill runner. Only the
 * LLM/pool boundary (`kovo-dispatch.mjs` spawning workers) is a script shim.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { promisify } from 'node:util'
import { prepareFnHunt } from '../scripts/lib/auto-fn-hunt-runner.mts'
import type { ProbedNode } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import { proactiveCyberRefusal } from '../scripts/lib/dispatch-proactive-cyber.mts'
import { createReadonlyBackfill } from '../scripts/lib/drainer-readonly-backfill.mts'

const SCRIPTS = resolve(import.meta.dirname, '../scripts')
const root = mkdtempSync(join(tmpdir(), 'auto-fn-hunt-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** One real CLI run (async, so the cases below overlap); a non-zero exit rejects with its stderr. */
const node = async (script: string, args: string[], cwd: string, env: NodeJS.ProcessEnv) =>
  (await promisify(execFile)(process.execPath, [join(SCRIPTS, script), ...args], { cwd, env }))
    .stdout

const T0 = Date.parse('2026-01-01T00:00:00Z')
const at = (minutes: number) => new Date(T0 + minutes * 60_000).toISOString()

/** A hermetic repo + state dir with one base commit at T0. */
function world(name: string) {
  const dir = join(root, name)
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    ...{ HOME: dir, KOVO_STATE_DIR: state, KOVO_CACHE_DIR: join(dir, 'cache') },
  }
  const git = (cwd: string, args: string[], minutes = 0) =>
    execFileSync('git', ['-c', 'user.email=qa@example.test', '-c', 'user.name=qa', ...args], {
      cwd,
      encoding: 'utf8',
      env: { ...env, GIT_AUTHOR_DATE: at(minutes), GIT_COMMITTER_DATE: at(minutes) },
    }).trim()
  const commit = (files: string[], minutes: number, text = 'one\ntwo\n') => {
    for (const f of files) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), text)
    }
    git(repo, ['add', '.'], minutes)
    git(repo, ['commit', '-qm', `change ${files.join(' ')}`], minutes)
    return git(repo, ['rev-parse', 'HEAD'])
  }
  git(repo, ['init', '-q', '-b', 'main'])
  const base = commit(['base.txt'], 0)

  const signoffs = join(state, 'pending-signoffs.jsonl')
  const rows: object[] = []
  const add = (row: object) => {
    rows.push(row)
    writeFileSync(signoffs, rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  }
  const signoff = (room: string, milestoneId: string, shas: string[], status = 'ACCEPTED') => {
    const closed = status === 'ACCEPTED' ? at(2) : null
    const core = { originRoom: room, milestoneId, landedShas: shas, baseSha: base, note: null }
    const times = { registeredAt: at(1), dueAt: closed, acceptedAt: closed }
    add({ status, ...core, ...times, expectedBranches: [], dagRunIds: [] })
  }
  const delivered = (stream: string) =>
    add({
      ...{ status: 'AUDIT_DELIVERED', stream, model: 'opus-cyber', report: null },
      ...{ deliveredAt: at(1), verifiedAt: null, verifier: null, note: null },
    })

  const pool = join(dir, 'pool.json')
  const cli = async (args: string[]) =>
    JSON.parse(await node('next-council-gate.mjs', args, repo, env))
  const gate = (minutes: number, headroom = 0.9, extra: string[] = []) => {
    const nodes = [{ name: 'w1', online: true, headroom: { effectiveFreeRatio: headroom } }]
    writeFileSync(pool, JSON.stringify({ nodes }))
    const flags = ['--red-lock', join(state, 'red.lock'), '--coding-councils', '3']
    return cli(['--json', '--pool-json', pool, '--now', at(minutes), ...flags, ...extra])
  }
  return { dir, repo, state, env, git, commit, base, signoff, delivered, cli, gate }
}

/** `kovo-dispatch.mjs` stand-in: logs its argv, writes each `--out`, ledgers audits like the real dispatcher. */
const DISPATCH_SHIM = `
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'
import { recordAuditDeliveries } from '${join(SCRIPTS, 'lib/kovo-dispatch-signoff.mts')}'
const argv = process.argv.slice(2)
appendFileSync(process.env.SHIM_LOG, JSON.stringify([...argv, String(process.pid)]) + '\\n')
const flag = name => argv[argv.indexOf(name) + 1]
if (process.env.SHIM_GRADES === 'hang') setInterval(() => {}, 1000)
else if (argv.includes('--dag')) {
  const { jobs } = JSON.parse(readFileSync(flag('--dag'), 'utf8'))
  for (const j of jobs) writeFileSync(j.out, 'row')
  recordAuditDeliveries(jobs.map(j => ({ ...j, exit: 0 })), { env: process.env, say: () => {} })
} else if (flag('--mode') === 'ops') process.exitCode = 1
else writeFileSync(flag('--out'), process.env.SHIM_GRADES)
`

/** A due 2-folder hunt whose repo carries the real gate + sign-off CLIs and the dispatch shim. */
function pipelineWorld(name: string, grades: string) {
  const w = world(name)
  const scripts = join(w.repo, 'scripts')
  mkdirSync(scripts)
  const real = (file: string, run: string) =>
    writeFileSync(
      join(scripts, file),
      `import { main } from '${join(SCRIPTS, file)}'\nprocess.exitCode = ${run}\n`,
    )
  real('next-council-gate.mjs', 'await main()')
  real('pending-signoffs.mts', 'main()')
  writeFileSync(join(scripts, 'kovo-dispatch.mjs'), DISPATCH_SHIM)
  const files = ['src/server/engine/a.ts', 'src/server/verify/b.ts']
  w.signoff('council-a', 'm1', [w.commit(files, 10)])
  const log = join(w.dir, 'dispatch.log')
  const env = { ...w.env, SHIM_LOG: log, SHIM_GRADES: grades }
  const paths = { stateDir: w.state, repoDir: w.repo, redLock: join(w.state, 'red.lock') }
  const backfill = createReadonlyBackfill(paths, env)
  const probed = {
    ...{ name: 'w1', online: true, nproc: 32, load1: 0, load5: 0, load15: 0 },
    ...{ memTotalKb: 128 * 1024 ** 2, memAvailKb: 120 * 1024 ** 2 },
  } as unknown as ProbedNode
  const check = () => backfill.check({ nodes: async () => [probed], leases: [], now: Date.now() })
  /** Checks until the detached runner released its claim, i.e. the run has settled. */
  const settled = async () => {
    for (;;) {
      const r = await check()
      if (r.outcome !== 'active') return r
      await sleep(25)
    }
  }
  const calls = () =>
    readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as string[])
  return { ...w, check, settled, calls }
}

describe('auto fn-hunt pipeline', { concurrency: true }, () => {
  test('(i) an accepted council with a 30m quiet tail and recall LOC fires at any pipeline load', async () => {
    const w = world('fires')
    const sha = w.commit(['src/server/engine/a.ts'], 10)
    w.signoff('council-a', 'm1', [sha])
    const r = await w.gate(40)
    assert.equal(r.action, 'AUTO_FN_HUNT')
    assert.equal(r.signals.codingCouncils, 3, 'fires although the council pipeline is full')
    assert.deepEqual(
      [r.fnHunt.trigger, r.fnHunt.slug, r.fnHunt.sha],
      ['post_council', 'council-a', sha],
    )
    assert.deepEqual(r.fnHunt.shards, [
      { subdir: 'engine', path: 'src/server/engine', nonTestRecallLoc: 2 },
    ])
    const low = await w.gate(40, 0.29)
    assert.deepEqual([low.action, low.fnHunt.reason], ['YIELD', 'low_headroom'])
    writeFileSync(join(w.state, 'red.lock'), 'red\n')
    const red = await w.gate(40)
    assert.deepEqual([red.action, red.reason], ['YIELD', 'main_red_lock'])
  })

  test('(i) a completed ledger council naming its landed shas fires too', async () => {
    const w = world('completed')
    const sha = w.commit(['src/server/verify/a.ts'], 10)
    const done = { id: 'C7', topic: 'debt:x', status: 'completed', landedShas: [sha] }
    await w.cli(['--record-proposal', JSON.stringify(done), '--now', at(11)])
    assert.equal((await w.gate(41)).fnHunt.slug, 'C7')
  })

  test('(i) a merge-train landing counts its branch commits and dates the tail by the merge', async () => {
    const w = world('merge')
    w.git(w.repo, ['checkout', '-qb', 'agents/x'])
    w.commit(['src/server/protocol/a.ts'], 1)
    w.git(w.repo, ['checkout', '-q', 'main'])
    w.commit(['src/server/engine/unrelated.ts'], 2)
    w.git(w.repo, ['merge', '-q', '--no-ff', '-m', 'Merge agents/x', 'agents/x'], 50)
    const merge = w.git(w.repo, ['rev-parse', 'HEAD'])
    w.signoff('council-m', 'm1', [merge])
    assert.equal(
      (await w.gate(60)).fnHunt.reason,
      'quiet_tail',
      'landed 10m ago, although committed 59m ago',
    )
    assert.deepEqual(
      (await w.gate(80)).fnHunt.shards.map((s: { subdir: string }) => s.subdir),
      ['protocol'],
    )
  })

  test('(ii) test-only, still-busy and unsigned councils yield with their reason', async () => {
    const w = world('test-only')
    const files = ['src/server/engine/a.test.ts', 'src/server/engine/__tests__/h.ts']
    w.signoff('council-t', 'm1', [w.commit(files, 1)])
    const testOnly = await w.gate(60)
    assert.equal(testOnly.action, 'YIELD')
    assert.deepEqual(testOnly.fnHunt.skipped, [{ slug: 'council-t', reason: 'no_recall_loc' }])

    const w2 = world('busy')
    const sha = w2.commit(['src/server/engine/b.ts'], 10)
    w2.signoff('council-b', 'm1', [sha])
    const busy = await w2.gate(39)
    assert.deepEqual([busy.action, busy.fnHunt.reason], ['YIELD', 'quiet_tail'])
    assert.equal(busy.fnHunt.retryAt, at(40))
    w2.signoff('council-b', 'm2', [], 'open')
    const open = await w2.gate(60)
    assert.equal(open.action, 'YIELD')
    assert.deepEqual(open.fnHunt.skipped, [{ slug: 'council-b', reason: 'open_signoff' }])
  })

  test('(iii) an undisposed fn-hunt pack holds the next hunt', async () => {
    const audit = world('pile-audit')
    audit.signoff('council-a', 'm1', [audit.commit(['src/server/engine/a.ts'], 10)])
    assert.equal((await audit.gate(60)).action, 'AUTO_FN_HUNT')
    audit.delivered('fn-hunt-earlier-engine')
    const held = await audit.gate(60)
    assert.deepEqual([held.action, held.fnHunt.reason], ['YIELD', 'undisposed_fn_hunt_pack'])

    const pack = world('pile-pack')
    pack.signoff('council-a', 'm1', [pack.commit(['src/server/engine/a.ts'], 10)])
    pack.signoff('coordinator', 'fn-hunt-earlier', [], 'open')
    assert.equal((await pack.gate(60)).fnHunt.reason, 'undisposed_fn_hunt_pack')
  })

  test('(iv) a multi-subdir council shards per subdir and briefs exclude live leases', async () => {
    const w = world('shards')
    const files = ['src/server/engine/a.ts', 'src/server/discovery/b.ts', 'src/server/core/c.ts']
    w.signoff('council-a', 'm1', [w.commit(files, 10)])
    const lane = join(w.dir, 'lane')
    w.git(w.repo, ['worktree', 'add', '-q', '-b', 'agents/lane', lane])
    writeFileSync(join(lane, 'src/server/engine/a.ts'), 'edited\n')
    const { fnHunt } = await w.gate(60)
    assert.deepEqual(
      fnHunt.shards.map((s: { path: string }) => s.path),
      ['src/server/discovery', 'src/server/engine'],
    )
    assert.deepEqual(fnHunt.activeLeaseFiles, ['src/server/engine/a.ts'])
    const dir = join(w.dir, 'hunt')
    const task = { ...fnHunt, dir, repoDir: w.repo, councilLedger: join(w.state, 'l.json') }
    for (const { stream } of prepareFnHunt(task, fnHunt.activeLeaseFiles).hunts) {
      const brief = readFileSync(join(dir, `${stream}.brief.md`), 'utf8')
      const [, exclusions = ''] = brief.split('## Hard exclusions')
      assert.match(exclusions, /^- src\/server\/engine\/a\.ts$/m)
    }
  })

  test('(v) --record-fn-hunt stops the council re-firing and restarts the drift count', async () => {
    const w = world('record')
    const sha = w.commit(['src/server/engine/a.ts'], 10)
    w.signoff('council-a', 'm1', [sha])
    await w.cli(['--record-fn-hunt', 'council-a', '--sha', sha, '--now', at(50)])
    const ledger = JSON.parse(readFileSync(join(w.state, 'next-council-ledger.json'), 'utf8'))
    assert.equal(ledger.lastFnHuntSha, sha)
    assert.deepEqual(ledger.huntedCouncils, { 'council-a': { sha, huntedAt: at(50) } })
    const drift = ['--fn-hunt-drift-commits', '2']
    assert.equal((await w.gate(60, 0.9, drift)).fnHunt.reason, 'no_hunt_due')

    w.commit(['src/server/runtime/a.ts'], 61)
    w.commit(['scripts/tool.ts', 'src/server/runtime/a.test.ts'], 62)
    assert.equal(
      (await w.gate(63, 0.9, drift)).fnHunt.reason,
      'no_hunt_due',
      'non-recall commits are not drift',
    )
    const head = w.commit(['src/server/runtime/b.ts'], 64)
    const due = await w.gate(65, 0.9, drift)
    assert.equal(due.action, 'AUTO_FN_HUNT')
    assert.deepEqual([due.fnHunt.trigger, due.fnHunt.slug], ['drift', `drift-${head.slice(0, 12)}`])
    assert.deepEqual(
      due.fnHunt.shards.map((s: { subdir: string }) => s.subdir),
      ['runtime'],
    )
  })

  test('(vi) the real dispatcher admits the 2-folder hunt DAG and places the soak on a remote node', async () => {
    const dir = join(root, 'admission')
    const shards = ['engine', 'verify'].map(subdir => ({
      ...{ subdir, path: `src/server/${subdir}`, nonTestRecallLoc: 5 },
    }))
    const task = { slug: 'council-a', trigger: 'post_council', sha: 'a'.repeat(40), shards, dir }
    const d = prepareFnHunt({ ...task, repoDir: root, councilLedger: join(dir, 'l.json') }, [])
    const env = {
      ...{ PATH: process.env.PATH, HOME: dir, KOVO_STATE_DIR: join(dir, 'state') },
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'w1', host: 'w1.invalid' }]), // `local` is parked
    }
    const plan = async (args: string[]) =>
      JSON.parse(
        await node('kovo-dispatch.mjs', [...args, '--dry-run', '--json'], dirname(SCRIPTS), env),
      )
    const manifest = JSON.parse(readFileSync(join(dir, 'hunt.dag.json'), 'utf8'))
    assert.equal(manifest.jobs.length, 2)
    for (const job of manifest.jobs) assert.equal(job.allowProactiveCyber, true)
    const without = manifest.jobs.map((j: { stream: string; model: string }) => ({
      ...{ stream: j.stream, model: j.model },
    }))
    assert.match(String(proactiveCyberRefusal(without, false)), /PROACTIVE_CYBER_OPT_IN_REQUIRED/)
    const [hunts, soaks] = await Promise.all([plan(d.huntArgs), plan(d.soakArgs)])
    assert.deepEqual(
      hunts.jobs.map((j: { model: string; mode: string }) => `${j.model}/${j.mode}`),
      ['opus-cyber/research', 'opus-cyber/research'],
    )

    assert.deepEqual(d.soakArgs.slice(d.soakArgs.indexOf('--pool')).slice(0, 4), [
      ...['--pool', 'remote', '--mode', 'ops'],
    ])
    const [soak] = soaks.jobs
    assert.deepEqual([soak.mode, soak.placement.candidates], ['ops', ['remote']])
    const brief = readFileSync(soak.promptFile, 'utf8')
    for (const policy of ['chaos-fuzzer', 'adversarial-liar'])
      assert.ok(brief.includes(`synth-llm.ts soak --seeds 50 --policy ${policy}`))
  })

  test('the drainer backfill runs hunts, soak and falsifier, then closes audits and advances the ledger', async () => {
    const w = pipelineWorld('pipeline', 'graded\n- `SHARD engine: TAKE=1`\nSHARD verify: TAKE=0\n')
    const spawned = await w.check()
    assert.ok(spawned.outcome === 'fn-hunt-spawned', JSON.stringify(spawned))
    assert.deepEqual(spawned.shards, ['src/server/engine', 'src/server/verify'])
    const next = await w.settled()
    const log = readFileSync(join(dirname(spawned.packPath), 'pipeline.log'), 'utf8')
    assert.deepEqual(
      next.settled,
      { sha: spawned.sha, status: 'recorded', fnHunt: 'council-a' },
      log,
    )

    const calls = w.calls()
    assert.equal(calls.length, 3)
    const falsifier = calls.at(-1)!
    assert.equal(falsifier[falsifier.indexOf('--model') + 1], 'neon')
    assert.equal(falsifier.filter(a => a === '--attach').length, 2)
    assert.ok(!calls.flat().includes('implement'), 'never starts coding work')

    const pack = readFileSync(spawned.packPath, 'utf8')
    assert.match(pack, /recommended>/)
    assert.match(
      pack,
      /NO RESULT: the soak dispatch exited 1/,
      'a failed soak is never reported green',
    )
    const rows = readFileSync(join(w.state, 'pending-signoffs.jsonl'), 'utf8')
    assert.equal(rows.match(/"AUDIT_VERIFIED"/g)?.length, 2)
    assert.ok(!rows.includes('"AUDIT_DELIVERED"'))
    assert.ok(next.outcome === 'yield', 'the pack waits for its decision')
    const accept = ['accept', '--room', 'coordinator', '--milestone', 'fn-hunt-council-a']
    await node('pending-signoffs.mts', accept, w.repo, w.env)
    assert.equal(
      (await w.gate(60)).fnHunt.reason,
      'no_hunt_due',
      'neither the council nor the pack re-fires',
    )
  })

  test('an incomplete falsifier closes nothing and records nothing', async () => {
    const w = pipelineWorld('ungraded', 'SHARD engine: TAKE=1\n')
    const spawned = await w.check()
    assert.ok(spawned.outcome === 'fn-hunt-spawned', JSON.stringify(spawned))
    const next = await w.settled()
    assert.equal(next.settled?.status, 'no-report')
    assert.ok(!existsSync(spawned.packPath))
    assert.ok(!existsSync(join(w.state, 'next-council-ledger.json')))
    assert.equal((await w.gate(60)).fnHunt.reason, 'undisposed_fn_hunt_pack')
  })

  test('SIGTERM tears down both dispatches and holds the hunt until HEAD moves', async () => {
    const w = pipelineWorld('sigterm', 'hang')
    const spawned = await w.check()
    assert.ok(spawned.outcome === 'fn-hunt-spawned', JSON.stringify(spawned))
    while (!existsSync(join(w.dir, 'dispatch.log')) || w.calls().length < 2) await sleep(25)
    process.kill(spawned.pid, 'SIGTERM')
    const next = await w.settled()
    assert.equal(next.settled?.status, 'no-report')
    assert.equal(next.outcome, 'fn-hunt-held-after-failure')
    for (const call of w.calls())
      assert.throws(() => process.kill(Number(call.at(-1)), 0), { code: 'ESRCH' })
  })
})
