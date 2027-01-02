/**
 * One ticket the dispatcher refuses never stops the others: it leaves the wave, is named once and waits until its content
 * changes. Escalation tickets never lease a regenerated file, and close once their branch has landed. The real drainer
 * runs over its own state folder (only the work behind `kovo-dispatch.mjs` is a stand-in), the rest over a temp git repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import type { ProbedNode } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import { refusedTickets } from '../scripts/lib/coord-backlog-drainer-refused.mts'
import {
  planWave,
  readDrainerFleet,
  reconcileMergedClaims,
} from '../scripts/lib/coord-backlog-drainer.mts'
import {
  type BacklogItem,
  defaultBacklogPath,
  mutateBacklog,
  readBacklog,
} from '../scripts/lib/coord-backlog.mts'
import { KovoDispatchUsageError } from '../scripts/lib/kovo-dispatch-results.mjs'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { fileEscalationRow } from '../scripts/lib/merge-train-orphan-escalation-row.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { compileCacheEnv, runNode } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const DRAINER = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const TIMINGS = 'scripts/fast-test-timings.json'
const MANIFEST = 'scripts/kernel-manifest.json'
const GB_KB = 1024 * 1024
const STAMP = '2026-12-15T00:00:00.000Z'
const timeout = 120_000 // Hang guard, never a speed budget.
type Event = Record<string, unknown>

const row = (id: string, over: Partial<BacklogItem> = {}): BacklogItem => ({
  ...{ id, source: 'qa', track: 'systemic', priority: 'p1', urgency: 'pull' },
  ...{ summary: 'Check the fixture contracts.', files: [`notes/${id}.md`], status: 'open' },
  ...{ createdAt: STAMP, updatedAt: STAMP },
  ...over,
})
const tempDir = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-refused-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const store = (dir: string, rows: readonly BacklogItem[]) => {
  const file = join(dir, 'coord-backlog.jsonl')
  writeFileSync(file, rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  return file
}
const change = (file: string, id: string, over: Partial<BacklogItem>) =>
  mutateBacklog(file, items => ({
    items: items.map(i => (i.id === id ? { ...i, ...over } : i)),
    result: null,
  }))

function cliFixture(t: TestContext, rows: readonly BacklogItem[]) {
  const dir = tempDir(t)
  mkdirSync(join(dir, 'bin'))
  const probe = `0.1 0.1 64 ${256 * GB_KB} ${240 * GB_KB} 1 1`
  writeFileSync(join(dir, 'bin/ssh'), `#!/bin/sh\necho "${probe}"\n`, { mode: 0o700 })
  // The dispatcher works until the drainer stops it, so its tickets stay claimed.
  const stub = `if ((process.argv[1] ?? '').endsWith('/kovo-dispatch.mjs')) await new Promise(() => setInterval(() => {}, 1000))\n`
  writeFileSync(join(dir, 'preload.mjs'), stub)
  const env = {
    ...suiteStateEnv(dir),
    ...compileCacheEnv(),
    PATH: `${join(dir, 'bin')}:${process.env.PATH}`,
    ...{ HOME: dir, TMPDIR: dir, KOVO_TMPDIR: dir },
    KOVO_SUBSYSTEM_LOCK_DIR: join(dir, 'subsystem-locks'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_WARM_FARM_AUTO_PAUSE: '0',
    KOVO_WAVE_LEDGER_MAIN_REF: 'HEAD',
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
    NODE_OPTIONS: `--import=${pathToFileURL(join(dir, 'preload.mjs')).href}`,
  }
  return { env, file: store(dir, rows) }
}
const parse = (out: string): Event[] =>
  out
    .split('\n')
    .filter(line => line.startsWith('{') && line.endsWith('}'))
    .map(line => JSON.parse(line) as Event)
const withStatus = (events: readonly Event[], status: string) =>
  events.filter(e => e.status === status)
const idsOf = (events: readonly Event[], status: string) =>
  withStatus(events, status)
    .flatMap(e => e.ids as string[])
    .sort()
const refusedIn = (events: readonly Event[]) =>
  withStatus(events, 'dispatch-refused').flatMap(
    e => e.dispatchRefused as { id: string; reason: string }[],
  )

describe('the drainer', { concurrency: true }, () => {
  test(
    'starts the others, names the refused one once, and takes it after a change',
    { timeout },
    async t => {
      const rows = [row('one'), row('two', { files: [TIMINGS] }), row('three')]
      const { env, file } = cliFixture(t, rows)
      const args = [DRAINER, '--daemon', '--interval', '600', '--json']
      const { child } = spawnDisposable(t, process.execPath, args, {
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let out = ''
      let err = ''
      child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (out += chunk))
      child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (err += chunk))
      const until = async (done: (events: readonly Event[]) => boolean) => {
        while (!done(parse(out))) {
          assert.ok(!t.signal.aborted && child.exitCode === null, out + err)
          await sleep(20)
        }
        return parse(out)
      }
      const status = (id: string) => readBacklog(file).find(i => i.id === id)?.status

      const first = await until(e => withStatus(e, 'dispatched').length === 1)
      assert.deepEqual(idsOf(first, 'dispatched'), ['one', 'three'])
      const [refusal, ...more] = refusedIn(first)
      assert.deepEqual([refusal?.id, more], ['two', []])
      assert.match(refusal?.reason ?? '', /job two leases "scripts\/fast-test-timings\.json"/)
      assert.deepEqual(['one', 'two', 'three'].map(status), ['claimed', 'open', 'claimed'])

      change(file, 'two', { updatedAt: new Date().toISOString() }) // no change of content
      child.kill('SIGUSR1')
      const second = await until(e => withStatus(e, 'blocked').length === 1)
      assert.equal(withStatus(second, 'blocked')[0]?.reason, 'no-eligible-items')
      assert.equal(refusedIn(second).length, 1)
      assert.equal(status('two'), 'open')

      change(file, 'two', { files: ['notes/two.md'] })
      child.kill('SIGUSR1')
      const third = await until(e => withStatus(e, 'dispatched').length === 2)
      assert.deepEqual(idsOf(third, 'dispatched'), ['one', 'three', 'two'])
      assert.deepEqual([refusedIn(third).length, status('two')], [1, 'claimed'])
      assert.deepEqual(withStatus(third, 'error'), [])
    },
  )

  test('goes on to the next pass when a whole wave is refused', { timeout }, async t => {
    const recall = { track: 'recall' }
    const { env, file } = cliFixture(t, [
      row('recall-a', { ...recall, files: [TIMINGS] }),
      row('recall-b', { ...recall, files: ['AGENTS.md'] }),
      row('plain'),
    ])
    const r = await runNode(t, [DRAINER, '--once', '--dry-run', '--json'], env)
    assert.equal(r.code, 0, r.stdout + r.stderr)
    const events = parse(r.stdout)
    const refused = refusedIn(events)
    assert.deepEqual(refused.map(s => s.id).sort(), ['recall-a', 'recall-b'])
    assert.match(refused.find(s => s.id === 'recall-b')?.reason ?? '', /^AGENT_DOCS_NEON_ONLY/)
    assert.equal(withStatus(events, 'recall-lane-blocked')[0]?.reason, 'no-eligible-items')
    assert.deepEqual(idsOf(events, 'planned'), ['plain'])
    assert.ok(readBacklog(file).every(i => i.status === 'open'))
  })
})

/** A temp repo with `main`; `at` is the commit time. */
function repoFixture(t: TestContext) {
  const dir = tempDir(t)
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (args: readonly string[], at = '2026-12-01T00:00:00Z') => {
    const id = [
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@example.test',
      '-c',
      'commit.gpgsign=false',
    ]
    const env = { ...process.env, GIT_AUTHOR_DATE: at, GIT_COMMITTER_DATE: at }
    const r = spawnSync('git', ['-C', repo, ...id, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const commit = (files: readonly string[], at?: string) => {
    for (const file of files) {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      writeFileSync(join(repo, file), `${file}\n`)
    }
    git(['add', '-A'])
    git(['commit', '-qm', `add ${files.join(' ')}`], at)
    return git(['rev-parse', 'HEAD'])
  }
  git(['init', '-q', '-b', 'main'])
  copyFileSync(join(ROOT, MANIFEST), join(repo, MANIFEST))
  commit(['base.md'])
  /** A branch with one commit made `at`; returns its tip, and leaves `main` checked out. */
  const branch = (name: string, files: readonly string[], at?: string) => {
    git(['checkout', '-qb', name])
    const sha = commit(files, at)
    git(['checkout', '-q', 'main'])
    return sha
  }
  const land = (name: string) => git(['merge', '-q', '--no-ff', '-m', `Merge ${name}`, name])
  const env = { ...suiteStateEnv(dir), KOVO_POOL_LEASES_PATH: join(dir, 'leases.json') }
  return { dir, repo, env, branch, land }
}

describe('a refused wave', () => {
  function planner(t: TestContext) {
    const { dir, repo, env } = repoFixture(t)
    const node = {
      ...{ name: 'w1', host: 'w1', local: false, interactive: false, online: true },
      ...{ hasClaude: true, hasDocker: true, load1: 0, load5: 0, nproc: 64, diskAvailGb: 500 },
      ...{ memTotalKb: 256 * GB_KB, memAvailKb: 240 * GB_KB, heavyProcs: { total: 0 } },
    } as unknown as ProbedNode
    const config = { maxWip: 9, stateDir: dir, repoDir: repo, probe: async () => [node] }
    const planOf = (rows: readonly BacklogItem[]) => (keep: (id: string) => boolean) =>
      planWave(
        rows.filter(i => keep(i.id)),
        readDrainerFleet(env, [], repo),
        config,
      )
    const events: object[] = []
    return { dir, events, planOf, tickets: refusedTickets(repo, env, e => events.push(e)) }
  }

  test('stays a loud error when no single ticket is at fault', async t => {
    const { events, planOf, tickets } = planner(t)
    const plan = tickets.admit(
      () => true,
      async keep => {
        const decision = await planOf([row('one'), row('two')])(keep)
        assert.ok(decision.status === 'planned')
        const { manifest } = decision.wave
        const stray = { ...manifest.jobs[0]!, stream: 'stray', lease: [TIMINGS] }
        const jobs = [...manifest.jobs, stray]
        return { ...decision, wave: { ...decision.wave, manifest: { ...manifest, jobs } } }
      },
    )
    await assert.rejects(plan, KovoDispatchUsageError)
    assert.deepEqual([events, tickets.holds('one'), tickets.holds('two')], [[], false, false])
  })

  test('an empty brief holds only its ticket, until the text of the brief changes', async t => {
    const { dir, planOf, tickets } = planner(t)
    const briefPath = join(dir, 'brief.md')
    writeFileSync(briefPath, '\n')
    const rows = [row('one', { briefPath }), row('two')]
    const plan = await tickets.admit(() => true, planOf(rows))
    assert.ok(plan.status === 'planned')
    assert.deepEqual(
      plan.wave.items.map(i => i.id),
      ['two'],
    )
    assert.ok(plan.wave.manifestPath.endsWith('/two/wave.dag.json'))
    tickets.refresh(rows, [])
    assert.equal(tickets.holds('one'), true)
    writeFileSync(briefPath, 'Check the fixture contracts.\n')
    tickets.refresh(rows, [])
    assert.equal(tickets.holds('one'), false)
  })
})

describe('escalation tickets', () => {
  const file = (f: ReturnType<typeof repoFixture>, branch: string, sha: string) =>
    fileEscalationRow({
      ...{ repo: f.repo, env: f.env, branch, sha, leaseGlobs: [MANIFEST], at: STAMP },
      decision: { kind: 'escalate', reason: 'red_main_lock', detail: 'd' },
    })

  test('leave out regenerated files; with no other file there is no ticket', t => {
    const f = repoFixture(t)
    const mixed = f.branch('agents/mixed', [TIMINGS, 'notes/a.md'])
    assert.equal(file(f, 'agents/mixed', mixed).kind, 'filed')
    const only = f.branch('agents/only', [TIMINGS])
    assert.deepEqual(file(f, 'agents/only', only), { kind: 'none' })
    const rows = readBacklog(defaultBacklogPath(f.env))
    assert.deepEqual(
      rows.map(r => r.files),
      [['notes/a.md']],
    )
  })

  test('close when their branch lands after they were written, and only then', t => {
    const f = repoFixture(t)
    const after = '2026-12-16T00:00:00Z'
    const shas = {
      'agents/later': f.branch('agents/later', ['later.md'], after),
      'agents/before': f.branch('agents/before', ['before.md']),
      'agents/waiting': f.branch('agents/waiting', ['waiting.md'], after),
      'agents/owned': f.branch('agents/owned', ['owned.md'], after),
    }
    for (const name of ['agents/later', 'agents/before', 'agents/owned']) f.land(name)
    const id = (name: string) => name.replace('agents/', 't-')
    const rows = Object.entries(shas).map(([name, sha]) =>
      row(id(name), {
        ref: `orphan-repair-escalation:${name}@${sha}`,
        ...(name === 'agents/owned' ? { status: 'claimed', claimedBy: 'someone' } : {}),
      }),
    )
    // Only an escalation is judged by the branch in its ref.
    rows.push(row('t-other', { ref: `agents/later@${shas['agents/later']}` }))
    const backlog = store(f.dir, rows)
    const trainQueue = join(f.dir, 'absent-queue.json')
    const closed = [{ id: 't-later', sha: shas['agents/later'] }]
    const dry = reconcileMergedClaims(backlog, f.repo, { write: false, trainQueue })
    assert.deepEqual(dry.reconciled, closed)
    assert.ok(!readFileSync(backlog, 'utf8').includes('"done"'))
    const { reconciled } = reconcileMergedClaims(backlog, f.repo, { write: true, trainQueue })
    assert.deepEqual(reconciled, closed)
    const now = readBacklog(backlog)
    assert.deepEqual(Object.fromEntries(now.map(r => [r.id, r.status])), {
      ...{ 't-later': 'done', 't-before': 'open', 't-waiting': 'open' },
      ...{ 't-owned': 'claimed', 't-other': 'open' },
    })
    assert.equal(now.find(r => r.id === 't-later')?.landedSha, shas['agents/later'])
  })
})
