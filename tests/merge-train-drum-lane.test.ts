// @isolated: runCliInProcess changes cwd for each invocation.
/**
 * TOC-SYSTEMS-V2: b — merge-train drum lane. A `high` ticket tagged `{ kind: 'feeds', drumId }` claims in its own
 * lane (critical > active drum > high > normal > low) while its drum is the DBR engine's active drum
 * (`<gate state>/value-stream-drum.json`); spare drum-batch slots carry piggybacked highs then normals, which
 * merge-batch ejects first on a red gate. Hermetic: temp queue files / git repos, in-process CLIs for enqueue and
 * one queue-daemon drain.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { formatClaimLine, selectPriorityBatch } from '../scripts/lib/merge-train-priority.mts'
import {
  drumStateLine,
  readActiveDrum,
  resolveTicketDrum,
} from '../scripts/lib/merge-train-drum.mts'
import { leadsFirst, splitPiggybacked } from '../scripts/lib/merge-batch-piggyback.mts'
import { fastImportRepo, fixtureCommit, runFixtureDaemon } from './helpers/git-fixture-template.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mtq = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href)
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts/merge-batch.mjs')).href)

const daemon = await import(pathToFileURL(join(REPO_ROOT, 'scripts/merge-queue-daemon.mjs')).href)

function buildRepo(repo: string, branches: readonly string[], extra: Record<string, string> = {}) {
  const base = fixtureCommit('main', 'base', { 'README.md': 'base\n', ...extra }, { mark: 1 })
  const work = branches.map(b => fixtureCommit(b, b, { [`${b}.txt`]: b }, { from: ':1' }))
  fastImportRepo(base + work.join('') + 'done\n', repo)
}

const MIN = 60_000
const NOW = Date.parse('2026-12-15T10:00:00Z')
const at = (minAgo: number) => new Date(NOW - minAgo * MIN).toISOString()
const AGING = { boostMs: 20 * MIN, nowMs: NOW }
const sha = (i: number) => i.toString(16).padStart(40, 'a')
const feeds = (drumId: string) => ({ kind: 'feeds', drumId })
const names = (xs: readonly { branch: string }[]) => xs.map(e => e.branch)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'drum-test',
  GIT_AUTHOR_EMAIL: 'drum@test.local',
  GIT_COMMITTER_NAME: 'drum-test',
  GIT_COMMITTER_EMAIL: 'drum@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('selectPriorityBatch: drum lane', () => {
  const ready = [
    { branch: 'h1', sha: sha(1), priority: 'high', enqueuedAt: at(9) },
    { branch: 'n1', sha: sha(2), priority: 'normal', enqueuedAt: at(8) },
    { branch: 'd1', sha: sha(3), priority: 'high', drum: feeds('proof-gt'), enqueuedAt: at(7) },
    { branch: 'h2', sha: sha(4), priority: 'high', enqueuedAt: at(6) },
    { branch: 'd2', sha: sha(5), priority: 'high', drum: feeds('proof-gt'), enqueuedAt: at(5) },
    { branch: 'h3', sha: sha(6), priority: 'high', enqueuedAt: at(4) },
    { branch: 'n2', sha: sha(7), priority: 'normal', enqueuedAt: at(3) },
  ]

  test('active proof-gt: 2 drum + 3 high + 2 normal, max 6 -> drum lane, then highs, then 1 normal', () => {
    const sel = selectPriorityBatch(ready, null, 6, AGING, 'proof-gt')
    assert.equal(sel.kind, 'drum')
    assert.equal(sel.lane, 'drum')
    assert.deepEqual(names(sel.picked), ['d1', 'd2', 'h1', 'h2', 'h3', 'n1'])
    assert.deepEqual(names(sel.piggybacked), ['h1', 'h2', 'h3', 'n1'])
    assert.equal(
      formatClaimLine(sel.picked.slice(0, 4), sel, 0).replace(/^claimed .*? lane=/, 'lane='),
      'lane=drum drum=proof-gt n=4 (+2 high)',
    )
    assert.match(
      formatClaimLine(sel.picked, sel, 0),
      / lane=drum drum=proof-gt n=6 \(\+3 high \+1 normal\)$/,
    )
  })

  test('a ticket tagged discovery while proof-gt is active ranks as plain high', () => {
    const other = ready.map(e => (e.drum ? { ...e, drum: feeds('discovery') } : e))
    const sel = selectPriorityBatch(other, null, 6, AGING, 'proof-gt')
    assert.equal(sel.kind, 'priority')
    assert.equal(sel.lane, 'high')
    // E2L-BACKLOG a: the high lead's spare slot goes to the oldest normal (piggybacked).
    assert.deepEqual(names(sel.picked), ['h1', 'd1', 'h2', 'd2', 'h3', 'n1'])
    assert.deepEqual(names(sel.piggybacked), ['n1'])
  })

  test('no active drum -> selection identical to the untagged queue', () => {
    const untagged = ready.map(({ drum: _d, ...e }) => e)
    for (const last of [null, 'critical', 'high', 'normal'] as const) {
      const tagged = selectPriorityBatch(ready, last, 6, AGING, null)
      const plain = selectPriorityBatch(untagged, last, 6, AGING, null)
      assert.deepEqual(names(tagged.picked), names(plain.picked), `lastLane=${last}`)
      assert.equal(tagged.lane, plain.lane)
      assert.equal(tagged.kind, 'priority')
    }
  })

  test('a critical ticket takes the batch; after the oldest rider, drum feeders piggyback before plain highs', () => {
    const withP0 = [
      ...ready,
      { branch: 'c1', sha: sha(8), priority: 'critical', enqueuedAt: at(1) },
    ]
    const sel = selectPriorityBatch(withP0, 'drum', 4, AGING, 'proof-gt')
    assert.equal(sel.kind, 'priority')
    assert.equal(sel.lane, 'critical')
    // h1 is the oldest normal/high ticket: the P0 batch's rider (NORMAL-LANE-STARVE: a) rides first.
    assert.deepEqual(names(sel.picked), ['c1', 'h1', 'd1', 'd2'])
    assert.deepEqual(names(sel.piggybacked), ['h1', 'd1', 'd2'])
  })

  test('starvation guard + age boost: after a drum batch the lower lanes get their turn', () => {
    const sel = selectPriorityBatch(ready, 'drum', 6, AGING, 'proof-gt')
    assert.equal(sel.lane, 'high', 'the oldest ticket below the drum lane takes the next batch')
    const old = [
      { branch: 'n-old', sha: sha(9), priority: 'normal', enqueuedAt: at(50) }, // boosted to critical
      ...ready,
    ]
    assert.equal(selectPriorityBatch(old, null, 6, AGING, 'proof-gt').lane, 'critical')
  })
})

describe('drum state + ticket tags', () => {
  test('readActiveDrum never throws: missing / corrupt / wrong version / null / active', t => {
    const dir = tmp(t, 'kovo-drum-state-')
    const env = { ...process.env, KOVO_GATE_STATE_DIR: dir }
    const file = join(dir, 'value-stream-drum.json')
    assert.equal(drumStateLine(readActiveDrum(env)), 'DRUM_STATE_UNAVAILABLE reason=missing')
    writeFileSync(file, '{torn')
    assert.equal(drumStateLine(readActiveDrum(env)), 'DRUM_STATE_UNAVAILABLE reason=unreadable')
    writeFileSync(file, JSON.stringify({ version: 2, activeDrum: 'proof-gt' }))
    assert.equal(drumStateLine(readActiveDrum(env)), 'DRUM_STATE_UNAVAILABLE reason=bad_version')
    writeFileSync(file, JSON.stringify({ version: 1, activeDrum: null, updatedAt: at(0) }))
    assert.equal(drumStateLine(readActiveDrum(env)), 'DRUM_STATE_UNAVAILABLE reason=no_active_drum')
    writeFileSync(file, JSON.stringify({ version: 1, activeDrum: 'proof-gt', updatedAt: at(0) }))
    assert.deepEqual(readActiveDrum(env), { kind: 'active', drumId: 'proof-gt' })
    assert.equal(drumStateLine(readActiveDrum(env)), null)
  })

  test('enqueueBranch stores the tag on high tickets only', t => {
    const file = join(tmp(t, 'kovo-drum-q-'), 'merge-train-queue.json')
    const env = {
      ...process.env,
      KOVO_GATE_STATE_DIR: dirname(file),
      KOVO_STATE_DIR: dirname(file),
    }
    const enq = (ticket: Record<string, unknown>) =>
      mtq.enqueueBranch({ sha: sha(1), ...ticket }, { file, env })
    assert.deepEqual(
      enq({ branch: 'd1', priority: 'high', drum: 'proof-gt' }).drum,
      feeds('proof-gt'),
    )
    assert.deepEqual(
      enq({ branch: 'd1', sha: sha(2) }).drum,
      feeds('proof-gt'),
      'a lane-less re-enqueue keeps it',
    )
    assert.deepEqual(enq({ branch: 'd1', sha: sha(3), priority: 'normal' }).drum, { kind: 'none' })
    assert.throws(
      () => enq({ branch: 'n1', priority: 'normal', drum: 'proof-gt' }),
      /--drum proof-gt needs priority high \(got 'normal'\)/,
    )
    assert.throws(() => resolveTicketDrum('bad id!', 'high', null), /drum id must match/)
  })

  test("dequeueReadyBatch: state missing -> today's claim and one DRUM_STATE_UNAVAILABLE line", t => {
    const dir = tmp(t, 'kovo-drum-claim-')
    const file = join(dir, 'merge-train-queue.json')
    const env = { ...process.env, KOVO_GATE_STATE_DIR: dir, KOVO_STATE_DIR: dir }
    mtq.enqueueBranch({ branch: 'h1', sha: sha(1), priority: 'high' }, { file, env })
    mtq.enqueueBranch(
      { branch: 'd1', sha: sha(2), priority: 'high', drum: 'proof-gt' },
      { file, env },
    )
    mtq.enqueueBranch({ branch: 'n1', sha: sha(3) }, { file, env })
    const lines: string[] = []
    const write = process.stderr.write
    process.stderr.write = ((c: string) => (lines.push(String(c)), true)) as typeof write
    let claimed: { branch: string; drumLead: boolean }[]
    try {
      claimed = mtq.dequeueReadyBatch({ file, env, claimant: 1 })
    } finally {
      process.stderr.write = write
    }
    assert.deepEqual(
      names(claimed),
      ['h1', 'd1', 'n1'],
      'plain high lane, oldest first; n1 piggybacks',
    )
    // E2L-BACKLOG a: the high leads are flagged so merge-batch ejects the piggybacked normal first.
    assert.deepEqual(
      claimed.map(c => c.drumLead),
      [true, true, false],
    )
    const out = lines.join('')
    assert.equal(out.match(/DRUM_STATE_UNAVAILABLE reason=missing/g)?.length, 1, out)
    assert.doesNotMatch(out, /lane=drum/)
  })
})

describe('merge-batch: a drum batch ejects its piggybacked riders first', () => {
  test('leads derive from drumLeads; critical leads still win their own batch', () => {
    const o = { priorities: { d1: 'high', h1: 'high', n1: 'normal' }, drumLeads: ['d1'] }
    const members = [{ name: 'h1' }, { name: 'n1' }, { name: 'd1' }]
    assert.deepEqual(
      leadsFirst(members, o).map(b => b.name),
      ['d1', 'h1', 'n1'],
    )
    const split = splitPiggybacked(members, o)
    assert.equal(split.kind, 'eject')
    if (split.kind !== 'eject') return
    assert.equal(split.lane, 'drum')
    assert.deepEqual(
      split.piggybacked.map(b => b.name),
      ['h1', 'n1'],
    )
    assert.equal(splitPiggybacked(members, { ...o, drumLeads: [] }).kind, 'none')
  })

  test('drum + 2 piggybacked highs, one breaks the gate -> the drum lands, the bad high fails', async t => {
    const repo = tmp(t, 'kovo-drum-repo-')
    const stateDir = tmp(t, 'kovo-drum-mb-state-')
    const git = (...args: string[]) => {
      const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
    buildRepo(repo, ['d1', 'hGood', 'hBad'])
    const has = (ref: string, f: string) =>
      spawnSync('git', ['cat-file', '-e', `${ref}:${f}`], { cwd: repo, env: GIT_ENV }).status === 0
    const gate = async ({ tipSha, branches }: { tipSha: string; branches: readonly string[] }) => {
      // A solo rider gate holds until the drum lead is on main: the lead's landing never waits on a rider.
      if (branches.length === 1 && branches[0] !== 'd1')
        for (let i = 0; i < 200 && !has('main', 'd1.txt'); i++)
          await new Promise(r => setTimeout(r, 10))
      return has(tipSha, 'hBad.txt')
        ? { ok: false, logPath: '/tmp/drum-mock-gate.log' }
        : { ok: true }
    }
    const s = await mb.runMergeBatch(
      {
        repo,
        branches: ['hGood', 'd1', 'hBad'],
        base: 'main',
        remoteGate: 'off',
        stateDir,
        priorities: { d1: 'high', hGood: 'high', hBad: 'high' },
        drumLeads: ['d1'],
      },
      { kernelReview: () => ({ ok: true }), skipSync: true, gate },
    )
    const status = (b: string) =>
      (s.results as { branch: string; status: string }[]).find(r => r.branch === b)?.status
    assert.equal(status('d1'), 'MERGED')
    assert.equal(status('hGood'), 'MERGED')
    assert.equal(status('hBad'), 'GATE_FAILED')
    const first = git('rev-list', '--first-parent', '--reverse', 'main').split('\n')[1]!
    assert.ok(has(first, 'd1.txt') && !has(first, 'hGood.txt'), 'the drum lead lands first, alone')
  })
})

describe('queue CLI + daemon with real consume children', () => {
  function setup(t: TestContext, branches: readonly string[]) {
    const repo = tmp(t, 'kovo-drum-cli-repo-')
    const stateDir = tmp(t, 'kovo-drum-cli-state-')
    buildRepo(repo, branches, {
      'scripts/kernel-manifest.json': readFileSync(
        join(REPO_ROOT, 'scripts/kernel-manifest.json'),
        'utf8',
      ),
    })
    const env = {
      ...GIT_ENV,
      KOVO_TMPDIR: stateDir,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
      KOVO_GATE_CACHE_BYPASS: '1',
      KOVO_MERGE_BATCH_GATE_CMD: 'true',
      KOVO_NO_OPUS_REVIEW: '1',
      KOVO_MERGE_AUTO_PUSH: '0',
      KOVO_MERGE_AUTO_SYNC_FARM: '0',
      KOVO_POOL_OFF: '1',
    }
    // Match the script's rejection handler. cli() throws for invalid options before writing stderr.
    const queue = (argv: string[]) =>
      runCliInProcess(
        async args => {
          try {
            return await mtq.cli(args)
          } catch (error) {
            assert.ok(error instanceof Error)
            process.stderr.write(`merge-train-queue: ${error.message}\n`)
            return 1
          }
        },
        argv,
        { cwd: repo, env },
      )
    const drain = (args: string[]) => runFixtureDaemon(daemon.main, args, repo, env, t.signal)
    return { stateDir, queue, drain }
  }

  test('enqueue --drum x --priority normal is rejected before any ticket exists', async t => {
    const { queue } = setup(t, ['n1'])
    const r = await queue(['enqueue', '--branch', 'n1', '--drum', 'x', '--priority', 'normal'])
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, /--drum x needs priority high \(got 'normal'\)/)
    const status = await queue(['status'])
    assert.deepEqual(JSON.parse(status.stdout).entries, [])
  })

  test('daemon drain claims the active drum lane with its piggybacked highs', async t => {
    const { stateDir, queue, drain } = setup(t, ['h1', 'h2', 'd1', 'd2', 'l1'])
    writeFileSync(
      join(stateDir, 'value-stream-drum.json'),
      JSON.stringify({ version: 1, activeDrum: 'proof-gt', updatedAt: at(0) }),
    )
    const enqueue = async (b: string, ...extra: string[]) => {
      const r = await queue(['enqueue', '--branch', b, '--preflight-verified', ...extra])
      assert.equal(r.status, 0, r.stderr)
    }
    await enqueue('l1', '--priority', 'low')
    await enqueue('h1', '--priority', 'high')
    await enqueue('d1', '--priority', 'high', '--drum', 'proof-gt')
    await enqueue('h2', '--priority', 'p1')
    await enqueue('d2', '--priority', 'high', '--drum', 'proof-gt')
    const train = await drain(['--drain', '--branches', 'h1,h2,d1,d2,l1', '--json'])
    assert.equal(train.status, 0, train.stderr)
    const summary = JSON.parse(train.stdout) as { status: string; cycles: { merged: string[] }[] }
    assert.equal(summary.status, 'DRAINED')
    // The first claim is the drum lane + its piggybacked highs; the low ticket gates as the next head of the same
    // cycle (the pipeline stays open), never inside the drum batch.
    const firstClaim = /^merge-train-queue: claimed (.*)$/m.exec(train.stderr)?.[1] ?? ''
    const claimed = firstClaim
      .split(' ')
      .filter(c => c.includes('@'))
      .map(c => c.split('@')[0])
    assert.deepEqual(claimed.sort(), ['d1', 'd2', 'h1', 'h2'], train.stderr)
    assert.deepEqual([...summary.cycles[0]!.merged].sort(), ['d1', 'd2', 'h1', 'h2', 'l1'])
    assert.match(train.stderr, /lane=drum drum=proof-gt n=4 \(\+2 high\)/)
    assert.doesNotMatch(train.stderr, /DRUM_STATE_UNAVAILABLE/)
  })
})
