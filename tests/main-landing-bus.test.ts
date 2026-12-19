/**
 * GENERALIZED-LANDING-BUS: a — append-only main-landings.jsonl bus + declarative detached subscriber dispatch.
 * Real files under a scratch dir, real detached children (a `node -e` marker writer), and the real CLI process.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'
import { announceMainLanding } from '../scripts/lib/merge-batch-landing.mts'
import {
  appendMainLandingEvent,
  dispatchMainLandingSubscribers,
  loadMainLandingSubscribers,
  type MainLandingEvent,
  type MainLandingSubscriber,
  publishMainLanding,
  readMainLandingEventsSince,
  subscriberMatches,
} from '../scripts/lib/main-landing-bus.mts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts', 'main-landing-bus.mts')

function scratch(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-landing-bus-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function event(over: Partial<MainLandingEvent> = {}): MainLandingEvent {
  return {
    schemaVersion: 1,
    sha: 'a'.repeat(40),
    branch: 'agents/recall-foo',
    stream: 'recall-foo',
    priority: 'p1',
    changedFiles: ['scripts/lib/x.mts'],
    touchesKernel: false,
    mergedAt: '2026-12-14T10:00:00.000Z',
    ...over,
  }
}

/** A detached subscriber that appends `<sha>|<stream>` from its landing env to `marker`. */
function markerSub(
  id: string,
  marker: string,
  over: Partial<MainLandingSubscriber> = {},
): MainLandingSubscriber {
  const script =
    "require('fs').appendFileSync(process.argv[1], process.env.KOVO_LANDING_SHA + '|' + " +
    "JSON.parse(process.env.KOVO_LANDING_EVENT_JSON).stream + '\\n')"
  return {
    id,
    enabled: true,
    match: {},
    command: [process.execPath, '-e', script, marker],
    ...over,
  }
}

async function waitForLines(path: string, n: number): Promise<string[]> {
  for (let i = 0; i < 300; i++) {
    if (existsSync(path)) {
      const lines = readFileSync(path, 'utf8')
        .split('\n')
        .filter(l => l.length > 0)
      if (lines.length >= n) return lines.sort()
    }
    await new Promise(r => setTimeout(r, 10))
  }
  throw new Error(`subscriber marker ${path} never reached ${n} line(s)`)
}

const quiet = (): void => {}

test('append writes mode-0600 JSONL; cursor reader returns only events after the cursor', t => {
  const dir = scratch(t)
  const log = join(dir, 'nested', 'kovo', 'main-landings.jsonl')
  appendMainLandingEvent(event({ sha: 'sha1' }), log)
  appendMainLandingEvent(event({ sha: 'sha2', batchId: 'b-1' }), log)
  appendMainLandingEvent(event({ sha: 'sha3' }), log)
  assert.equal(statSync(log).mode & 0o777, 0o600)
  const lines = readFileSync(log, 'utf8').trimEnd().split('\n')
  assert.equal(lines.length, 3)
  assert.equal(JSON.parse(lines[1] as string).batchId, 'b-1')

  const all = readMainLandingEventsSince(undefined, log)
  assert.equal(all.cursor, 'none')
  assert.deepEqual(
    all.events.map(e => e.sha),
    ['sha1', 'sha2', 'sha3'],
  )
  const since = readMainLandingEventsSince('sha1', log)
  assert.equal(since.cursor, 'found')
  assert.deepEqual(
    since.events.map(e => e.sha),
    ['sha2', 'sha3'],
  )
  assert.deepEqual(readMainLandingEventsSince('sha3', log).events, [])
  const missing = readMainLandingEventsSince('gone', log)
  assert.equal(missing.cursor, 'missing')
  assert.equal(missing.events.length, 3)

  writeFileSync(
    log,
    `${readFileSync(log, 'utf8')}{torn\n${JSON.stringify({ ...event(), extra: 1 })}\n`,
  )
  assert.deepEqual(readMainLandingEventsSince(undefined, log).malformedLines, [4, 5])
  assert.equal(readMainLandingEventsSince(undefined, join(dir, 'absent.jsonl')).events.length, 0)
  assert.throws(
    () => appendMainLandingEvent({ ...event(), priority: 'urgent' } as never, log),
    /priority/,
  )
})

test('subscriber matching ANDs priorities, pathPrefixes, touchesKernel and streamPrefixes', () => {
  const e = event({
    priority: 'p0',
    changedFiles: ['src/server/a.ts', 'docs/x.md'],
    touchesKernel: true,
  })
  assert.equal(subscriberMatches({}, e), true)
  assert.equal(subscriberMatches({ priorities: ['p0', 'p1'] }, e), true)
  assert.equal(subscriberMatches({ priorities: ['p2'] }, e), false)
  assert.equal(subscriberMatches({ pathPrefixes: ['scripts/', 'src/server/'] }, e), true)
  assert.equal(subscriberMatches({ pathPrefixes: ['worker/'] }, e), false)
  assert.equal(subscriberMatches({ touchesKernel: true }, e), true)
  assert.equal(subscriberMatches({ touchesKernel: false }, e), false)
  assert.equal(subscriberMatches({ streamPrefixes: ['recall-'] }, e), true)
  assert.equal(subscriberMatches({ streamPrefixes: ['qa-'] }, e), false)
  assert.equal(subscriberMatches({ priorities: ['p0'], streamPrefixes: ['qa-'] }, e), false)
})

test('dispatch spawns matching subscribers detached with landing env and enforces cooldownSec', async t => {
  const dir = scratch(t)
  const statePath = join(dir, 'state.json')
  const now = new Date('2026-12-14T10:00:00.000Z')
  const subs = [
    markerSub('fires', join(dir, 'fires.out'), { cooldownSec: 60 }),
    markerSub('other-stream', join(dir, 'other.out'), { match: { streamPrefixes: ['qa-'] } }),
    markerSub('off', join(dir, 'off.out'), { enabled: false }),
  ]
  const first = dispatchMainLandingSubscribers(event(), {
    subscribers: subs,
    statePath,
    now: () => now,
    log: quiet,
  })
  assert.deepEqual(
    first.outcomes.map(o => o.kind),
    ['spawned', 'no_match', 'disabled'],
  )
  assert.deepEqual(await waitForLines(join(dir, 'fires.out'), 1), [`${'a'.repeat(40)}|recall-foo`])
  assert.equal(statSync(statePath).mode & 0o777, 0o600)

  const burst = dispatchMainLandingSubscribers(event({ sha: 'b'.repeat(40) }), {
    subscribers: subs,
    statePath,
    now: () => new Date(now.getTime() + 30_000),
    log: quiet,
  })
  assert.deepEqual(burst.outcomes[0], { id: 'fires', kind: 'cooldown', remainingSec: 30 })
  const later = dispatchMainLandingSubscribers(event(), {
    subscribers: subs,
    statePath,
    now: () => new Date(now.getTime() + 61_000),
    log: quiet,
  })
  assert.equal(later.outcomes[0]?.kind, 'spawned')
})

test('dispatch is fail-open on missing binaries, bad cwd, broken hooks and invalid rules', t => {
  const dir = scratch(t)
  const logs: string[] = []
  const log = (line: string): void => void logs.push(line)
  const report = dispatchMainLandingSubscribers(event(), {
    subscribers: [
      { id: 'missing-bin', enabled: true, match: {}, command: [join(dir, 'no-such-binary')] },
      {
        id: 'bad-cwd',
        enabled: true,
        match: {},
        command: [process.execPath, '-e', '0'],
        cwd: join(dir, 'nope'),
      },
    ],
    statePath: join(dir, 'state.json'),
    log,
  })
  assert.deepEqual(
    report.outcomes.map(o => o.kind),
    ['spawn_failed', 'spawn_failed'],
  )
  assert.ok(
    logs.some(l => l.includes('missing-bin')),
    logs.join('\n'),
  )

  const hooksPath = join(dir, 'hooks.json')
  writeFileSync(hooksPath, '{not json')
  const broken = dispatchMainLandingSubscribers(event(), {
    hooksPath,
    statePath: join(dir, 's.json'),
    log,
  })
  assert.equal(broken.source.kind, 'unreadable')
  assert.deepEqual(broken.outcomes, [])
  const missing = dispatchMainLandingSubscribers(event(), { hooksPath: join(dir, 'x.json'), log })
  assert.equal(missing.source.kind, 'missing')

  writeFileSync(
    hooksPath,
    JSON.stringify({
      subscribers: [
        { id: 'ok', enabled: false, match: { priorities: ['p0'] }, command: ['true'] },
        { id: 'empty-list', enabled: true, match: { pathPrefixes: [] }, command: ['true'] },
        { id: 'bad-priority', enabled: true, match: { priorities: ['urgent'] }, command: ['true'] },
        { id: 'no-cmd', enabled: true, match: {}, command: [] },
        { id: 'ok', enabled: true, match: {}, command: ['true'] },
      ],
    }),
  )
  const loaded = loadMainLandingSubscribers(hooksPath)
  assert.deepEqual(
    loaded.subscribers.map(s => s.id),
    ['ok'],
  )
  assert.equal(loaded.invalid.length, 4)

  const unwritable = join(dir, 'file-not-dir')
  writeFileSync(unwritable, '')
  const published = publishMainLanding(event(), {
    logPath: join(unwritable, 'main-landings.jsonl'),
    subscribers: [],
    statePath: join(dir, 'p.json'),
    log,
  })
  assert.equal(published.append.kind, 'append_failed')
  assert.deepEqual(published.dispatch.outcomes, [])
})

function cli(home: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, HOME: home, KOVO_STATE_DIR: join(home, 'state') },
    timeout: 10_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

test('CLI publish / --dry-run / tail --json / hooks --list run end to end', async t => {
  const home = scratch(t)
  const kovoDir = join(home, 'state')
  mkdirSync(kovoDir, { recursive: true })
  const marker = join(home, 'kernel.out')
  writeFileSync(
    join(kovoDir, 'main-landing-hooks.json'),
    JSON.stringify({
      subscribers: [markerSub('kernel-watch', marker, { match: { touchesKernel: true } })],
    }),
  )
  const kernelFile = (
    JSON.parse(readFileSync(join(ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
      files: string[]
    }
  ).files[0] as string

  const dry = cli(
    home,
    'publish',
    '--sha',
    'd1',
    '--branch',
    'agents/qa-x',
    '--priority',
    'p0',
    '--dry-run',
    '--files',
    `${kernelFile},docs/a.md`,
  )
  assert.equal(dry.code, 0, dry.stderr)
  const dryOut = JSON.parse(dry.stdout)
  assert.equal(dryOut.event.touchesKernel, true)
  assert.equal(dryOut.event.stream, 'qa-x')
  assert.deepEqual(dryOut.wouldFire, ['kernel-watch'])
  assert.equal(existsSync(join(kovoDir, 'main-landings.jsonl')), false)

  for (const sha of ['s1', 's2']) {
    const pub = cli(home, 'publish', '--sha', sha, '--branch', 'agents/qa-x', '--files', kernelFile)
    assert.equal(pub.code, 0, pub.stderr)
  }
  assert.deepEqual(await waitForLines(marker, 2), ['s1|qa-x', 's2|qa-x'])
  const tail = cli(home, 'tail', '--since', 's1', '--json')
  assert.equal(tail.code, 0, tail.stderr)
  const tailOut = JSON.parse(tail.stdout)
  assert.equal(tailOut.cursor, 'found')
  assert.deepEqual(
    tailOut.events.map((e: MainLandingEvent) => e.sha),
    ['s2'],
  )
  assert.equal(
    cli(home, 'tail', '--limit', '1').stdout.includes(' s2 normal qa-x kernel files=1'),
    true,
  )

  const hooks = cli(home, 'hooks', '--list', '--json')
  assert.equal(hooks.code, 0, hooks.stderr)
  assert.deepEqual(
    JSON.parse(hooks.stdout).subscribers.map((s: MainLandingSubscriber) => s.id),
    ['kernel-watch'],
  )

  assert.equal(cli(home, 'publish', '--sha', 'x').code, 2)
  assert.equal(cli(home, 'publish', '--sha', 'x', '--branch', 'b', '--priority', 'urgent').code, 2)
  assert.equal(cli(home, 'bogus').code, 2)
})

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'bus-test',
  GIT_AUTHOR_EMAIL: 'bus@test.local',
  GIT_COMMITTER_NAME: 'bus-test',
  GIT_COMMITTER_EMAIL: 'bus@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const KERNEL_MANIFEST = readFileSync(join(ROOT, 'scripts/kernel-manifest.json'), 'utf8')
const KERNEL_FILE = (JSON.parse(KERNEL_MANIFEST) as { files: string[] }).files[0] as string

/** Scratch repo on `main` carrying this checkout's kernel manifest (the merge-batch R3-05 lane reads it). */
function landingRepo(t: { after: (fn: () => void) => void }) {
  const repo = scratch(t)
  const git = (...args: string[]): string => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string): string => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(join(repo, f, '..'), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit(
    {
      'README.md': 'base\n',
      'scripts/kernel-manifest.json': KERNEL_MANIFEST,
    },
    'base',
  )
  return { repo, git, commit }
}

test('merge-batch landing hook publishes one schema-v1 event per landed ticket and fires subscribers', async t => {
  const { repo, git, commit } = landingRepo(t)
  const oldSha = git('rev-parse', 'main')
  // agents/fix-a fast-forwards (two commits, one kernel file); agents/feat-b lands as a merge commit on top.
  git('checkout', '-q', '-b', 'agents/fix-a')
  commit({ [KERNEL_FILE]: 'k\n' }, 'a1')
  const aSha = commit({ 'docs/a.md': 'a\n' }, 'a2')
  git('checkout', '-q', '-b', 'agents/feat-b', oldSha)
  const bSha = commit({ 'scripts/b.mts': 'b\n' }, 'b1')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--ff-only', aSha)
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/feat-b (merge batch)', bSha)
  const tip = git('rev-parse', 'main')

  const dir = scratch(t)
  const marker = join(dir, 'fired.out')
  const logPath = join(dir, 'state', 'main-landings.jsonl')
  const paths = {
    logPath,
    hooksPath: join(dir, 'state', 'hooks.json'),
    statePath: join(dir, 'state', 'hooks-state.json'),
  }
  const opts = {
    subscribers: [markerSub('kernel-only', marker, { match: { touchesKernel: true } })],
    log: () => {},
  }
  const out = announceMainLanding(
    {
      repo,
      base: 'main',
      oldSha,
      newSha: tip,
      tickets: [
        { name: 'agents/feat-b', sha: bSha, priority: 'normal' },
        { name: 'agents/fix-a', sha: aSha, priority: 'critical' },
      ],
      mergedAt: '2026-12-14T12:00:00.000Z',
    },
    paths,
    opts,
  )
  assert.equal(out.kind, 'published')
  const tail = readMainLandingEventsSince(undefined, logPath)
  assert.deepEqual(tail.malformedLines, [])
  assert.deepEqual(tail.events, [
    {
      schemaVersion: 1,
      sha: tip,
      branch: 'agents/feat-b',
      stream: 'feat-b',
      priority: 'normal',
      changedFiles: ['scripts/b.mts'],
      touchesKernel: false,
      mergedAt: '2026-12-14T12:00:00.000Z',
      batchId: tip,
    },
    {
      schemaVersion: 1,
      sha: aSha,
      branch: 'agents/fix-a',
      stream: 'fix-a',
      priority: 'p0',
      changedFiles: ['docs/a.md', KERNEL_FILE].sort(),
      touchesKernel: true,
      mergedAt: '2026-12-14T12:00:00.000Z',
      batchId: tip,
    },
  ])
  assert.deepEqual(await waitForLines(marker, 1), [`${aSha}|fix-a`])

  // Fail-open: a non-main base publishes nothing; an unplaceable ticket is reported, never thrown.
  const req = { repo, oldSha, newSha: tip, mergedAt: '2026-12-14T12:00:00.000Z' }
  const ticket = { name: 'agents/x', sha: bSha, priority: 'high' } as const
  assert.deepEqual(
    announceMainLanding({ ...req, base: 'agents/c1-cutover', tickets: [ticket] }, paths, opts),
    {
      kind: 'not_main',
      base: 'agents/c1-cutover',
    },
  )
  const stray = announceMainLanding(
    { ...req, base: 'main', tickets: [{ ...ticket, sha: oldSha }] },
    paths,
    opts,
  )
  assert.equal(stray.kind, 'unpublished')
  assert.equal(readMainLandingEventsSince(undefined, logPath).events.length, 2)
})

test('a real merge-batch.mjs landing appends to main-landings.jsonl and spawns the configured subscriber', async t => {
  const { repo, git, commit } = landingRepo(t)
  git('checkout', '-q', '-b', 'agents/qa-y')
  const head = commit({ 'docs/y.md': 'y\n' }, 'y')
  git('checkout', '-q', 'main')
  const state = scratch(t)
  const marker = join(state, 'fired.out')
  writeFileSync(
    join(state, 'main-landing-hooks.json'),
    JSON.stringify({
      subscribers: [markerSub('docs-watch', marker, { match: { pathPrefixes: ['docs/'] } })],
    }),
  )
  const r = await spawnAsync(
    t,
    process.execPath,
    [join(ROOT, 'scripts', 'merge-batch.mjs'), 'agents/qa-y', '--remote-gate', 'off', '--json'],
    {
      cwd: repo,
      signal: t.signal,
      env: {
        ...GIT_ENV,
        KOVO_TMPDIR: state,
        KOVO_GATE_STATE_DIR: state,
        KOVO_STATE_DIR: state,
        KOVO_GATE_CACHE_BYPASS: '1',
        KOVO_MERGE_BATCH_GATE_CMD: 'true',
        KOVO_NO_OPUS_REVIEW: '1',
        KOVO_MERGE_AUTO_PUSH: '0',
        KOVO_MERGE_AUTO_SYNC_FARM: '0',
        KOVO_POOL_OFF: '1',
      },
    },
  )
  assert.equal(r.status, 0, r.stderr)
  assert.equal(git('rev-parse', 'main'), head)
  const events = readMainLandingEventsSince(undefined, join(state, 'main-landings.jsonl')).events
  assert.deepEqual(
    events.map(e => [
      e.sha,
      e.branch,
      e.stream,
      e.priority,
      e.changedFiles,
      e.touchesKernel,
      e.batchId,
    ]),
    [[head, 'agents/qa-y', 'qa-y', 'normal', ['docs/y.md'], false, head]],
  )
  assert.deepEqual(await waitForLines(marker, 1), [`${head}|qa-y`])
})
