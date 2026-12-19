/**
 * LANDING-BUS-STATE-DIR: a merge run with its own state dir announces its landing under THAT dir. The real
 * merge-batch CLI lands a branch with `KOVO_GATE_STATE_DIR=<run>` while HOME points at a fake host whose
 * `~/.config/kovo` holds a sentinel main-landings.jsonl and a landing-hooks file: the row lands in `<run>`, the
 * host log stays byte-identical, and only the run's own subscriber fires (never the host's).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import test from 'node:test'
import { mainLandingPathsIn, readMainLandingEventsSince } from '../scripts/lib/main-landing-bus.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const GIT_ENV = {
  GIT_AUTHOR_NAME: 'bus-test',
  GIT_AUTHOR_EMAIL: 'bus@test.local',
  GIT_COMMITTER_NAME: 'bus-test',
  GIT_COMMITTER_EMAIL: 'bus@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** A hooks file whose one catch-all subscriber appends the landed sha to `marker`. */
function writeHooks(hooksPath: string, id: string, marker: string): void {
  const code =
    "require('node:fs').appendFileSync(process.argv[1], process.env.KOVO_LANDING_SHA + '\\n')"
  const sub = { id, enabled: true, match: {}, command: [process.execPath, '-e', code, marker] }
  writeFileSync(hooksPath, `${JSON.stringify({ subscribers: [sub] })}\n`)
}

test('a temp-state merge run writes its landing row under its state dir and fires no host subscriber', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-bus-state-dir-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, runState, home] = ['repo', 'run-state', 'home'].map(d => join(root, d)) as [
    string,
    string,
    string,
  ]
  const hostState = join(home, '.config', 'kovo')
  for (const d of [repo, runState, hostState]) mkdirSync(d, { recursive: true })

  const git = (...args: string[]): string => {
    const r = spawnSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, ...GIT_ENV },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  const manifest = readFileSync(join(ROOT, 'scripts', 'kernel-manifest.json'), 'utf8')
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), manifest)
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/b1')
  writeFileSync(join(repo, 'b1.txt'), '1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work on b1')
  git('checkout', '-q', 'main')

  // The fake host: a sentinel landing log + a hooks file that would fire a subscriber on any landing.
  const host = mainLandingPathsIn(hostState)
  const sentinel = '{"sentinel":"host landing log, never written by a temp-state run"}\n'
  writeFileSync(host.logPath, sentinel)
  const hostMarker = join(root, 'host-subscriber.out')
  writeHooks(host.hooksPath, 'host-hook', hostMarker)
  seedThisHostTrainRecord(hostState)
  // The run's own hooks file: the positive control that dispatch ran before the host marker is checked.
  const run = mainLandingPathsIn(runState)
  const runMarker = join(root, 'run-subscriber.out')
  writeHooks(run.hooksPath, 'run-hook', runMarker)

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...GIT_ENV,
    HOME: home,
    KOVO_TMPDIR: runState,
    KOVO_GATE_STATE_DIR: runState,
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_BATCH_GATE_CMD: 'test -f b1.txt',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_MERGE_AUTO_PUSH: '0',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_POOL_OFF: '1',
  }
  delete env.KOVO_STATE_DIR // the announcer's old fallback root resolves to the fake host's ~/.config/kovo
  const r = await spawnAsync(
    t,
    process.execPath,
    [join(ROOT, 'scripts', 'merge-batch.mjs'), 'agents/b1', '--remote-gate', 'off', '--json'],
    { cwd: repo, env, signal: t.signal },
  )
  assert.equal(r.status, 0, r.stderr)
  const tip = git('rev-parse', 'main')
  assert.ok(existsSync(join(repo, 'b1.txt')), 'agents/b1 landed on main')

  const landed = readMainLandingEventsSince(undefined, run.logPath)
  assert.deepEqual(landed.malformedLines, [])
  assert.deepEqual(
    landed.events.map(e => [e.branch, e.sha]),
    [['agents/b1', tip]],
  )
  assert.equal(readFileSync(host.logPath, 'utf8'), sentinel, 'host landing log untouched')

  for (let i = 0; i < 200 && !existsSync(runMarker); i += 1) await delay(25)
  assert.equal(readFileSync(runMarker, 'utf8'), `${tip}\n`, 'the run-state subscriber fired')
  assert.equal(existsSync(hostMarker), false, 'no subscriber started from the host hooks file')
  assert.equal(existsSync(host.statePath), false, 'host hooks cooldown state untouched')
})
