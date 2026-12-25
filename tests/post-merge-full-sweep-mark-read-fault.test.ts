/**
 * QA shift-left n13: a sweep-mark read that names no answer (a killed / unspawnable git, a corrupt notes ref) is a
 * typed `error`, never "no mark", and the landing hook fails closed on it: the sweep is ledgered as owed in the ONE
 * merge-train state dir. Only git's own exit 1 (no note on the object) is `none`. Real git on a temp repo; the kill
 * case is a PATH shim `git` that SIGKILLs itself.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fastForward } from '../scripts/lib/merge-batch-landing.mts'
import {
  NOTES_REF,
  readSweepMark,
  SCOPED_GATE_LANE,
} from '../scripts/lib/post-merge-full-sweep-mark.mts'

const ENV_KEYS = ['PATH', 'KOVO_GATE_STATE_DIR', 'KOVO_TMPDIR'] as const

/** The landing hook as the train reaches it: a published tip's `follow` stage ledgers the sweep on entry. */
const landed = (repo: string, sha: string) =>
  fastForward(repo, 'main', sha, sha, 'sweep mark', '', null, 'follow')

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sweep-mark-fault-'))
  const repo = join(dir, 'repo')
  const gateState = join(dir, 'gate-state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(gateState, { recursive: true })
  const saved = Object.fromEntries(ENV_KEYS.map(k => [k, process.env[k]]))
  process.env.KOVO_GATE_STATE_DIR = gateState
  process.env.KOVO_TMPDIR = join(dir, 'tmp')
  t.after(() => {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k]
      else process.env[k] = saved[k]
    }
    rmSync(dir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'base')
  const sha = git('rev-parse', 'HEAD')
  /** A `git` on PATH that SIGKILLs itself: the read ends with no exit status. */
  const killGit = () => {
    const bin = join(dir, 'bin')
    mkdirSync(bin, { recursive: true })
    writeFileSync(join(bin, 'git'), '#!/bin/sh\nkill -9 $$\n')
    chmodSync(join(bin, 'git'), 0o755)
    process.env.PATH = `${bin}:${saved.PATH ?? ''}`
  }
  return { dir, repo, gateState, git, sha, killGit }
}

test('no note on the tip (git exit 1) is none: an unmarked tip owes nothing', t => {
  const f = fixture(t)
  assert.deepEqual(readSweepMark(f.repo, f.sha), { kind: 'none' })
})

test('a valid note reads back as the mark', t => {
  const f = fixture(t)
  const mark = { lane: SCOPED_GATE_LANE, stateDir: f.gateState, baseSha: f.sha, fastLane: 'graph' }
  // Explicit identity: the hermetic fast-test env has no global git config.
  f.git(
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@t',
    'notes',
    `--ref=${NOTES_REF}`,
    'add',
    '-f',
    '-m',
    JSON.stringify(mark),
    f.sha,
  )
  assert.deepEqual(readSweepMark(f.repo, f.sha), { kind: 'mark', mark })
})

test('a corrupt notes ref (git exit 128) is a typed error, never none', t => {
  const f = fixture(t)
  const blob = spawnSync('git', ['hash-object', '-w', '--stdin'], {
    cwd: f.repo,
    input: 'not a notes tree\n',
    encoding: 'utf8',
  }).stdout.trim()
  f.git('update-ref', NOTES_REF, blob)
  const r = readSweepMark(f.repo, f.sha)
  assert.equal(r.kind, 'error', JSON.stringify(r))
  assert.match(r.kind === 'error' ? r.detail : '', /exited 128/)
})

test('a killed git read is a typed error, never none', t => {
  const f = fixture(t)
  f.killGit()
  const r = readSweepMark(f.repo, f.sha)
  assert.equal(r.kind, 'error', JSON.stringify(r))
  assert.match(r.kind === 'error' ? r.detail : '', /killed by SIGKILL/)
})

test('a landing whose mark cannot be read ledgers its sweep as owed (fail closed)', t => {
  const f = fixture(t)
  f.killGit()
  landed(f.repo, f.sha)
  const ledger = join(f.gateState, 'post-merge-full-sweep.jsonl')
  assert.ok(existsSync(ledger), 'the owed sweep is ledgered in the gate state dir')
  const rows = readFileSync(ledger, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l))
  assert.ok(
    rows.some(r => r.sha === f.sha && r.event === 'scheduled' && r.base === 'main'),
    JSON.stringify(rows),
  )
})

test('an unmarked landing ledgers nothing', t => {
  const f = fixture(t)
  landed(f.repo, f.sha)
  assert.equal(existsSync(join(f.gateState, 'post-merge-full-sweep.jsonl')), false)
})
