/**
 * Landing publisher outage start (systemic-044430d18c): only a carried TRANSPORT incident dates a transport outage, and
 * any push that reaches origin clears the ledgered incident. Fake push via the `run` hook; real incident ledger on disk,
 * and a real commit to push, because the push guard reads it first.
 */
import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import './helpers/private-sources.ts'
import {
  type HookResult,
  type Landing,
  LANDING_PUSH_OUTAGE_EXHAUSTED,
  createLandingPublisher,
} from '../scripts/lib/merge-batch-publish.mts'
import {
  type LandingPushIncident,
  readLandingPushIncident,
  recordLandingPushIncident,
} from '../scripts/lib/merge-batch-push-incident.mts'

delete process.env.KOVO_LANDING_PUSH_OUTAGE_MAX_MS
const HOUR_MS = 3_600_000
const NOW = Date.parse('2026-12-24T12:00:00.000Z')
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const REPO = mkdtempSync(join(tmpdir(), 'landing-outage-repo-'))
dirs.push(REPO)
const git = (...args: string[]) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args], {
    ...{ cwd: REPO, encoding: 'utf8' },
  }).trim()
git('init', '-q', '-b', 'main')
git('commit', '-q', '--allow-empty', '-m', 'landing')
const LANDING_SHA = git('rev-parse', 'HEAD')

const stateDirWith = (carried: LandingPushIncident | null) => {
  const d = mkdtempSync(join(tmpdir(), 'landing-outage-start-'))
  dirs.push(d)
  if (carried) recordLandingPushIncident(d, carried)
  return d
}

/** `push`: 'ok' pushes; 'transport' fails with no ref status and an unreachable fetch. */
const publisher = (stateDir: string, push: 'ok' | 'transport') => {
  const said: string[] = []
  const run = (_cmd: string, args: readonly string[]): HookResult => {
    if (push === 'ok') return { status: 0, stdout: '', stderr: '' }
    const what = args[0] === 'push' ? 'fatal: unable to access origin' : 'fatal: could not read'
    return { status: 128, stdout: '', stderr: what }
  }
  const pub = createLandingPublisher({
    repo: REPO,
    stateDir,
    base: 'main',
    push: true,
    now: () => NOW,
    say: l => void said.push(l),
    warn: l => void said.push(l),
    startSync: () => {},
    onLanded: () => {},
    run,
    timeoutMs: 1000,
    revParse: () => '',
    isAncestor: () => false,
  })
  return { pub, said }
}

const landing: Landing = { group: 1, sha: LANDING_SHA, branches: ['agents/x'], passedAt: NOW }
const ff = () => ({ ok: true }) as never
const incident = (reason: LandingPushIncident['reason'], at: number): LandingPushIncident => ({
  reason,
  base: 'main',
  sha: 'b'.repeat(40),
  branches: ['agents/old'],
  detail: 'earlier run',
  at: new Date(at).toISOString(),
})

test('a carried push_protection incident from > 1h ago never dates a fresh transport outage', () => {
  const dir = stateDirWith(incident('push_protection', NOW - 2 * HOUR_MS))
  const { pub, said } = publisher(dir, 'transport')
  const out = pub.land(landing, ff)
  assert.equal(out.kind, 'not_published')
  assert.ok(out.kind === 'not_published' && out.outcome.kind !== 'violation', JSON.stringify(out))
  assert.ok(!said.some(l => l.startsWith(LANDING_PUSH_OUTAGE_EXHAUSTED)), said.join('\n'))
  const ledgered = readLandingPushIncident(dir)
  assert.equal(ledgered?.reason, 'transport')
  assert.equal(ledgered?.at, new Date(NOW).toISOString())
})

test('a transport outage carried across runs still ages from its own first refusal', () => {
  const first = new Date(NOW - 2 * HOUR_MS).toISOString()
  const dir = stateDirWith(incident('transport', NOW - 2 * HOUR_MS))
  const { pub, said } = publisher(dir, 'transport')
  const out = pub.land(landing, ff)
  assert.ok(out.kind === 'not_published' && out.outcome.kind === 'violation', JSON.stringify(out))
  assert.ok(said.some(l => l.startsWith(LANDING_PUSH_OUTAGE_EXHAUSTED)))
  assert.equal(readLandingPushIncident(dir)?.at, first)
})

test('a check of ours that could not run spends no attempt, however long it has been so', t => {
  const dir = stateDirWith(incident('push_guard_fault', NOW - 2 * HOUR_MS))
  const sources = process.env.KOVO_PRIVATE_SOURCES
  process.env.KOVO_PRIVATE_SOURCES = join(dir, 'none.json')
  t.after(() => void (process.env.KOVO_PRIVATE_SOURCES = sources))
  const { pub, said } = publisher(dir, 'ok')
  for (const branches of [['agents/x'], ['agents/y']]) {
    const out = pub.land({ ...landing, branches }, ff)
    assert.ok(out.kind === 'not_published' && out.outcome.kind === 'infra_fault', out.kind)
  }
  assert.ok(!said.some(l => l.startsWith(LANDING_PUSH_OUTAGE_EXHAUSTED)), said.join('\n'))
  assert.equal(readLandingPushIncident(dir)?.reason, 'push_guard_fault')
})

test('a successful push clears a carried incident', () => {
  const dir = stateDirWith(incident('push_protection', NOW - 2 * HOUR_MS))
  const { pub, said } = publisher(dir, 'ok')
  assert.equal(pub.land(landing, ff).kind, 'landed')
  assert.equal(readLandingPushIncident(dir), null)
  assert.ok(said.some(l => l.startsWith('LANDING_PUSH_UNBLOCKED reason=push_protection')))
})

test('a push reaching origin clears an incident this run ledgered (no carried incident at start)', () => {
  const dir = stateDirWith(null)
  const said: string[] = []
  let refuse = true
  const pub = createLandingPublisher({
    repo: REPO,
    stateDir: dir,
    base: 'main',
    push: true,
    now: () => NOW,
    say: l => void said.push(l),
    warn: l => void said.push(l),
    startSync: () => {},
    onLanded: () => {},
    run: (_c, args): HookResult => ({
      status: refuse && args[0] === 'push' ? 1 : 0,
      stdout: '',
      stderr: refuse && args[0] === 'push' ? ' ! [remote rejected] a -> main (push declined)' : '',
    }),
    timeoutMs: 1000,
    revParse: () => '',
    isAncestor: () => false,
  })
  const two: Landing = { ...landing, branches: ['agents/x', 'agents/y'] }
  assert.equal(pub.land(two, ff).kind, 'content_refused')
  assert.equal(readLandingPushIncident(dir)?.reason, 'push_protection')
  // merge-batch's split re-landing of a refused member reaches origin: the ledger clears.
  refuse = false
  assert.equal(pub.land({ ...landing, branches: ['agents/y'] }, ff).kind, 'landed')
  assert.equal(readLandingPushIncident(dir), null)
})
