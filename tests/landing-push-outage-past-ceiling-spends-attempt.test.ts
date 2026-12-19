/**
 * A landing push origin keeps refusing (auth / offline) is a free `environment` re-queue only within the registered
 * `landingPushOutageMaxMs` (run-safety-budgets merge-gate leaf). The incident keeps the outage's start: a later
 * consume run's refusal never re-stamps the carried incident's `at`. Past the ceiling, every refused landing is
 * LANDING_PUSH_OUTAGE_EXHAUSTED: a `violation` (spends a re-queue attempt, so tickets end terminal instead of cycling
 * through gates for the whole outage), said once per run and ledgered on the incident.
 * Real git processes: the origin remote points at a path with no repository (push + fetch fail as `transport`).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  LANDING_PUSH_OUTAGE_EXHAUSTED,
  createLandingPublisher,
  defaultRunHook,
} from '../scripts/lib/merge-batch-publish.mts'
import {
  readLandingPushIncident,
  recordLandingPushIncident,
} from '../scripts/lib/merge-batch-push-incident.mts'
import { MERGE_GATE_HANG_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-merge-gate.ts'

const MAX_MS = MERGE_GATE_HANG_BUDGETS.landingPushOutageMaxMs
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'outage-test',
  GIT_AUTHOR_EMAIL: 'outage@test.local',
  GIT_COMMITTER_NAME: 'outage-test',
  GIT_COMMITTER_EMAIL: 'outage@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function repoWithDeadOrigin(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-push-outage-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  mkdirSync(stateDir)
  const git = (...args: string[]) =>
    spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
  spawnSync('git', ['init', '-q', '-b', 'main', repo], { env: GIT_ENV })
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('remote', 'add', 'origin', join(root, 'no-such-origin.git'))
  const sha = git('rev-parse', 'HEAD').stdout.trim()
  return { repo, stateDir, sha, git }
}

function publisher(env: ReturnType<typeof repoWithDeadOrigin>, now: number) {
  const said: string[] = []
  const pub = createLandingPublisher({
    repo: env.repo,
    stateDir: env.stateDir,
    base: 'main',
    push: true,
    now: () => now,
    say: l => said.push(l),
    warn: l => said.push(`warn: ${l}`),
    startSync: () => {},
    onLanded: () => assert.fail('a refused landing never settles landed'),
    run: defaultRunHook,
    timeoutMs: 10_000,
    revParse: ref => {
      const r = env.git('rev-parse', '--verify', '--quiet', ref)
      return r.status === 0 ? r.stdout.trim() : ''
    },
    isAncestor: (a, b) => env.git('merge-base', '--is-ancestor', a, b).status === 0,
  })
  return { pub, said }
}

const landing = (sha: string, group: number) => ({
  group,
  sha,
  branches: [`agents/s${group}`],
  passedAt: 0,
})

/** An incident an earlier consume run ledgered `ageMs` before `now`. */
function carried(stateDir: string, now: number, ageMs: number): string {
  const at = new Date(now - ageMs).toISOString()
  recordLandingPushIncident(stateDir, {
    reason: 'transport',
    base: 'main',
    sha: 'c'.repeat(40),
    branches: ['agents/earlier'],
    detail: 'git push origin main rc=128',
    at,
  })
  return at
}

test('within the ceiling: a free remote re-queue, and the carried outage start is kept', t => {
  const env = repoWithDeadOrigin(t)
  const now = Date.parse('2026-12-15T03:00:00.000Z')
  const since = carried(env.stateDir, now, 10 * 60_000)
  const { pub, said } = publisher(env, now)
  const out = pub.land(landing(env.sha, 1), () => ({ ok: true }))
  assert.equal(out.kind, 'not_published')
  assert.equal(out.kind === 'not_published' && out.outcome.kind, 'infra_fault')
  assert.equal(
    readLandingPushIncident(env.stateDir)?.at,
    since,
    'the outage start is never re-stamped',
  )
  assert.ok(!said.some(l => l.includes(LANDING_PUSH_OUTAGE_EXHAUSTED)), said.join('\n'))
})

test('past landingPushOutageMaxMs: violation (spends an attempt), said once, ledgered on the incident', t => {
  const env = repoWithDeadOrigin(t)
  const now = Date.parse('2026-12-15T03:00:00.000Z')
  const since = carried(env.stateDir, now, MAX_MS + 60_000)
  const { pub, said } = publisher(env, now)
  const first = pub.land(landing(env.sha, 1), () => ({ ok: true }))
  const second = pub.land(landing(env.sha, 2), () =>
    assert.fail('no landing check behind an incident'),
  )
  for (const out of [first, second]) {
    assert.equal(out.kind, 'not_published')
    if (out.kind !== 'not_published') return
    assert.equal(out.outcome.kind, 'violation', JSON.stringify(out.outcome))
    if (out.outcome.kind === 'violation')
      assert.match(out.outcome.note, /LANDING_PUSH_OUTAGE_EXHAUSTED/)
  }
  const lines = said.filter(l => l.startsWith(LANDING_PUSH_OUTAGE_EXHAUSTED))
  assert.equal(lines.length, 1, said.join('\n'))
  assert.match(lines[0], new RegExp(`since=${since} ceiling_ms=${MAX_MS}`))
  const ledgered = readLandingPushIncident(env.stateDir)
  assert.equal(ledgered?.at, since)
  assert.ok(ledgered?.detail.startsWith(LANDING_PUSH_OUTAGE_EXHAUSTED), ledgered?.detail)
})
