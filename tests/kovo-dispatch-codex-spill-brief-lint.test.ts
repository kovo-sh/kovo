/**
 * QA bug hunt 6ade5bfd5: a remote codex job carries an Opus-medium headroom-spill variant (codex-headroom-spill), so
 * its brief can run on the Claude backend. The dispatcher must lint the brief for every model that actually runs,
 * after the spill decision: the `claudeOnly` rules apply whenever the plan may carry a spill (whatever the live quota
 * tier at lint time, since every later re-plan re-reads it), and only then.
 * Real-process: spawns scripts/kovo-dispatch.mjs --dry-run (a faithful brief-lint pre-check) against an env registry.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import { CODEX_SPILL_MODEL, jobRunModels } from '../scripts/lib/codex-headroom-spill.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-spill-brief-lint-')))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}
const STATE_DIR = fresh('state') // hermetic: never ~/.config/kovo

/** Trips only the Claude-backend `real-advisory-id` rule (claudeOnly); codex-backend lint passes it. */
const CLAUDE_ONLY_BRIEF = 'Rename the fixture CVE-2024-12345 in the pool node uptime script.\n'
const RULE = 'real-advisory-id'

/** Unattested control plane, attested remote, plus a non-reserved remote: the codex job carries a spill. */
const SPILL_POOL = [
  { name: 'local', codexAttested: false },
  { name: 'omarchy', codexAttested: true },
  { name: 'kw-1' },
]
/** Same, minus the non-reserved remote: nowhere to spill. */
const NO_SPILL_NODE_POOL = [
  { name: 'local', codexAttested: false },
  { name: 'omarchy', codexAttested: true },
]
/** Attested local: codex stays local and never spills. */
const LOCAL_CODEX_POOL = [{ name: 'local', codexAttested: true }, { name: 'kw-1' }]

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  })

/** A Claude usage snapshot classified `r305_only` (weekly < priority floor): only lane 0 (r305-review) is admitted. */
const R305_ONLY_QUOTA = {
  buckets: [
    { group: 'Claude', window: 'weekly', remainingPct: 1, resetAt: '2999-01-01T00:00:00Z' },
  ],
}

async function dryRun(t: TestContext, nodes: unknown[], model = 'sol', quota: unknown = null) {
  const root = fresh('repo-root')
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const stateDir = quota === null ? STATE_DIR : fresh('quota-state')
  if (quota !== null) writeFileSync(join(stateDir, 'usage-quota.json'), JSON.stringify(quota))
  const brief = join(root, 'brief.md')
  writeFileSync(brief, CLAUDE_ONLY_BRIEF)
  const args = [
    '--stream',
    'cx',
    '--prompt-file',
    brief,
    '--model',
    model,
    '--mode',
    'research',
    '--out',
    'o.md',
  ]
  const r = await spawnAsync(t, process.execPath, [KOVO_DISPATCH, ...args, '--dry-run'], {
    cwd: repo,
    env: {
      ...process.env,
      KOVO_STATE_DIR: stateDir,
      KOVO_POOL_OFF: '',
      CI: '',
      KOVO_COMPUTE_POOL: JSON.stringify(nodes),
    },
    signal: t.signal,
  })
  const out = JSON.parse(r.stdout) as {
    jobs: Record<string, any>[]
    briefLint: Record<string, any>
  }
  return { code: r.status, stderr: r.stderr, job: out.jobs[0], lint: out.briefLint.jobs[0] }
}

const ruleIds = (lint: Record<string, any>) =>
  (lint.findings ?? []).map((f: { id: string }) => f.id)

describe('codex headroom spill: the brief is linted for the model that actually runs', () => {
  it('a remote codex job with an Opus spill variant gets the Claude-backend rules (dry run exits 2)', async t => {
    const r = await dryRun(t, SPILL_POOL)
    assert.equal(r.job.backend, 'codex')
    assert.equal(
      r.job.runBatchJob.spill?.to,
      `${CODEX_SPILL_MODEL}-medium`,
      'the plan carries the spill',
    )
    assert.equal(r.lint.status, 'fail', r.stderr)
    assert.ok(ruleIds(r.lint).includes(RULE), JSON.stringify(r.lint))
    assert.equal(r.code, 2)
  })

  it('no spill node: the job only ever runs as codex, so the claudeOnly rules stay off', async t => {
    const r = await dryRun(t, NO_SPILL_NODE_POOL)
    assert.equal(r.job.runBatchJob.spill, undefined)
    assert.equal(r.lint.status, 'pass', JSON.stringify(r.lint))
    assert.equal(r.code, 0, r.stderr)
  })

  it('attested local codex never spills: claudeOnly rules stay off', async t => {
    const r = await dryRun(t, LOCAL_CODEX_POOL)
    assert.equal(r.job.runBatchJob.spill, undefined)
    assert.equal(r.lint.status, 'pass', JSON.stringify(r.lint))
    assert.equal(r.code, 0, r.stderr)
  })

  it('a Claude job keeps the Claude-backend rules regardless of the pool', async t => {
    const r = await dryRun(t, LOCAL_CODEX_POOL, 'opus')
    assert.equal(r.lint.status, 'fail')
    assert.ok(ruleIds(r.lint).includes(RULE))
  })

  // pmr-fddb250dbdb5: the plan re-reads the quota tier later (DAG node start, auto-resume, re-plans); a tier
  // recovery would attach a spill to a brief linted codex-only. The lint assumes the lane admits the spill.
  it('Claude lane quota-excluded: no Opus spill in the plan, yet the brief still gets the Claude rules', async t => {
    const r = await dryRun(t, SPILL_POOL, 'sol', R305_ONLY_QUOTA)
    assert.equal(r.job.backend, 'codex')
    assert.deepEqual(
      r.job.runBatchJob.nodes,
      undefined,
      'no spill: no attested-only nodes scope either',
    )
    assert.equal(r.job.runBatchJob.spill, undefined, 'never launches as Opus through the spill')
    assert.ok(
      !r.job.runBatchJob.cmd.includes(`--model ${CODEX_SPILL_MODEL}`),
      r.job.runBatchJob.cmd,
    )
    assert.equal(r.lint.status, 'fail', 'lint must not depend on the quota tier read at lint time')
    assert.ok(ruleIds(r.lint).includes(RULE), JSON.stringify(r.lint))
    assert.equal(r.code, 2)
  })

  it('jobRunModels: one spill decision shared with codexSpillFields', () => {
    const remote = { kind: 'remote', nodes: ['omarchy'] }
    const reg = [
      { name: 'local', local: true },
      { name: 'omarchy', codexAttested: true },
      { name: 'kw-1' },
    ]
    const open = { kernel: false, claudeQuotaAdmitted: true }
    assert.deepEqual(jobRunModels('sol', remote, open, reg), ['sol', CODEX_SPILL_MODEL])
    assert.deepEqual(
      jobRunModels('sol', remote, { ...open, kernel: true }, reg),
      ['sol'],
      'kernel lanes never switch models',
    )
    assert.deepEqual(
      jobRunModels('sol', remote, { ...open, claudeQuotaAdmitted: false }, reg),
      ['sol'],
      'a quota-excluded Claude lane never spills',
    )
    assert.deepEqual(jobRunModels('sol', { kind: 'local' }, open, reg), ['sol'])
    assert.deepEqual(jobRunModels('sol', remote, open, reg.slice(0, 2)), ['sol'])
  })
})
