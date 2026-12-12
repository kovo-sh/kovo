/**
 * scripts/merge-batch.mjs isolates a failed landing check (Docker boundary fidelity / early Layer-1 / tip worktree)
 * per member instead of blaming the whole group: the fault goes through the MAIN_RED / transient classification
 * first, then the group splits down to solo runs and only a member whose OWN solo landing fails is blamed.
 *
 * Hermetic: real temp git repo, injected gate / landing checks / base re-run. The last case drives the real
 * `runLandingChecks` (child git + bash lane loader) against an unreachable tip: an infra fault, never a lane verdict.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runLandingChecks } from '../scripts/lib/merge-batch-landing.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'landing-isolation-test',
  GIT_AUTHOR_EMAIL: 'landing@test.local',
  GIT_COMMITTER_NAME: 'landing-isolation-test',
  GIT_COMMITTER_EMAIL: 'landing@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

type Env = { repo: string; stateDir: string; git: (...a: string[]) => string }
type Row = { branch: string; status: string; note: string }
type LandingReq = { refs: string[]; baseSha: string; tipSha: string }
type LandingResult =
  | { ok: true; reason: '' }
  | { ok: false; fault: 'infra' | 'lane'; reason: string; logPath: string }

function setup(t: TestContext, branches: readonly string[]): Env {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-landing-iso-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-landing-iso-state-'))
  t.after(() => [repo, stateDir].forEach(d => rmSync(d, { recursive: true, force: true })))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  for (const b of branches) {
    git('checkout', '-q', '-b', b, 'main')
    mkdirSync(join(repo, 'src'), { recursive: true })
    writeFileSync(join(repo, 'src', `${b}.ts`), `export const ${b} = 1\n`)
    git('add', '-A')
    git('commit', '-q', '-m', `feat: ${b}`)
  }
  git('checkout', '-q', 'main')
  return { repo, stateDir, git }
}

async function runBatch(
  env: Env,
  branches: string[],
  landingChecks: (r: LandingReq) => Promise<LandingResult>,
  rerunOnBase = async () => ({ ok: true, failedCases: {}, error: '' }),
) {
  const s = await mb.runMergeBatch(
    {
      repo: env.repo,
      base: 'main',
      remoteGate: 'off',
      stateDir: env.stateDir,
      branches,
      opusReview: false,
    },
    {
      gate: async () => ({ ok: true }),
      kernelReview: () => ({ ok: true }),
      landingChecks,
      rerunOnBase,
      postMergeReview: () => ({ started: false, skipped: 'test' }),
      skipSync: true,
    },
  )
  const row = (b: string) => s.results.find((r: Row) => r.branch === b) as Row
  return { s, row }
}

const lane = (reason: string, logPath = ''): LandingResult => ({
  ok: false,
  fault: 'lane',
  reason,
  logPath,
})

describe('merge-batch isolates landing-check failures per member', () => {
  test('a lane failure caused by one member blames only that member; the rest land', async t => {
    const env = setup(t, ['good', 'bad'])
    const calls: string[][] = []
    const { s, row } = await runBatch(env, ['good', 'bad'], async ({ refs }) => {
      calls.push(refs)
      return refs.includes('bad')
        ? lane('docker boundary fidelity exited 1')
        : { ok: true, reason: '' }
    })
    assert.deepEqual(s.merged, ['good'])
    assert.equal(row('bad').status, 'GATE_FAILED')
    assert.match(row('bad').note, /docker boundary fidelity/)
    assert.deepEqual(calls[0], ['good', 'bad'], 'the group landing check ran first')
    assert.ok(
      calls.some(c => c.length === 1 && c[0] === 'bad'),
      'bad was blamed on its own solo landing',
    )
  })

  test('a transient infra fault on the group never blames: members re-gate and land', async t => {
    const env = setup(t, ['a', 'b'])
    let n = 0
    const { s } = await runBatch(env, ['a', 'b'], async () =>
      ++n === 1
        ? {
            ok: false,
            fault: 'infra',
            reason: 'landing checks: cannot check out deadbeef',
            logPath: '',
          }
        : { ok: true, reason: '' },
    )
    assert.deepEqual([...s.merged].sort(), ['a', 'b'])
  })

  test('a persistent infra fault leaves a solo member GATE_UNAVAILABLE, never GATE_FAILED', async t => {
    const env = setup(t, ['a', 'b'])
    const { row } = await runBatch(env, ['a', 'b'], async () => ({
      ok: false,
      fault: 'infra',
      reason: 'landing checks: BROKEN loader',
      logPath: '',
    }))
    for (const b of ['a', 'b'])
      assert.equal(row(b).status, 'GATE_UNAVAILABLE', `${b}: ${row(b).note}`)
    assert.equal(env.git('log', '-1', '--format=%s', 'main'), 'base')
  })

  test('a landing failure red on base too is MAIN_RED for the group, with no split', async t => {
    const env = setup(t, ['a', 'b'])
    const log = join(env.stateDir, 'landing.log')
    writeFileSync(log, 'FAIL tests/docker-boundary-fidelity.test.ts\n')
    const calls: string[][] = []
    const { row } = await runBatch(
      env,
      ['a', 'b'],
      async ({ refs }) => {
        calls.push(refs)
        return lane('docker boundary fidelity exited 1', log)
      },
      async () => ({
        ok: true,
        failedCases: { 'tests/docker-boundary-fidelity.test.ts': [] },
        error: '',
      }),
    )
    for (const b of ['a', 'b']) assert.equal(row(b).status, 'MAIN_RED')
    assert.equal(calls.length, 1, 'MAIN_RED never splits the group')
  })

  test('real runLandingChecks: an unreachable tip is an infra fault, not a lane failure', async t => {
    const env = setup(t, [])
    const base = env.git('rev-parse', 'main')
    const r = await runLandingChecks({
      repo: env.repo,
      baseSha: base,
      tipSha: 'f'.repeat(40),
      refs: ['x'],
      integration: false,
      stateDir: env.stateDir,
    })
    assert.equal(r.ok, false)
    assert.equal(!r.ok && r.fault, 'infra')
    assert.match(r.reason, /cannot check out/)
  })

  test('real runLandingChecks: a clean tip with no boundary diff passes', async t => {
    const env = setup(t, ['a'])
    const r = await runLandingChecks({
      repo: env.repo,
      baseSha: env.git('rev-parse', 'main'),
      tipSha: env.git('rev-parse', 'a'),
      refs: ['a'],
      integration: false,
      stateDir: env.stateDir,
    })
    assert.deepEqual(r, { ok: true, reason: '' })
  })
})
