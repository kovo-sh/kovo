/**
 * QA bug-hunt b6536c6c8 (P1): a bare `ALREADY_ON_MAIN: <sha>` must never settle a job. The cited sha has to be a commit
 * made after the job's dispatch base (never the base or older main history) that touches the job's lease, and with no
 * `## Deliverable Check` manifest (or no lease) the outcome is `unverified` (exit 1), never `already_on_main`.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { classifyNoCommits, noCommitsResult } from '../scripts/lib/no-commits-outcome.mts'
import { classifyAside, commit, noCommitsFixture, sh } from './helpers/no-commits-fixture.ts'

const fixtures: Array<ReturnType<typeof noCommitsFixture>> = []
after(() => fixtures.forEach(f => f.dispose()))
const fresh = (f = noCommitsFixture()) => {
  fixtures.push(f)
  return f
}
const holdsB = { must_exist: [{ kind: 'file', path: 'src/b.ts' }], must_not_exist: [] }

// Side by side: every case owns its fixture directory and none changes process-wide state.
describe('ALREADY_ON_MAIN bare claim', { concurrency: true }, () => {
  it('citing the dispatch base itself (or older history) never settles, manifest or not', async () => {
    const f = fresh()
    for (const promptFile of [
      f.brief(null),
      f.brief({ must_exist: [{ kind: 'file', path: 'src/a.ts' }], must_not_exist: [] }),
    ]) {
      const out = await classifyNoCommits(
        f.job(promptFile, ['src/**']),
        `ALREADY_ON_MAIN: ${f.base}`,
        f.deps,
      )
      assert.equal(out.kind, 'empty_unexpected')
      assert.equal(noCommitsResult(out).exit, 1)
      assert.match(noCommitsResult(out).detail, /not a commit made after base/)
    }
  })

  it('a post-base main commit with no deliverable manifest is unverified, never ok', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'sibling lands b')
    const out = await classifyNoCommits(
      f.job(f.brief(null), ['src/b.ts']),
      `ALREADY_ON_MAIN: ${landed}`,
      f.deps,
    )
    assert.equal(out.kind, 'unverified')
    assert.deepEqual(noCommitsResult(out).exit, 1)
    assert.match(
      noCommitsResult(out).detail,
      /^unverified-already-on-main: .*no ## Deliverable Check/,
    )
  })

  it('a lease-less job cannot prove the lease touch: unverified', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'sibling lands b')
    const out = await classifyNoCommits(
      f.job(f.brief(holdsB), null),
      `ALREADY_ON_MAIN: ${landed}`,
      f.deps,
    )
    assert.equal(out.kind, 'unverified')
  })

  it('a post-base commit that touches none of the lease fails closed even when the manifest holds', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'docs/readme.md', 'hi\n', 'unrelated')
    commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'b')
    const out = await classifyNoCommits(
      f.job(f.brief(holdsB), ['src/b.ts']),
      `ALREADY_ON_MAIN: ${landed}`,
      f.deps,
    )
    assert.equal(out.kind, 'empty_unexpected')
    assert.match(noCommitsResult(out).detail, /touch no leased file/)
  })

  it('a post-base main commit touching the lease whose manifest holds on main settles exit 0', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'sibling lands b')
    const out = await classifyNoCommits(
      f.job(f.brief(holdsB), ['src/**']),
      `ALREADY_ON_MAIN: ${landed}`,
      f.deps,
    )
    assert.deepEqual(out, {
      kind: 'already_on_main',
      verifiedBy: 'cited_ancestor_and_deliverable',
      citedSha: landed,
    })
    assert.equal(noCommitsResult(out).exit, 0)
  })

  it('a CI heal claim is never trusted bare: no manifest, a red main, or a commit that fixed nothing', async t => {
    const f = fresh()
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'the fix')
    const later = commit(f.repo, 'src/c.ts', 'export const c = 3\n', 'not the fix')
    const claim = (promptFile: string, sha: string) =>
      classifyAside(t, {
        root: f.root,
        job: { ...f.job(promptFile, null), baseSha: later, alreadyFixedAfterSha: f.base },
        text: `ALREADY_ON_MAIN: ${sha}`,
        env: f.deps.env,
      })
    assert.equal((await claim(f.brief(holdsB), landed)).kind, 'already_on_main')
    assert.equal((await claim(f.brief(null), landed)).kind, 'unverified')
    const red = { must_exist: [{ kind: 'file', path: 'src/nope.ts' }], must_not_exist: [] }
    const stillRed = await claim(f.brief(red), landed)
    assert.equal(stillRed.kind, 'empty_unexpected')
    assert.match(noCommitsResult(stillRed).detail, /deliverable check failed/)
    const unrelated = await claim(f.brief(holdsB), later)
    assert.equal(unrelated.kind, 'empty_unexpected')
    assert.match(noCommitsResult(unrelated).detail, /already passes before it .*not the fix/)
  })

  /** A CI heal claim whose check runs `src/check.mjs` as a real exit command. */
  const healClaim = (
    t: TestContext,
    f: ReturnType<typeof noCommitsFixture>,
    failed: string,
    sha: string,
    cmd = [process.execPath, 'src/check.mjs'],
    env: Record<string, string> = {},
  ) =>
    classifyAside(t, {
      root: f.root,
      job: {
        ...f.job(f.brief({ exit_commands: [{ id: 'tests', cmd }] }), null),
        baseSha: sh(f.repo, 'rev-parse', 'main'),
        alreadyFixedAfterSha: failed,
      },
      text: `ALREADY_ON_MAIN: ${sha}`,
      env: { ...process.env, ...f.deps.env, ...env },
    })

  it('a CI heal never settles on a stream commit forked before the failed head; its merge commit can', async t => {
    const f = fresh()
    sh(f.repo, 'checkout', '-q', '-b', 'side')
    const side = commit(f.repo, 'src/fix.mjs', 'export const ok = true\n', 'stream commit')
    sh(f.repo, 'checkout', '-q', 'main')
    // Flake class: the check is green on the failed head itself, but its file is absent on the old fork point.
    const flaky = commit(f.repo, 'src/check.mjs', 'process.exit(0)\n', 'adds the flaky test')
    sh(f.repo, 'merge', '-q', '--no-ff', '--no-edit', 'side')
    const out = await healClaim(t, f, flaky, side)
    assert.equal(out.kind, 'empty_unexpected')
    assert.match(noCommitsResult(out).detail, /first parent .* does not contain failed head/)

    // TP twin: the same topology where the stream really fixed the red settles on the merge commit.
    const g = fresh()
    sh(g.repo, 'checkout', '-q', '-b', 'side')
    commit(g.repo, 'src/fix.mjs', 'export const ok = true\n', 'the fix')
    sh(g.repo, 'checkout', '-q', 'main')
    const red = commit(g.repo, 'src/check.mjs', "await import('./fix.mjs')\n", 'red')
    const unrelated = commit(g.repo, 'src/c.ts', 'export const c = 3\n', 'still red')
    sh(g.repo, 'merge', '-q', '--no-ff', '--no-edit', 'side')
    const merge = sh(g.repo, 'rev-parse', 'HEAD')
    assert.equal((await healClaim(t, g, red, merge)).kind, 'already_on_main')
    // Its parent is red and main is green, but the check is still red on the commit itself.
    assert.equal((await healClaim(t, g, red, unrelated)).kind, 'empty_unexpected')
  })

  it('a CI heal never reads a faulted parent run (kill, wrapped kill, timeout, spawn failure) as red', async t => {
    const f = fresh()
    const failed = commit(f.repo, 'src/other.ts', 'export const o = 1\n', 'failed head')
    // Green once src/b.ts exists; before that the run ends the way `mode` says.
    const body = `import { existsSync } from 'node:fs'
if (!existsSync('src/b.ts')) {
  const mode = process.argv[2]
  if (mode === 'kill') process.kill(process.pid, 'SIGKILL')
  if (mode === 'hang') setInterval(() => {}, 1000)
  else process.exitCode = Number(mode)
}
`
    commit(f.repo, 'src/check.mjs', body, 'check')
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'cited')
    // Each run owns a copy of the repo, so the runs overlap.
    const run = (mode: string, env = {}) =>
      healClaim(t, fresh(f.copy()), failed, landed, [process.execPath, 'src/check.mjs', mode], env)
    const observedRed = async () =>
      assert.equal((await run('1')).kind, 'already_on_main', 'an observed test failure is red')
    const faulted = (
      [
        ['kill', /killed by SIGKILL/, {}],
        ['137', /exit 137/, {}],
        ['hang', /timed out after/, { KOVO_DELIVERABLE_TIMEOUT_MS: '700' }],
      ] as const
    ).map(async ([mode, why, env]) => {
      const out = await run(mode, env)
      assert.equal(out.kind, 'empty_unexpected', mode)
      assert.match(noCommitsResult(out).detail, why)
    })
    await Promise.all([observedRed(), ...faulted])
    writeFileSync(join(f.repo, 'tool'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    sh(f.repo, 'add', '-A')
    sh(f.repo, 'commit', '-q', '-m', 'adds the tool')
    const spawn = await healClaim(t, f, failed, sh(f.repo, 'rev-parse', 'HEAD'), ['./tool'])
    assert.equal(spawn.kind, 'empty_unexpected')
    assert.match(noCommitsResult(spawn).detail, /spawn failed/)
  })

  it('a post-base commit that never reached main fails closed', async () => {
    const f = fresh()
    sh(f.repo, 'checkout', '-q', '-b', 'side')
    const side = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'side')
    sh(f.repo, 'checkout', '-q', 'main')
    const out = await classifyNoCommits(
      f.job(f.brief(holdsB), ['src/**']),
      `ALREADY_ON_MAIN: ${side}`,
      f.deps,
    )
    assert.equal(out.kind, 'empty_unexpected')
    assert.match(noCommitsResult(out).detail, /not an ancestor of main/)
  })
})
