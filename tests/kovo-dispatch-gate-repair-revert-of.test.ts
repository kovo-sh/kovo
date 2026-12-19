/**
 * scripts/lib/kovo-dispatch-gate-repair.mts `repairNamedStaleDeletions` — a STALE_REVERT bounce that only deletes
 * paths the branch's own commit messages name gets a `Revert-of: <landing>` commit and a clean re-check; an unnamed
 * deletion (the 2026-12-13 silently deleted tests class) or a restored older blob stops with the ref untouched.
 * Real temp git repos, plus kovo-dispatch-dag.mjs `runAutoRepair` wiring ($0 re-merge, no LLM round).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { repairNamedStaleDeletions } from '../scripts/lib/kovo-dispatch-gate-repair.mts'
import { findStaleReverts } from '../scripts/lib/stale-revert-guard.mts'

type RunAutoRepair = (row: object, deps: Record<string, unknown>) => Promise<Record<string, any>>
const { runAutoRepair } = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as { runAutoRepair: RunAutoRepair }

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'gr-test',
  GIT_AUTHOR_EMAIL: 'gr@test.local',
  GIT_COMMITTER_NAME: 'gr-test',
  GIT_COMMITTER_EMAIL: 'gr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-gate-repair-revert-of-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const prev = { ...process.env }
  Object.assign(process.env, GIT_ENV) // commit-tree inside the repair reads the identity from the environment
  t.after(() => {
    for (const k of Object.keys(GIT_ENV)) if (!(k in prev)) delete process.env[k]
    Object.assign(process.env, prev)
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string | null>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      if (c === null) rmSync(join(repo, f))
      else {
        mkdirSync(dirname(join(repo, f)), { recursive: true })
        writeFileSync(join(repo, f), c)
      }
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  const land = (name: string, files: Record<string, string | null>) => {
    git('switch', '-q', '-c', `agents/${name}`, 'main')
    commit(files, `work on ${name}`)
    git('switch', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge agents/${name} (merge batch)`, `agents/${name}`)
    return git('rev-parse', 'HEAD')
  }
  const branch = (name: string, files: Record<string, string | null>, msg: string) => {
    git('switch', '-q', '-c', name, 'main')
    const sha = commit(files, msg)
    git('switch', '-q', 'main')
    return sha
  }
  git('init', '-q', '-b', 'main')
  commit({ 'src/x.ts': 'v1\n' }, 'root')
  return { repo, git, land, branch }
}

const flagged = (repo: string, tip: string) => {
  const v = findStaleReverts({ repo, target: 'main', tip })
  assert.equal(v.kind, 'conclusive')
  return v.kind === 'conclusive' ? v.value.map(f => f.path) : []
}

test('a deletion its commit message names gets a Revert-of commit and the re-check passes', t => {
  const { repo, git, land, branch } = setup(t)
  const landing = land('csrf', { 'src/cross-site-csrf.ts': 'export const csrf = 1\n' })
  const tip = branch(
    'agents/origin',
    { 'src/cross-site-csrf.ts': null, 'src/cross-site-origin.ts': 'export const origin = 2\n' },
    'feat: replace cross-site-csrf.ts with the origin server check',
  )
  assert.deepEqual(flagged(repo, tip), ['src/cross-site-csrf.ts'])
  const said: string[] = []
  const r = repairNamedStaleDeletions({
    repo,
    target: 'main',
    branch: 'agents/origin',
    say: l => said.push(l),
  })
  assert.equal(r.kind, 'revert_of', JSON.stringify(r))
  const head = git('rev-parse', 'refs/heads/agents/origin')
  assert.equal(r.kind === 'revert_of' && r.commit, head)
  assert.equal(git('rev-parse', `${head}^`), tip)
  assert.equal(git('rev-parse', `${head}^{tree}`), git('rev-parse', `${tip}^{tree}`))
  assert.match(git('log', '-1', '--format=%B', head), new RegExp(`^Revert-of: ${landing}$`, 'm'))
  assert.deepEqual(flagged(repo, head), [])
  assert.deepEqual(said, [
    `[kovo-dispatch] AUTO_REPAIR_REVERT_OF path=src/cross-site-csrf.ts landing=${landing}`,
  ])
})

test('an unnamed deletion of a recently added test still stops and leaves the ref alone', t => {
  const { repo, git, land, branch } = setup(t)
  land('add-test', { 'tests/guard.test.ts': 'test\n' })
  // `guard.test.tsx` and `my-guard.test.ts` are different tokens: neither names the deleted file.
  const tip = branch(
    'agents/sloppy',
    { 'tests/guard.test.ts': null, 'src/x.ts': 'v9\n' },
    'fix: tidy my-guard.test.ts and guard.test.tsx',
  )
  const said: string[] = []
  const r = repairNamedStaleDeletions({
    repo,
    target: 'main',
    branch: 'agents/sloppy',
    say: l => said.push(l),
  })
  assert.equal(r.kind, 'stop')
  assert.match(
    r.kind === 'stop' ? r.detail : '',
    /named by no branch commit message: tests\/guard\.test\.ts/,
  )
  assert.equal(git('rev-parse', 'refs/heads/agents/sloppy'), tip)
  assert.deepEqual(said, [])
})

test('restoring older content still stops even when the message names the path', t => {
  const { repo, git, land, branch } = setup(t)
  land('v2', { 'src/x.ts': 'v2\n' })
  const tip = branch('agents/stale', { 'src/x.ts': 'v1\n' }, 'fix: restore src/x.ts')
  const r = repairNamedStaleDeletions({
    repo,
    target: 'main',
    branch: 'agents/stale',
    say: () => {},
  })
  assert.equal(r.kind, 'stop')
  assert.match(r.kind === 'stop' ? r.detail : '', /restores superseded content/)
  assert.equal(git('rev-parse', 'refs/heads/agents/stale'), tip)
  assert.deepEqual(flagged(repo, tip), ['src/x.ts'])
})

test('runAutoRepair: a named-deletion stale-revert bounce re-merges for $0 instead of AUTO_REPAIR_STOP', async t => {
  const { repo, land, branch } = setup(t)
  land('csrf', { 'src/cross-site-csrf.ts': 'export const csrf = 1\n' })
  branch(
    'agents/origin',
    { 'src/cross-site-csrf.ts': null },
    'chore: delete src/cross-site-csrf.ts',
  )
  const said: string[] = []
  const remerged: string[][] = []
  const row = {
    stream: 'origin',
    mode: 'implement',
    branch: 'agents/origin',
    exit: 1,
    detail: 'merge-failed',
    merge: {
      exit: 1,
      line: 'pre-enqueue: FAIL reason=stale-revert elapsed_ms=1',
      summary: 'STALE_REVERT src/cross-site-csrf.ts',
      preEnqueueReason: 'stale-revert',
      preEnqueueFailedFiles: ['src/cross-site-csrf.ts'],
    },
  }
  const out = await runAutoRepair(row, {
    attempts: 1,
    rebase: async () => assert.fail('a $0 Revert-of commit never rebases'),
    remerge: async (r: { branch: string }) => {
      const tip = spawnSync('git', ['-C', repo, 'rev-parse', `refs/heads/${r.branch}`], {
        encoding: 'utf8',
      })
      remerged.push(flagged(repo, tip.stdout.trim()))
      return { exit: 0, detail: null, merge: { exit: 0 } }
    },
    redispatch: async () => assert.fail('no LLM round for a named deletion'),
    reformat: async () => null,
    kernelScope: { touchesKernel: false },
    branchFiles: () => ({ kind: 'known', files: ['src/cross-site-csrf.ts'] }),
    deriveLease: () => assert.fail('no bounded round'),
    mainRedLocked: () => false,
    revertNamedDeletions: () =>
      repairNamedStaleDeletions({
        repo,
        target: 'main',
        branch: 'agents/origin',
        say: l => said.push(l),
      }),
    say: (l: string) => said.push(l),
  })
  assert.equal(out.exit, 0)
  assert.deepEqual(remerged, [[]])
  assert.ok(
    said.some(l => l.includes('AUTO_REPAIR_REVERT_OF path=src/cross-site-csrf.ts')),
    said.join('\n'),
  )
  assert.ok(!said.some(l => l.includes('AUTO_REPAIR_STOP')), said.join('\n'))
})

test('runAutoRepair: an unnamed deletion skips the Revert-of repair and still stops', async t => {
  const { repo, land, branch } = setup(t)
  land('add-test', { 'tests/guard.test.ts': 'test\n' })
  branch('agents/sloppy', { 'tests/guard.test.ts': null }, 'refactor: cleanup')
  const said: string[] = []
  const out = await runAutoRepair(
    {
      stream: 'sloppy',
      mode: 'implement',
      branch: 'agents/sloppy',
      exit: 1,
      detail: 'merge-failed',
      merge: {
        exit: 1,
        line: 'pre-enqueue: FAIL reason=stale-revert elapsed_ms=1',
        summary: [
          'STALE_REVERT tests/guard.test.ts',
          'worker-gate: FAILED_PHASES=static: superseded-content revert guard (pre-enqueue)',
        ].join('\n'),
        preEnqueueReason: 'stale-revert',
        preEnqueueFailedFiles: ['tests/guard.test.ts'],
      },
    },
    {
      attempts: 1,
      rebase: async () => assert.fail('no rebase'),
      remerge: async () => assert.fail('no re-merge for an unnamed deletion'),
      redispatch: async () => assert.fail('no repair round'),
      reformat: async () => null,
      kernelScope: { touchesKernel: false },
      branchFiles: () => ({ kind: 'known', files: ['tests/guard.test.ts'] }),
      deriveLease: () => assert.fail('no bounded round'),
      mainRedLocked: () => false,
      revertNamedDeletions: () =>
        repairNamedStaleDeletions({
          repo,
          target: 'main',
          branch: 'agents/sloppy',
          say: l => said.push(l),
        }),
      say: (l: string) => said.push(l),
    },
  )
  assert.equal(out.exit, 1)
  assert.ok(
    said.some(l => l.includes('AUTO_REPAIR_REVERT_OF_SKIPPED job=sloppy')),
    said.join('\n'),
  )
  assert.ok(
    said.some(l => l.includes('AUTO_REPAIR_STOP job=sloppy')),
    said.join('\n'),
  )
})
