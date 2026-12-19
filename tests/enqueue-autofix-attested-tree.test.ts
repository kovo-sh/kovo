// ENQUEUE-AUTOFIX-ATTEST: the merge train is the ONE generated-JSON path, and the pre-enqueue receipt attests the tree
// the train gates.
//  - enqueue creates no autofix commit when only the timing seed (or a regen row) would change: the ticket sha is the
//    worker's own tip, and a kernel diff never runs the manifest generator at enqueue;
//  - the attested tree is the train-normalized merged tree (pre-enqueue-merged-commit.mts `trainNormalizedCommit`,
//    the same `normalizeGeneratedTip` merge-batch `buildTip` runs), so it equals the tree the train composes for the
//    enqueued sha, fast-forward and merge-commit tips alike;
//  - a one-branch batch on an unmoved main hits the exact-tree cache; a test-adding branch's tree is never folded (the
//    train never re-syncs the timing seed), so its attested tree is the raw merged tree.
// Hermetic temp git repos, the real autofix pass, the real normalizer, receipt writer and cache lookup.
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { runEnqueueAutofix } from '../scripts/lib/enqueue-autofix.mts'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'
import { normalizeGeneratedTip } from '../scripts/lib/merge-train-generated-reset.mts'
import { mergedCommit, trainNormalizedCommit } from '../scripts/lib/pre-enqueue-merged-commit.mts'
import {
  lookupTreeAttestations,
  recordPreEnqueuePass,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const PASSING = "import test from 'node:test'\ntest('ok', () => {})\n"
const MANIFEST = 'scripts/kernel-manifest.json'
const seedJson = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`
type Files = Record<string, string>

function fixture(t: TestContext, main: Files) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-attested-tree-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_CACHE_BYPASS: '',
  }
  const gitDep = (cwd: string, args: string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env })
    return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
  }
  const git = (...args: string[]) => {
    const r = gitDep(repo, args)
    assert.equal(r.code, 0, `git ${args.join(' ')}`)
    return r.stdout
  }
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(repo, 'node_modules'))
  git('init', '-q', '-b', 'main')
  commit({ '.gitignore': '/node_modules\n', ...main }, 'base')
  const branch = (name: string, files: Files, rm: readonly string[] = []) => {
    git('checkout', '-q', '-b', `agents/${name}`, 'main')
    if (rm.length) git('rm', '-q', ...rm)
    const tip = commit(files, name)
    git('checkout', '-q', 'main')
    return tip
  }
  const autofix = (name: string, extra: Files = {}) => {
    const lines: string[] = []
    const r = runEnqueueAutofix({
      repoRoot: repo,
      branch: `agents/${name}`,
      sha: null,
      git: gitDep,
      env: { ...env, ...extra },
      say: l => lines.push(l),
    })
    return { r, lines }
  }
  const treeGit: TreeGit = (cwd, args) => {
    const r = gitDep(cwd, args)
    return { ok: r.code === 0, out: r.stdout }
  }
  return { repo, env, git, gitDep, commit, branch, autofix, treeGit }
}
type Fixture = ReturnType<typeof fixture>

const SEEDED_MAIN: Files = {
  'scripts/worker-gate.sh': '#!/bin/sh\nexit 0\n',
  'tests/a.test.ts': PASSING,
  'tests/b.test.ts': PASSING,
  'tests/c.test.ts': PASSING,
  [TIMINGS_SEED_REL]: seedJson({
    'tests/a.test.ts': 300,
    'tests/b.test.ts': 900,
    'tests/c.test.ts': 100,
  }),
}

/** The pre-enqueue producer path for `ticket`: merged onto main, train-normalized, receipt recorded. */
function attest(f: Fixture, name: string, ticket: string) {
  const main = f.git('rev-parse', 'main')
  const merged = mergedCommit(f.gitDep, f.repo, main, ticket)
  assert.ok('sha' in merged, JSON.stringify(merged))
  const ref = { repoRoot: f.repo, branch: `agents/${name}`, main, tip: ticket, merged: merged.sha }
  const normalized = trainNormalizedCommit(ref, f.env)
  assert.equal(normalized.kind, 'normalized', JSON.stringify(normalized))
  if (normalized.kind !== 'normalized') throw new Error('unreachable')
  const receipt = {
    repoRoot: f.repo,
    baseSha: main,
    mergedSha: normalized.sha,
    branch: `agents/${name}`,
    headSha: ticket,
    selection: 'scoped: attested-tree fixture',
    ran: ['tests/a.test.ts'],
    checks: ['tsc'] as const,
  }
  recordPreEnqueuePass({ ...receipt, git: f.gitDep }, f.env)
  return { main, raw: merged.sha, attested: normalized.sha }
}

/** The train's composed + normalized tip for a one-branch batch (merge-batch `buildTip` shape). */
function trainTip(f: Fixture, name: string, main: string, ticket: string): string {
  const ff = f.gitDep(f.repo, ['merge-base', '--is-ancestor', main, ticket]).code === 0
  const composed = ff
    ? ticket
    : f.git(
        'commit-tree',
        f.git('merge-tree', '--write-tree', '--no-messages', main, ticket),
        '-p',
        main,
        '-p',
        ticket,
        '-m',
        `Merge agents/${name} (merge batch)`,
      )
  const out = normalizeGeneratedTip({
    repo: f.repo,
    base: main,
    tip: composed,
    branches: [{ name: `agents/${name}` }],
    env: f.env,
    tipOwner: ff ? 'branch' : 'train',
  })
  assert.equal(out.kind, 'normalized', JSON.stringify(out))
  return out.tip
}

const treeOf = (f: Fixture, rev: string) => f.git('rev-parse', `${rev}^{tree}`)

describe('enqueue never commits generated JSON', { concurrency: 1 }, () => {
  it('a branch that adds + deletes tests gets no autofix commit: the ticket is the worker tip', t => {
    const f = fixture(t, SEEDED_MAIN)
    const tip = f.branch('seed', { 'tests/n.test.ts': PASSING }, ['tests/c.test.ts'])
    const { r, lines } = f.autofix('seed')
    assert.deepEqual(r, { kind: 'clean', sha: tip }, lines.join('\n'))
    assert.equal(f.git('rev-parse', 'agents/seed'), tip, 'ref unmoved')
    assert.match(lines.join('\n'), /^ENQUEUE_AUTOFIX branch=agents\/seed result=clean sha=/m)
    assert.equal(f.git('log', '--format=%an', 'main..agents/seed'), 't', 'no bot commit')
  })

  it('a kernel diff never runs the manifest generator at enqueue', t => {
    const f = fixture(t, {
      [MANIFEST]: '{"files":[]}\n',
      'src/server/kernel/a.ts': 'export const a = 1\n',
    })
    const tip = f.branch('kernel', { 'src/server/kernel/b.ts': 'export const b = 1\n' })
    const marker = join(f.repo, '..', 'manifest-regen-ran')
    const regen = `require('fs').writeFileSync(${JSON.stringify(marker)}, 'x')`
    const { r, lines } = f.autofix('kernel', {
      KOVO_MANIFEST_REGEN_CMD: JSON.stringify([process.execPath, '-e', regen]),
    })
    assert.deepEqual(r, { kind: 'clean', sha: tip }, lines.join('\n'))
    assert.equal(existsSync(marker), false, 'the generator never ran')
    assert.doesNotMatch(lines.join('\n'), /ENQUEUE_AUTOFIX_(?:SKIP|GROWTH_DROPPED|SHRINK_SUBSET)/)
  })
})

describe('the attested tree is the tree the train gates', { concurrency: 1 }, () => {
  it('fast-forward tip: attested tree == train tree == raw tree, the seed never gains the added test', t => {
    const f = fixture(t, SEEDED_MAIN)
    const ticket = f.branch('ff', { 'tests/n.test.ts': PASSING })
    assert.equal(f.autofix('ff').r.kind, 'clean')
    const { main, raw, attested } = attest(f, 'ff', ticket)
    assert.equal(treeOf(f, attested), treeOf(f, raw), 'no train fold for a test-adding branch')
    assert.equal(
      f.git('show', `${attested}:${TIMINGS_SEED_REL}`),
      f.git('show', `${main}:${TIMINGS_SEED_REL}`),
      'the seed stays the base copy',
    )
    const tip = trainTip(f, 'ff', main, ticket)
    assert.equal(treeOf(f, tip), treeOf(f, attested), 'attested tree fingerprint == enqueued tree')
    const hit = lookupTreeAttestations(
      { git: f.treeGit, repo: f.repo, baseSha: main, tipSha: tip },
      { env: f.env },
    )
    assert.equal(hit.ok, true, JSON.stringify(hit))
    if (hit.ok) assert.deepEqual([...new Set(hit.entries.map(e => e.headSha))], [ticket])
  })

  it('merge-commit tip (main moved outside the seed inputs): attested tree == train tree, exact cache hit', t => {
    const f = fixture(t, SEEDED_MAIN)
    const ticket = f.branch('merge', { 'tests/n.test.ts': PASSING })
    f.commit({ 'docs/note.md': 'moved\n' }, 'main moves')
    const { main, attested } = attest(f, 'merge', ticket)
    const tip = trainTip(f, 'merge', main, ticket)
    assert.equal(treeOf(f, tip), treeOf(f, attested))
    const hit = lookupTreeAttestations(
      { git: f.treeGit, repo: f.repo, baseSha: main, tipSha: tip },
      { env: f.env },
    )
    assert.equal(hit.ok, true, JSON.stringify(hit))
  })
})
