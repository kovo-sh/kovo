/**
 * Post-merge P0 brief `Revert-of:` instruction (scripts/lib/post-merge-p0-brief.mts repoP0Brief / p0LandingOf + step 5). A P0
 * fix-forward that removes content the blamed landing added is reported `STALE_REVERT` by the stale-revert guard;
 * the brief names the exact trailer that exempts it, so pre-enqueue passes on the first try. Hermetic git fixture:
 * a two-branch merge batch, the blamed branch merged first (so the landed head is NOT its merge).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type BriefFinding, p0LandingOf, repoP0Brief } from '../scripts/lib/post-merge-p0-brief.mts'
import { findStaleReverts } from '../scripts/lib/stale-revert-guard.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { lintWorkerBrief } = (await import(join(ROOT, 'scripts', 'check-worker-brief.mjs'))) as {
  lintWorkerBrief(text: string): { ok: boolean }
}
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'p0-test',
  GIT_AUTHOR_EMAIL: 'p0@test.local',
  GIT_COMMITTER_NAME: 'p0-test',
  GIT_COMMITTER_EMAIL: 'p0@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const GUARDED = 'src/guard.ts'
const PRE_LANDING = 'export const allow = (role: string) => role === "owner"\n'
const LANDED =
  'export const allow = (role: string) => role === "owner" || role === "dead-carve-out"\n'

function batchRepo(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-revert-of-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  const land = (branch: string, files: Record<string, string>) => {
    git('checkout', '-q', '-b', branch, 'main')
    commit(files, `work on ${branch}`)
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit({ [GUARDED]: PRE_LANDING }, 'base')
  const landing = land('agents/feat', { [GUARDED]: LANDED })
  const head = land('agents/sibling', { 'src/sibling.ts': 'export {}\n' })
  return { repo, git, commit, base, landing, head }
}

const finding = (over: Partial<BriefFinding>): BriefFinding => ({
  id: 'pmr-0123456789ab',
  ruleId: 'R1',
  file: GUARDED,
  line: 1,
  edge: null,
  proof: 'the carve-out role is never granted',
  branch: 'agents/feat',
  blame: 'merge-batch',
  base: '',
  head: '',
  ...over,
})

/** The dispatcher's own brief path (repoP0Brief: resolve the landing in the repo, then build). */
const brief = (f: BriefFinding, repo: string) =>
  repoP0Brief(repo, f, { kernel: false, chain: null, members: [], stall: null })

/** The trailer line the brief tells the worker to add (the backticked `Revert-of: ...`). */
function briefedTrailer(text: string): string {
  const m = /`(Revert-of: [^`]+)`/.exec(text)
  assert.ok(m, `brief carries a Revert-of instruction:\n${text}`)
  return m[1]!
}

/** A fix branch off main that removes the landed carve-out, optionally followed by a trailer-only commit. */
function fixBranch(env: ReturnType<typeof batchRepo>, name: string, trailer: string | null) {
  env.git('checkout', '-q', '-b', name, 'main')
  env.commit({ [GUARDED]: PRE_LANDING }, 'fix: drop the dead carve-out')
  if (trailer) env.commit({}, `chore: mark the intended removal\n\n${trailer}`)
  env.git('checkout', '-q', 'main')
  return findStaleReverts({ repo: env.repo, target: 'main', tip: name })
}

test('the brief names the blamed merge (not the batch head) and that trailer clears the stale-revert guard', t => {
  const env = batchRepo(t)
  const f = finding({ base: env.base, head: env.head })
  assert.deepEqual(p0LandingOf(env.repo, [f]), { kind: 'merge', sha: env.landing })
  const b = brief(f, env.repo)
  assert.equal(briefedTrailer(b.template), `Revert-of: ${env.landing}`)
  assert.ok(lintWorkerBrief(b.template).ok, 'the generated template lints clean')

  const bare = fixBranch(env, 'agents/fix-bare', null)
  assert.equal(bare.kind, 'conclusive')
  assert.deepEqual(
    bare.kind === 'conclusive' ? bare.value.map(r => [r.path, r.supersededBy]) : null,
    [[GUARDED, env.landing]],
    'the removal fix trips STALE_REVERT naming exactly the blamed landing',
  )
  const headOnly = fixBranch(env, 'agents/fix-head', `Revert-of: ${env.head}`)
  assert.equal(
    headOnly.kind === 'conclusive' && headOnly.value.length,
    1,
    'the batch head alone exempts nothing',
  )
  const briefed = fixBranch(env, 'agents/fix-briefed', briefedTrailer(b.template))
  assert.deepEqual(
    briefed,
    { kind: 'conclusive', value: [] },
    'the briefed trailer passes on the first try',
  )
})

test('no single blamed merge in the range briefs the whole landed range, which the guard also covers', t => {
  const env = batchRepo(t)
  for (const branch of [null, 'agents/feat, agents/sibling', 'agents/never-landed']) {
    const f = finding({ base: env.base, head: env.head, branch })
    assert.deepEqual(p0LandingOf(env.repo, [f]), { kind: 'range', base: env.base, head: env.head })
  }
  const trailer = briefedTrailer(
    brief(finding({ base: env.base, head: env.head, branch: null }), env.repo).template,
  )
  assert.equal(trailer, `Revert-of: ${env.base}..${env.head}`)
  assert.deepEqual(fixBranch(env, 'agents/fix-range', trailer), { kind: 'conclusive', value: [] })
})

test('a git fault resolving the landing briefs no guessed sha and quotes the error as evidence', t => {
  const env = batchRepo(t)
  const f = finding({ base: 'f'.repeat(40), head: env.head })
  const landing = p0LandingOf(env.repo, [f])
  assert.equal(landing.kind, 'unresolved')
  assert.match(
    landing.kind === 'unresolved' ? landing.reason : '',
    /^git log f{40}\.\.[0-9a-f]{40} failed: /,
  )
  const b = brief(f, env.repo)
  assert.ok(!/`Revert-of: [0-9a-f]/.test(b.text), 'no sha is guessed')
  assert.ok(b.template.includes('trailer that the STALE_REVERT line prints'), b.template)
  assert.ok(!b.template.includes('failed:'), 'the git error never enters the generated template')
  assert.ok(b.evidence.includes('landing lookup:\n    git log '), b.evidence)
  assert.ok(lintWorkerBrief(b.template).ok, 'the generated template lints clean')
})
