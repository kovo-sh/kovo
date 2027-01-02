/**
 * The one raw-terms rule for generated worker briefs (scripts/lib/generated-brief-raw-terms.mts): prose is
 * neutralized, and the dispatcher's `--allow-raw-security-terms` flag is taken only when every remaining brief-lint
 * finding is a raw-term wording finding inside a verbatim path / code span. A clean brief, a prose-only raw term and a
 * brief with any other lint finding never take it. The orphan sweep's real dispatch args carry it for a changed-file
 * path that names an anonymized fixture case.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { generatedBriefRawTerms } from '../scripts/lib/generated-brief-raw-terms.mts'
import type { DispatchLaunch } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import { sweepOrphanRepairs } from '../scripts/lib/merge-train-orphan-sweep.mts'

const brief = await import(new URL('../scripts/check-worker-brief.mjs', import.meta.url).href)
const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}

const FIXTURE_PATH = 'tests/parity/corpus/ssrf-case-07.json'
const STREAM = 'audit-repair-r2'
const PATH_BRIEF = [
  '# Repair the branch',
  '',
  'Run `bash scripts/worker-self-check.sh --fix` after the edit.',
  '',
  '## Changed files',
  `- ${FIXTURE_PATH}`,
  '- src/app.ts',
  '',
].join('\n')

test('a raw term only inside a changed-file path takes the flag and leaves the text untouched', () => {
  assert.equal(brief.lintWorkerBrief(PATH_BRIEF).ok, false, 'precondition: the path trips the lint')
  const g = generatedBriefRawTerms(PATH_BRIEF, { stream: STREAM })
  assert.equal(g.text, PATH_BRIEF)
  assert.equal(g.allowRawSecurityTerms, true)
})

test('a clean brief takes no flag', () => {
  const clean = '# Repair\n\nRun `npm test` and fix src/app.ts.\n'
  const g = generatedBriefRawTerms(clean, { stream: STREAM })
  assert.equal(g.text, clean)
  assert.equal(g.allowRawSecurityTerms, false)
})

test('a raw term in prose is neutralized and takes no flag', () => {
  const prose = '# Repair\n\nRun the script: the SSRF probe from the attacker tenant regressed.\n'
  assert.equal(brief.lintWorkerBrief(prose).ok, false, 'precondition: the prose trips the lint')
  const g = generatedBriefRawTerms(prose, { stream: STREAM })
  assert.equal(g.allowRawSecurityTerms, false)
  assert.ok(!/SSRF|attacker/.test(g.text), g.text)
  assert.ok(brief.lintWorkerBrief(g.text).ok, g.text)
})

test('a non-raw-term lint finding keeps the flag off, so the dispatcher still rejects', () => {
  const malformed = `${PATH_BRIEF}\n## Deliverable Check\n\n\`\`\`json\n{ "must_exist": 3 }\n\`\`\`\n`
  const g = generatedBriefRawTerms(malformed, { stream: STREAM })
  assert.equal(g.allowRawSecurityTerms, false)
  const ids = brief.lintWorkerBrief(g.text).findings.map((f: { id: string }) => f.id)
  assert.ok(
    ids.includes('abbrev-outbound-fetch') && ids.some((id: string) => !id.startsWith('abbrev-')),
    ids.join(),
  )
})

function orphanFixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-orphan-raw-terms-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Raw terms fixture',
    GIT_AUTHOR_EMAIL: 'raw-terms@example.test',
    GIT_COMMITTER_NAME: 'Raw terms fixture',
    GIT_COMMITTER_EMAIL: 'raw-terms@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  const stream = 'audit-fixture-cutover-r2' // cutover-shaped: the brief lists the branch's changed paths
  const branch = `agents/${stream}`
  git('checkout', '-q', '-b', branch)
  writeFileSync(join(repo, FIXTURE_PATH), '{}\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'fixture')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const lease = { kind: 'owner', globs: ['tests/**'], allowLedgers: false }
  q.enqueueBranch({ branch, sha, stream, lease }, { file, env })
  q.markFailed(branch, sha, {
    file,
    status: 'STATIC_COLLISION',
    reason: 'collision',
    mainSha: base,
  })
  const launches: DispatchLaunch[] = []
  const says: string[] = []
  const jobs = sweepOrphanRepairs({
    repo,
    intervalMs: 0,
    env,
    file,
    say: l => says.push(l),
    processTable: () => [],
    acquireClaim: () => ({ release: () => {}, handOff: spawn => spawn() }),
    kernelDiff: () => [],
    spawnDispatch: launch => (launches.push(launch), 9001),
  })
  return { jobs, launches, says }
}

test('orphan sweep: a changed-file path naming a fixture case puts the flag on the real dispatch args', t => {
  const f = orphanFixture(t)
  assert.equal(f.launches.length, 1, f.says.join('\n'))
  const args = f.launches[0].args
  assert.ok(args.includes(brief.ALLOW_RAW_SECURITY_TERMS_FLAG), args.join(' '))
  const manifest = JSON.parse(readFileSync(args[1], 'utf8'))
  const job = manifest.jobs[0]
  const text = readFileSync(job.promptFile, 'utf8')
  assert.ok(text.includes(FIXTURE_PATH), 'the verbatim path survives neutralization')
  // The dispatcher's own lint: wording findings only, so the flag downgrades them to `allowed`.
  const linted = brief.lintDispatchJobs([{ ...job, allowRawSecurityTerms: true }])
  assert.equal(linted.jobs[0].status, 'allowed', JSON.stringify(linted.jobs[0].findings))
  assert.equal(brief.lintDispatchJobs([job]).jobs[0].status, 'fail')
})
