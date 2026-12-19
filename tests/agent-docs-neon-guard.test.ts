import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { checkAgentDocsDispatch } from '../scripts/check-agent-docs-author.mts'
import { agyCheckpointMessage, isGeminiAgentDocsAuthor } from '../scripts/lib/dispatch-agy.mts'
import { suiteStateEnv } from '../scripts/lib/pool-registry.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const checker = join(root, 'scripts/check-agent-docs-author.mts')
const dispatcher = join(root, 'scripts/kovo-dispatch.mjs')
const skill = '.agents/skills/foo/SKILL.md'
const trailer = 'Agent-docs-author: gemini-4-neon'
const denied = /AGENT_DOCS_NEON_ONLY/

function fixture(t: TestContext) {
  const scratch = join(root, '.kovo')
  mkdirSync(scratch, { recursive: true })
  const cwd = mkdtempSync(join(scratch, 'agent-docs-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(cwd, '.kovo'),
    // Private state roots: concurrent cases never share merge-train ledgers or locks (every fixture is agents/feat).
    ...suiteStateEnv(join(cwd, '.kovo', 'state')),
  }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd, env, encoding: 'utf8' }).trim()
  function write(path: string, contents: string) {
    mkdirSync(dirname(join(cwd, path)), { recursive: true })
    writeFileSync(join(cwd, path), contents)
  }
  function snapshot(message: string, ...parents: string[]) {
    git('add', '-A')
    const sha = git(
      'commit-tree',
      git('write-tree'),
      ...parents.flatMap(parent => ['-p', parent]),
      '-m',
      message,
    )
    git('update-ref', 'HEAD', sha)
    return sha
  }
  /*
   * Children are bound to `t.signal`, not a test-local wall clock: each is a cold node/bash process (the dispatcher
   * loads a large module graph) whose wall time scales with host load. A fixed 3s spawnSync cap killed a
   * still-progressing dispatcher under gate contention (spawnSync ETIMEDOUT) and passed the isolated retry. The
   * harness's own case budget (`--test-timeout`, scaled on CI) is the only clock; a wedged child still surfaces
   * its partial stdout/stderr through spawnAsync's abort rejection.
   */
  function run(
    entry: string,
    args: string[] = [],
    extraEnv: NodeJS.ProcessEnv = {},
    command = process.execPath,
  ) {
    return spawnAsync(t, command, [entry, ...args], {
      cwd,
      env: { ...env, ...extraEnv },
      signal: t.signal,
    })
  }

  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Agent Docs Test')
  git('config', 'user.email', 'agent-docs@example.invalid')
  write('.gitignore', '/.kovo/\n/node_modules/\n')
  write('AGENTS.md', '# Baseline\n')
  const base = snapshot('Base already on main')
  git('update-ref', 'refs/heads/agents/feat', base)
  git('symbolic-ref', 'HEAD', 'refs/heads/agents/feat')
  return { cwd, git, write, snapshot, run, base }
}

/*
 * Every case owns a private fixture repo (its own temp dir, git repo and KOVO_TMPDIR) and awaits its children through
 * spawnAsync, so the cases overlap instead of queueing their cold dispatcher / checker processes one after another.
 */
describe('agent-docs Neon-only guard', { concurrency: true }, () => {
  test('checker rejects every offending commit even if its changes are later reverted', async t => {
    const { write, snapshot, run, base } = fixture(t)
    write('AGENTS.md', '# Changed\n')
    write(skill, '# Skill\n')
    const first = snapshot(`Mention ${trailer} in the subject`, base)
    write('AGENTS.md', '# Baseline\n')
    const second = snapshot(`Revert after an untrusted attestation\n\n${trailer}-fake`, first)
    const result = await run(checker)
    assert.equal(result.status, 1, result.stderr)
    assert.match(result.stderr, denied)
    assert.ok(result.stderr.includes(`${first}: "${skill}", "AGENTS.md"`))
    assert.ok(result.stderr.includes(`${second}: "AGENTS.md"`))
    assert.equal((await run(checker, ['--base', second])).status, 0)
    assert.equal((await run(checker, ['--base', 'missing-ref'])).status, 1)
  })

  test('checker accepts Neon attestations and ordinary code and user documentation', async t => {
    const { write, snapshot, run, base } = fixture(t)
    let parent = base
    for (const suffix of ['', '-high', '-xhigh', '-medium']) {
      write('AGENTS.md', `# Notes ${suffix}\n`)
      write(skill, `# Skill ${suffix}\n`)
      write('CLAUDE.md', `# Claude ${suffix}\n`)
      parent = snapshot(`Update agent docs\n\n${trailer}${suffix}`, parent)
      assert.equal((await run(checker)).status, 0)
    }
    write('README.md', '# Readme\n')
    write('docs/guide.md', '# Guide\n')
    write('src/foo.ts', 'export {}\n')
    snapshot('Ordinary code and docs', parent)
    assert.equal((await run(checker, ['--base', parent])).status, 0)
    assert.equal((await run(checker)).status, 0)
  })

  test('checker detects staged renames, unstaged edits and new files, with Neon branch exceptions', async t => {
    const { cwd, git, write, run, base } = fixture(t)
    write('README.md', '# Readme\n')
    renameSync(join(cwd, 'AGENTS.md'), join(cwd, 'README.md'))
    git('add', '-A')
    write('AGENTS.md', '# Restored in the working tree\n')
    write(skill, '# New skill\n')
    const result = await run(checker)
    assert.equal(result.status, 1, result.stderr)
    assert.match(result.stderr, /working tree \(including index\)/)
    assert.ok(result.stderr.includes(`"${skill}", "AGENTS.md"`))
    git('add', 'AGENTS.md')
    write('AGENTS.md', '# Unstaged edit\n')
    assert.equal((await run(checker)).status, 1)
    for (const branch of ['swarm-docs-neon-1', 'agents/docs-neon']) {
      git('update-ref', `refs/heads/${branch}`, base)
      git('symbolic-ref', 'HEAD', `refs/heads/${branch}`)
      assert.equal((await run(checker)).status, 0)
    }
  })

  test('checker accepts a merge carrying a Neon commit and rejects new agent-doc content in the merge', async t => {
    const { git, write, snapshot, run, base } = fixture(t)
    write('AGENTS.md', '# Neon edit\n')
    const neon = snapshot(`Update notes\n\n${trailer}`, base)
    git('update-ref', 'refs/heads/main', base)
    git('symbolic-ref', 'HEAD', 'refs/heads/main')
    write('AGENTS.md', '# Baseline\n')
    write('README.md', '# Main\n')
    const main = snapshot('Update readme', base)
    git('symbolic-ref', 'HEAD', 'refs/heads/agents/feat')
    write('AGENTS.md', '# Neon edit\n')
    snapshot('Merge Neon change', main, neon)
    assert.equal((await run(checker)).status, 0)
    write('AGENTS.md', '# New text introduced during merge\n')
    const merge = snapshot('Merge with new text', main, neon)
    const result = await run(checker)
    assert.equal(result.status, 1, result.stderr)
    assert.ok(result.stderr.includes(`${merge}: "AGENTS.md"`))
  })

  test('dispatcher rejects non-Neon implement leases before running or planning jobs', async t => {
    const { run, write } = fixture(t)
    const leases = [
      ['opus', 'AGENTS.md'],
      ['fable', 'CLAUDE.md'],
      ['sol', '.agents/skills/x/SKILL.md'],
      ['sol-fast', '.agents/**'],
      ['sol-6', '{README,AGENTS}.md'],
      ['sol-61', '**/CLAUDE.md'],
      ['astra', '.agents/'],
    ] as const
    // One batch file per model, so the read-only dry-runs overlap.
    const results = await Promise.all(
      leases.map(([model, lease], i) => {
        const jobs = `.kovo/jobs-${i}.json`
        write(
          jobs,
          JSON.stringify([{ stream: 'feat', promptFile: 'absent.md', model, lease: [lease] }]),
        )
        return run(dispatcher, ['--batch', jobs, '--dry-run'])
      }),
    )
    for (const [i, [, lease]] of leases.entries()) {
      const result = results[i]!
      assert.equal(result.status, 2, result.stderr)
      assert.match(result.stderr, denied)
      assert.ok(result.stderr.includes(`lease=${lease}`))
      assert.equal(result.stdout, '')
    }
    assert.match(
      (await run(dispatcher, ['--dag', `.kovo/jobs-${leases.length - 1}.json`])).stderr,
      denied,
    )
    write('.kovo/brief.md', 'Update the user-facing documentation.\n')
    write(
      '.kovo/jobs.json',
      JSON.stringify([
        { stream: 'feat', promptFile: 'brief.md', lease: ['README.md', 'docs/**', 'src/**'] },
      ]),
    )
    const allowed = await run(dispatcher, [
      '--batch',
      '.kovo/jobs.json',
      '--dry-run',
      '--pool',
      'local',
    ])
    assert.equal(allowed.status, 0, allowed.stderr)
  })

  test('real dispatcher job-done refuses a protected rename before merge, even with a Neon trailer', async t => {
    const { cwd, git, write, snapshot, run, base } = fixture(t)
    mkdirSync(join(cwd, 'docs'))
    renameSync(join(cwd, 'AGENTS.md'), join(cwd, 'docs/guide.md'))
    const tip = snapshot(`Move notes\n\n${trailer}`, base)
    const resultsDir = join(cwd, '.kovo')
    const job = {
      stream: 'feat',
      branch: 'agents/feat',
      baseSha: base,
      mode: 'implement',
      kernelReview: true,
      autoMerge: true,
      deferMerge: true,
    }
    write('.kovo/ctx.json', JSON.stringify({ repoRoot: cwd, resultsDir, jobs: { feat: job } }))
    const hook = await run(dispatcher, ['job-done', '--ctx', '.kovo/ctx.json'], {
      JOB_EXIT: '0',
      JOB_NAME: 'feat',
    })
    assert.equal(hook.status, 0, hook.stderr)
    assert.match(hook.stderr, denied)
    const result = JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8'))
    assert.equal(result.exit, 1)
    assert.match(result.detail, /AGENT_DOCS_NEON_ONLY files="AGENTS\.md"/)
    assert.equal(result.mergePending, undefined)
    assert.equal(git('rev-parse', 'main'), base)
    assert.equal(git('rev-parse', 'agents/feat'), tip)
  })

  test('worker-gate preflight enforces the checker on the docs-only lane', async t => {
    const { cwd, write, snapshot, run, base } = fixture(t)
    write('scripts/kernel-manifest.json', '{"version":1,"files":["scripts/protected.mts"]}\n')
    write('scripts/protected.mts', 'export {}\n')
    for (const file of [
      'worker-gate.sh',
      'check-agent-docs-author.mts',
      'gen-kernel-manifest.ts',
      'check-kernel-review.ts',
    ]) {
      symlinkSync(join(root, 'scripts', file), join(cwd, 'scripts', file))
    }
    mkdirSync(join(cwd, 'node_modules/.bin'), { recursive: true })
    symlinkSync(join(root, 'node_modules/.bin/oxfmt'), join(cwd, 'node_modules/.bin/oxfmt'))
    const gateBase = snapshot('Install gate', base)
    write(skill, '# Unauthorized skill change\n')
    snapshot('Edit without Neon attestation', gateBase)
    const env = {
      KOVO_GATE_FIXTURE_REPO: '1',
      KOVO_GATE_FULL: '0',
      KOVO_GATE_SHARD_NODES: '0',
      KOVO_GATE_BASE_REF: gateBase,
      // Keep the test's own priority: --preflight otherwise re-execs under `nice -n 10` + `ionice -c 3`, which
      // starves this fixture gate behind every normal-priority gate sibling (priority is not under test here).
      KOVO_GATE_PRIORITY_SET: '1',
    }
    const result = await run('scripts/worker-gate.sh', ['--preflight'], env, 'bash')
    assert.equal(result.status, 1, result.stdout + result.stderr)
    assert.match(result.stdout, /FAST_LANE=docs-only/)
    assert.match(result.stdout, denied)
    snapshot(`Edit with Neon attestation\n\n${trailer}`, gateBase)
    const passingGate = await run('scripts/worker-gate.sh', ['--preflight'], env, 'bash')
    assert.equal(passingGate.status, 0, passingGate.stdout + passingGate.stderr)
    assert.match(passingGate.stdout, /FAST_LANE=docs-only/)
    const statics = await run('scripts/worker-gate.sh', ['--print-static-checks'], env, 'bash')
    assert.equal(statics.status, 0, statics.stderr)
    assert.ok(
      statics.stdout.includes(`node\tscripts/check-agent-docs-author.mts\t--base\t${gateBase}`),
    )
  })

  async function runJobDone(fx: ReturnType<typeof fixture>, baseSha: string, model?: string) {
    const resultsDir = join(fx.cwd, '.kovo')
    const job = {
      ...(model === undefined ? {} : { model }),
      stream: 'feat',
      branch: 'agents/feat',
      baseSha,
      mode: 'implement',
      kernelReview: true,
      autoMerge: true,
      deferMerge: true,
    }
    fx.write(
      '.kovo/ctx.json',
      JSON.stringify({ repoRoot: fx.cwd, resultsDir, jobs: { feat: job } }),
    )
    const hook = await fx.run(dispatcher, ['job-done', '--ctx', '.kovo/ctx.json'], {
      JOB_EXIT: '0',
      JOB_NAME: 'feat',
    })
    assert.equal(hook.status, 0, hook.stderr)
    const result = JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8'))
    return { stderr: hook.stderr, detail: String(result.detail ?? '') }
  }

  /** Main gains a Neon agent-doc commit after the dispatch base; the worker then merges main. */
  function mainlineNeonFixture(t: TestContext, mainRef: string) {
    const fx = fixture(t)
    const { git, write, snapshot, base } = fx
    write('src/feat.ts', 'export {}\n')
    const own = snapshot('Feature work', base)
    write(skill, '# Neon skill\n')
    git('rm', '-q', '--cached', 'src/feat.ts')
    rmSync(join(fx.cwd, 'src/feat.ts'))
    const neon = snapshot(`Update skill\n\n${trailer}`, base)
    git('update-ref', mainRef, neon)
    write('src/feat.ts', 'export {}\n')
    return { ...fx, own, neon }
  }

  for (const mainRef of ['refs/heads/main', 'refs/remotes/origin/main']) {
    test(`dispatch trusts agent-doc commits already on ${mainRef} after a worker merges it`, async t => {
      const fx = mainlineNeonFixture(t, mainRef)
      fx.git('update-ref', 'refs/heads/main', fx.base)
      fx.git('update-ref', mainRef, fx.neon)
      fx.snapshot('Merge main', fx.own, fx.neon)
      const { stderr, detail } = await runJobDone(fx, fx.base)
      assert.doesNotMatch(stderr, denied)
      assert.doesNotMatch(detail, denied)
    })
  }

  test('dispatch still rejects a worker commit editing agent docs after merging main', async t => {
    const fx = mainlineNeonFixture(t, 'refs/heads/main')
    const merge = fx.snapshot('Merge main', fx.own, fx.neon)
    fx.write('.agents/skills/bar/SKILL.md', '# Worker skill\n')
    fx.snapshot('Worker edits agent docs', merge)
    const { stderr, detail } = await runJobDone(fx, fx.base)
    assert.match(stderr, denied)
    assert.match(detail, /AGENT_DOCS_NEON_ONLY files="\.agents\/skills\/bar\/SKILL\.md"/)
  })

  test('dispatch rejects a merge that resolves a mainline agent doc with new content', async t => {
    const fx = mainlineNeonFixture(t, 'refs/heads/main')
    fx.write(skill, '# Hand-edited resolution\n')
    fx.snapshot('Merge main with edited skill', fx.own, fx.neon)
    const { stderr, detail } = await runJobDone(fx, fx.base)
    assert.match(stderr, denied)
    assert.ok(detail.includes(`AGENT_DOCS_NEON_ONLY files="${skill}"`), detail)
  })

  test('dispatch job-done passes Neon agent-docs authors and still rejects Claude / Codex / Carbon jobs', async t => {
    const fx = fixture(t)
    fx.write(skill, '# Skill edit\n')
    fx.snapshot('Edit skill', fx.base)
    for (const model of ['neon', 'neon-low', 'neon-medium', 'neon-xhigh', 'gemini-4-neon']) {
      const { stderr, detail } = await runJobDone(fx, fx.base, model)
      assert.doesNotMatch(stderr, denied, model)
      assert.doesNotMatch(detail, denied, model)
    }
    for (const model of [
      'opus',
      'fable',
      'sol',
      'sol-fast',
      'astra',
      'carbon',
      'gemini-4-carbon',
    ]) {
      const { stderr, detail } = await runJobDone(fx, fx.base, model)
      assert.match(stderr, denied, model)
      assert.ok(detail.includes(`AGENT_DOCS_NEON_ONLY files="${skill}"`), `${model}: ${detail}`)
    }
  })

  test('checkAgentDocsDispatch consults the job model through the injected author predicate', async t => {
    const fx = fixture(t)
    fx.write('CLAUDE.md', '# Edit\n')
    fx.snapshot('Edit CLAUDE.md', fx.base)
    const lines: string[] = []
    const deps = {
      repoRoot: fx.cwd,
      say: (l: string) => lines.push(l),
      isDocsAuthor: isGeminiAgentDocsAuthor,
    }
    const job = { stream: 'feat', branch: 'agents/feat', baseSha: fx.base }
    assert.equal(checkAgentDocsDispatch({ ...job, model: 'neon-medium' }, deps), undefined)
    assert.deepEqual(lines, [])
    for (const model of ['opus', 'sol-6', 'carbon', '']) {
      const refused = checkAgentDocsDispatch({ ...job, model }, deps)
      assert.equal(refused?.ok, false, model)
      assert.match(String(refused?.detail), /^AGENT_DOCS_NEON_ONLY files="CLAUDE\.md"/)
    }
    // A ctx without `model` (pre-upgrade job-done ctx) fails closed.
    const legacy = { ...job } as typeof job & { model: string }
    assert.equal(checkAgentDocsDispatch(legacy, deps)?.ok, false)
  })

  test('a Neon host checkpoint commit satisfies the checker without -neon in the branch name', async t => {
    const { write, snapshot, run, base } = fixture(t)
    write(skill, '# Neon checkpoint\n')
    const message = agyCheckpointMessage('neon-low', 'feat')
    assert.ok(message.endsWith(`\n\n${trailer}`), message)
    snapshot(message, base)
    const passed = await run(checker, ['--base', base])
    assert.equal(passed.status, 0, passed.stderr)
    write(skill, '# Carbon checkpoint\n')
    const carbon = agyCheckpointMessage('carbon', 'feat')
    assert.equal(carbon, 'chore(feat): agy gemini-4-carbon implement')
    snapshot(carbon, base)
    const refused = await run(checker, ['--base', base])
    assert.equal(refused.status, 1)
    assert.match(refused.stderr, denied)
  })
})
