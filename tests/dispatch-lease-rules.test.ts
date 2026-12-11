import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  formatInjectedRulesSection,
  selectMatchingRuleFiles,
} from '../scripts/lib/dispatch-lease-rules.mts'

const scripts = fileURLToPath(new URL('../scripts', import.meta.url))
const scratch = fileURLToPath(new URL('../.kovo', import.meta.url))
const ui = '.agents/rules/ui-visual-qa.md'
const telemetry = '.agents/rules/telemetry-privacy.md'
const kernel = '.agents/rules/r3-05-kernel-review.md'
const heading = '## Applicable Repo Rules (.agents/rules/)'
const maxPromptBytes = 48 * 1024

function fixture(t: TestContext) {
  mkdirSync(scratch, { recursive: true })
  const root = mkdtempSync(join(scratch, 'dispatch-lease-rules-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  return { root, repo }
}

function writeRules(repo: string) {
  mkdirSync(join(repo, '.agents/rules'), { recursive: true })
  writeFileSync(
    join(repo, ui),
    [
      '---',
      'trigger: glob',
      `globs: ["src/components/**", 'src/app.css']`,
      'description: Visual QA',
      '---',
      '# Visual QA',
      'Inspect both viewport sizes.',
      '',
    ].join('\n'),
  )
  writeFileSync(
    join(repo, telemetry),
    [
      '---',
      'trigger: glob',
      'globs:',
      '  - src/server/orchestration/telemetry/**',
      '  - "src/server/telemetry-hooks.ts" # Legacy entry point',
      'description: Telemetry privacy',
      '---',
      '# Telemetry Privacy',
      'Preserve opt-in consent.',
      '',
    ].join('\r\n'),
  )
  writeFileSync(
    join(repo, kernel),
    [
      '---',
      'trigger: glob',
      'globs: [src/server/kernel/**]',
      'description: Kernel review',
      '---',
      '# Kernel Review',
      'Request independent review.',
      '',
    ].join('\n'),
  )
}

function initRepo(repo: string) {
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.test', ...args],
      {
        cwd: repo,
        encoding: 'utf8',
      },
    ).trim()
  git('init', '-q', '-b', 'main')
  symlinkSync(scripts, join(repo, 'scripts'))
  git('add', 'scripts', '.agents')
  const base = git('commit-tree', git('write-tree'), '-m', 'fixture')
  git('update-ref', 'HEAD', base)
}

function dispatch(cwd: string, args: string[], env: NodeJS.ProcessEnv = {}) {
  const child = spawnSync(process.execPath, [join('scripts', 'kovo-dispatch.mjs'), ...args], {
    cwd,
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 4_500,
  })
  if (child.error) assert.fail(`${child.error.message}\n${child.stderr}`)
  assert.equal(child.status, 0, child.stderr)
  return child.stdout
}

function manifest(root: string, jobs: Array<{ stream: string; [key: string]: unknown }>) {
  writeFileSync(join(root, 'brief.md'), 'Check the assigned contract.\n')
  const file = join(root, 'dag.json')
  writeFileSync(file, JSON.stringify(jobs.map(job => ({ promptFile: 'brief.md', ...job }))))
  return file
}

test('selects sorted rule files by lease intersection and kernel opt-in', t => {
  const { repo } = fixture(t)
  const rules = (opts: Parameters<typeof selectMatchingRuleFiles>[1]) =>
    selectMatchingRuleFiles(repo, opts)
  const paths = (opts: Parameters<typeof selectMatchingRuleFiles>[1]) =>
    rules(opts).map(rule => rule.relPath)

  assert.deepEqual(paths({ lease: ['src/components/foo.tsx'] }), [])
  writeRules(repo)
  assert.deepEqual(paths({ lease: ['src/components/foo.tsx'] }), [ui])
  assert.deepEqual(paths({ lease: ['src/components/**', 'src/components/*.tsx', 'src/app.css'] }), [
    ui,
  ])
  assert.deepEqual(paths({ lease: ['src/components-extra/**', 'scripts/foo.mts'] }), [])
  assert.deepEqual(paths({ lease: ['src/server/kernel/foo.ts'] }), [kernel])
  assert.deepEqual(paths({ lease: ['src/server/*hooks.ts'] }), [telemetry])
  assert.deepEqual(paths({ kernelReview: true }), [kernel])
  assert.deepEqual(paths({ allowKernel: true, lease: ['src/**'] }), [kernel, telemetry, ui])
  for (const mode of ['research', 'ops', 'review']) {
    assert.deepEqual(paths({ lease: ['src/**'], kernelReview: true, mode }), [])
  }
  assert.equal(formatInjectedRulesSection([]), '')
  const section = formatInjectedRulesSection(rules({ lease: ['src/components/foo.tsx'] }))
  assert.ok(section.startsWith(heading))
  assert.ok(section.includes('Inspect both viewport sizes.'))
  assert.ok(!section.includes('trigger: glob'))
})

test('DAG dry-run JSON records exact selections and the transported brief', t => {
  const { root, repo } = fixture(t)
  writeRules(repo)
  initRepo(repo)
  const dag = manifest(root, [
    { stream: 'ui', lease: ['src/components/foo.tsx'] },
    { stream: 'scripts', lease: ['scripts/foo.mts'] },
    { stream: 'kernel-flag', kernelReview: true },
    { stream: 'kernel-lease', lease: ['src/server/kernel/foo.ts'] },
    { stream: 'codex-ui', model: 'sol', lease: ['src/components/**'], dependsOn: ['ui'] },
    { stream: 'review', mode: 'review', kernelReview: true },
  ])
  const plan = JSON.parse(dispatch(repo, ['--dag', dag, '--dry-run', '--json']))
  assert.deepEqual(
    plan.jobs.map((job: { injectedRules: string[] }) => job.injectedRules),
    [[ui], [], [kernel], [kernel], [ui], []],
  )
  assert.equal(plan.briefLint.ok, true)
  for (const job of plan.jobs) {
    const encoded = job.runBatchJob.cmd.match(/'--prompt-b64' '([^']+)'/)[1]
    const prompt = Buffer.from(encoded, 'base64').toString('utf8')
    assert.equal(Buffer.byteLength(prompt), job.promptBytes)
    assert.equal(prompt.includes(heading), job.injectedRules.length > 0)
    for (const path of [ui, telemetry, kernel]) {
      assert.equal(prompt.includes(path), job.injectedRules.includes(path))
    }
  }
})

test('local DAG sends matching rules to Claude and path pointers to Codex within the brief budget', t => {
  const { root, repo } = fixture(t)
  writeRules(repo)
  initRepo(repo)
  const dag = manifest(root, [
    { stream: 'claude-ui', lease: ['src/components/foo.tsx'] },
    {
      stream: 'codex-ui',
      model: 'sol',
      lease: ['src/components/**'],
      promptFile: 'large.md',
      dependsOn: ['claude-ui'],
    },
  ])
  const large = `${'é'.repeat((maxPromptBytes - 72) / 2)}\n`
  writeFileSync(join(root, 'large.md'), large)
  const bin = join(root, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'package.json'), '{"type":"commonjs"}\n')
  const shim = `#!/usr/bin/env node
const { basename } = require('node:path')
const { readFileSync, writeFileSync } = require('node:fs')
const name = basename(process.argv[1])
const event = value => console.log(JSON.stringify(value))
writeFileSync(process.env.PROMPT_CAPTURE_DIR + '/' + name, readFileSync(0, 'utf8'))
// implement jobs must land >= 1 commit ahead of base or job-done fails closed (no-commits)
const { mkdirSync } = require('node:fs')
const { execFileSync } = require('node:child_process')
mkdirSync('src/components', { recursive: true })
writeFileSync('src/components/' + (name === 'claude' ? 'foo.tsx' : 'bar.tsx'), 'export {}\\n')
execFileSync('git', ['add', '-A', 'src/components'])
execFileSync('git', ['-c', 'user.name=w', '-c', 'user.email=w@w', 'commit', '-q', '-m', 'feat: worker commit'])
if (name === 'claude') {
  const model = 'claude-opus-5-5'
  event({ type: 'system', subtype: 'init', model, session_id: 'fixture' })
  event({ type: 'assistant', message: { model, content: [] } })
  event({ type: 'result', subtype: 'success', is_error: false, result: 'Done', modelUsage: { [model]: { inputTokens: 1 } } })
} else {
  event({ type: 'item.completed', item: { type: 'agent_message', text: 'Done' } })
  event({ type: 'turn.completed', usage: { input_tokens: 1 } })
}
`
  for (const name of ['claude', 'codex']) writeFileSync(join(bin, name), shim, { mode: 0o755 })

  const output = dispatch(repo, ['--dag', dag, '--pool', 'local', '--hold'], {
    PATH: `${bin}:${process.env.PATH}`,
    CI: 'true',
    KOVO_COMPUTE_POOL: '[{"name":"local","reserveRamGb":0,"reserveCoresRatio":0}]',
    KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude'),
    KOVO_DISPATCH_CODEX_BIN: join(bin, 'codex'),
    KOVO_POOL_LEASES_OFF: '1',
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: join(root, 'scratch'),
    KOVO_TSC_CACHE_DIR: join(root, 'no-tsc-cache'),
    KOVO_TSC_CACHE_FILE: '',
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_WORKER_REGISTRY: '0',
    KOVO_WORKTREES_DIR: join(root, 'worktrees'),
    PROMPT_CAPTURE_DIR: root,
  })
  assert.match(output, /DAG_DONE exit=0 jobs=2/)
  const claude = readFileSync(join(root, 'claude'), 'utf8')
  const codex = readFileSync(join(root, 'codex'), 'utf8')
  assert.ok(claude.includes(heading))
  assert.ok(claude.includes('Inspect both viewport sizes.'))
  assert.ok(!codex.includes('Inspect both viewport sizes.'))
  assert.ok(codex.includes(`\`${ui}\``))
  assert.ok(codex.includes(large))
  for (const prompt of [claude, codex]) {
    assert.ok(!prompt.includes(telemetry))
    assert.ok(!prompt.includes(kernel))
  }
  assert.ok(Buffer.byteLength(codex.slice(codex.indexOf(large))) <= maxPromptBytes)
})
