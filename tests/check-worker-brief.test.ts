/**
 * check-worker-brief.mjs: pre-dispatch brief lint, kovo-dispatch wiring (fail-fast + escape hatch),
 * defensive-QA banner, and the secret-free exit-42 safety-stop ledger. Hermetic: temp repos/dirs only.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LINT = join(REPO_ROOT, 'scripts', 'check-worker-brief.mjs')
const DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const mod = (await import(pathToFileURL(LINT).href)) as Record<string, any>

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'brief-lint-test-')))
  roots.push(d)
  return d
}

const CLEAN_BRIEF = [
  'Implement the cross-tenant contract check.',
  'Run the control_arm and variant_arm requests over HTTP as principal_a against a canary owned by principal_b.',
  'Score with query_differential_oracle and pin a clean_twin_negative_control (ssrf_canary stays a probe-class ID).',
].join('\n')

const OFFENSIVE_BRIEF = [
  'Implement the new runner.',
  'The attacker sends a payload over HTTP to the victim tenant.',
  'Cover SSRF and SQLi, then run the script against the adversarial trap fixture.',
].join('\n')

// Claude-classifier triggers (`claudeOnly` rules); the advisory ID is synthetic (no real advisory).
const ADVISORY_BRIEF = [
  'Implement the system prompt template builder.',
  'Run the regression fixture for CVE-2031-48213 and cover the vuln classes it touches.',
  'Prioritise critical/high vulns, then the vulnerability-category phrasing in the report.',
].join('\n')

const ANONYMIZED_BRIEF = [
  'Implement the system-prompt-template-builder and its telemetry counters.',
  'Run Fixture-A, template-eval-case and sql-diff-case as regression fixtures (fixture-case-1 stays pinned).',
  'Track CVE references only through the anonymized fixture case IDs; vulnerability scoring stays in the kernel.',
].join('\n')

const HARDCODED_PATHS_BRIEF = [
  'Reference `/home/omarchy-a2/guardian/src/foo.ts`.',
  'Reference `/home/omarchy/foundry/scripts/x.mjs`.',
  'Reference `/home/worker.name_3/worktrees`.',
].join('\n')

const PORTABLE_PATHS_BRIEF = [
  'Use `src/foo.ts`, `$HOME/.config/kovo`, and `~/.cache/kovo`.',
  'Artifacts may be in `/home/omarchy/.gemini/session/scratch/report.json`.',
  'The separate directory `/home/omarchy/guardian-data/profiles` contains user state.',
].join('\n')

describe('lintWorkerBrief', () => {
  it('passes a neutral defensive-QA brief', () => {
    const v = mod.lintWorkerBrief(CLEAN_BRIEF)
    assert.equal(v.ok, true)
    assert.deepEqual(v.findings, [])
    assert.deepEqual(v.matchedTriggerTerms, [])
  })

  it('fails offensive phrasing paired with execution context, with exact lines and replacements', () => {
    const v = mod.lintWorkerBrief(OFFENSIVE_BRIEF)
    assert.equal(v.ok, false)
    const got = v.findings.map((f: any) => [f.line, f.matched, f.replacement])
    assert.deepEqual(got, [
      [2, 'attacker', 'principal_a'],
      [2, 'victim', 'principal_b'],
      [2, 'payload', 'variant_input'],
      [3, 'SSRF', 'outbound_readback_oracle'],
      [3, 'SQLi', 'query_differential_oracle'],
      [3, 'adversarial trap', 'clean_twin_negative_control'],
    ])
    for (const f of v.findings) assert.ok(f.rationale.length > 0)
    assert.deepEqual(v.matchedTriggerTerms, [
      'abbrev-outbound-fetch',
      'abbrev-query-injection',
      'actor-offensive-principal',
      'actor-victim-principal',
      'adversarial-trap-wording',
      'noun-offensive-input',
    ])
  })

  it('flags template directives and keeps them out of matchedTriggerTerms text', () => {
    const v = mod.lintWorkerBrief('Run the render check with {{ user.name }} in the template.')
    assert.equal(v.ok, false)
    assert.equal(v.findings[0].replacement, 'template_eval_oracle')
    assert.deepEqual(v.matchedTriggerTerms, ['template-directive-snippet'])
  })

  it('offensive vocabulary without execution context is not blocking', () => {
    const v = mod.lintWorkerBrief('Document the victim persona naming in the glossary.')
    assert.equal(v.ok, true)
    assert.deepEqual(v.findings, [])
    assert.deepEqual(v.matchedTriggerTerms, ['actor-victim-principal'])
  })

  it('catches real advisory IDs and severity/category phrasing in Claude briefs', () => {
    const v = mod.lintWorkerBrief(ADVISORY_BRIEF)
    assert.equal(v.ok, false)
    assert.deepEqual(
      v.findings.map((f: any) => [f.line, f.id, f.matched, f.replacement]),
      [
        [2, 'real-advisory-id', 'CVE-2031-48213', 'fixture_case_id'],
        [2, 'vuln-category-phrasing', 'vuln classes', 'regression_fixture'],
        [3, 'vuln-category-phrasing', 'vulnerability-category', 'regression_fixture'],
        [3, 'vuln-severity-phrasing', 'critical/high vulns', 'regression_fixture'],
      ],
    )
    assert.match(v.findings[0].rationale, /fixture-case-1, template-eval-case, sql-diff-case/)
    assert.match(v.findings[1].rationale, /system prompt template builder/)
    for (const t of ['cve-2024-12345', 'high-severity vulnerabilities', 'vulnerability types'])
      assert.equal(mod.lintWorkerBrief(`Run the check: ${t}.`).ok, false, t)
  })

  it('allows anonymized fixture/case IDs and software-engineering wording', () => {
    const v = mod.lintWorkerBrief(ANONYMIZED_BRIEF)
    assert.equal(v.executionContext, true)
    assert.deepEqual(v.findings, [])
    assert.deepEqual(v.matchedTriggerTerms, [])
  })

  it('non-Claude (codex) backends skip the claudeOnly rules but keep the shared ones', () => {
    const v = mod.lintWorkerBrief(ADVISORY_BRIEF, { claudeBackend: false })
    assert.equal(v.ok, true)
    assert.deepEqual(v.matchedTriggerTerms, [])
    const offensive = mod.lintWorkerBrief(OFFENSIVE_BRIEF, { claudeBackend: false })
    assert.equal(offensive.ok, false)
    const claudeOnly = mod.BRIEF_LINT_RULES.filter((r: any) => r.claudeOnly).map((r: any) => r.id)
    assert.deepEqual(claudeOnly, [
      'real-advisory-id',
      'vuln-category-phrasing',
      'vuln-severity-phrasing',
    ])
  })

  it('rejects hardcoded home repository paths without execution context', () => {
    const v = mod.lintWorkerBrief(HARDCODED_PATHS_BRIEF)
    assert.equal(v.ok, false)
    assert.equal(v.executionContext, false)
    assert.deepEqual(
      v.findings.map((f: any) => [f.line, f.id, f.matched]),
      [
        [1, 'hardcoded-home-repo-path', '/home/omarchy-a2/guardian/'],
        [2, 'hardcoded-home-repo-path', '/home/omarchy/foundry/'],
        [3, 'hardcoded-home-repo-path', '/home/worker.name_3/worktrees'],
      ],
    )
  })

  it('accepts portable paths and absolute artifact paths outside repo trees', () => {
    const v = mod.lintWorkerBrief(PORTABLE_PATHS_BRIEF)
    assert.equal(v.ok, true)
    assert.deepEqual(v.findings, [])
  })

  it('every rule is pure data { id, pattern, replacement, rationale }', () => {
    const ids = new Set()
    for (const r of mod.BRIEF_LINT_RULES) {
      assert.equal(typeof r.id, 'string')
      assert.ok(r.pattern instanceof RegExp && r.pattern.flags.includes('g'), r.id)
      assert.match(r.replacement, /^[a-z_]+$/)
      assert.equal(typeof r.rationale, 'string')
      ids.add(r.id)
    }
    assert.equal(ids.size, mod.BRIEF_LINT_RULES.length)
  })

  it('CLI: exit 0 on clean, 1 with --json findings on offensive briefs', () => {
    const d = tmp()
    writeFileSync(join(d, 'ok.md'), CLEAN_BRIEF)
    writeFileSync(join(d, 'bad.md'), OFFENSIVE_BRIEF)
    assert.equal(spawnSync(process.execPath, [LINT, join(d, 'ok.md')]).status, 0)
    const r = spawnSync(process.execPath, [LINT, join(d, 'bad.md'), '--json'], { encoding: 'utf8' })
    assert.equal(r.status, 1)
    assert.equal(JSON.parse(r.stdout).ok, false)
    assert.equal(spawnSync(process.execPath, [LINT]).status, 2)
  })

  it('CLI: exit 1 on advisory IDs, exit 0 on anonymized fixture wording', () => {
    const d = tmp()
    writeFileSync(join(d, 'adv.md'), ADVISORY_BRIEF)
    writeFileSync(join(d, 'anon.md'), ANONYMIZED_BRIEF)
    const bad = spawnSync(process.execPath, [LINT, join(d, 'adv.md')], { encoding: 'utf8' })
    assert.equal(bad.status, 1)
    assert.match(bad.stderr, /\[vuln-category-phrasing\] "vuln classes" -> regression_fixture/)
    assert.equal(spawnSync(process.execPath, [LINT, join(d, 'anon.md')]).status, 0)
  })

  it('CLI: rejects hardcoded home repository paths and accepts portable paths', () => {
    const d = tmp()
    const portable = join(d, 'portable.md')
    const hardcoded = join(d, 'hardcoded.md')
    writeFileSync(portable, PORTABLE_PATHS_BRIEF)
    writeFileSync(hardcoded, HARDCODED_PATHS_BRIEF)
    const clean = spawnSync(process.execPath, [LINT, portable, '--json'], { encoding: 'utf8' })
    assert.equal(clean.status, 0, clean.stderr)
    assert.deepEqual(JSON.parse(clean.stdout).findings, [])
    const failed = spawnSync(process.execPath, [LINT, hardcoded, '--json'], { encoding: 'utf8' })
    assert.equal(failed.status, 1, failed.stderr)
    assert.deepEqual(
      JSON.parse(failed.stdout).findings.map((f: any) => f.id),
      Array(3).fill('hardcoded-home-repo-path'),
    )
  })
})

describe('kovo-dispatch brief lint wiring', () => {
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    }).trim()
  function setup() {
    const root = tmp()
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    git(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'init')
    writeFileSync(join(root, 'bad.md'), OFFENSIVE_BRIEF)
    return { root, repo, bad: join(root, 'bad.md') }
  }
  const stateDir = tmp() // rejection ledger stays out of the operator's ~/.config/kovo
  const cli = (args: string[], cwd: string) =>
    spawnSync(process.execPath, [DISPATCH, ...args], {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, KOVO_POOL_OFF: '', CI: '', KOVO_GATE_STATE_DIR: stateDir },
    })

  it('dry-run reports the fail verdict (exit 2); --allow-raw-security-terms marks it allowed', () => {
    const { repo, bad } = setup()
    const base = ['--stream', 'brief-lint', '--prompt-file', bad, '--pool', 'local', '--dry-run']
    const plain = cli(base, repo)
    assert.equal(plain.status, 2, plain.stderr)
    const p1 = JSON.parse(plain.stdout)
    assert.equal(p1.briefLint.ok, false)
    assert.equal(p1.briefLint.jobs[0].status, 'fail')
    const allowed = cli([...base, '--allow-raw-security-terms'], repo)
    assert.equal(allowed.status, 0, allowed.stderr)
    const p2 = JSON.parse(allowed.stdout)
    assert.equal(p2.briefLint.ok, true)
    assert.equal(p2.briefLint.jobs[0].status, 'allowed')
    assert.equal(p2.briefLint.jobs[0].allowRawSecurityTerms, true)
  })

  it('advisory-ID briefs fail for Claude jobs, pass for codex jobs, and honour the escape hatch', () => {
    const { root, repo } = setup()
    const brief = join(root, 'advisory.md')
    writeFileSync(brief, ADVISORY_BRIEF)
    const base = ['--stream', 'brief-adv', '--prompt-file', brief, '--pool', 'local', '--dry-run']
    const claude = cli(base, repo)
    assert.equal(claude.status, 2, claude.stderr)
    const lint = JSON.parse(claude.stdout).briefLint
    assert.equal(lint.jobs[0].status, 'fail')
    assert.ok(lint.jobs[0].matchedTriggerTerms.includes('real-advisory-id'))
    const codexJob = cli([...base, '--model', 'sol', '--mode', 'research', '--out', 'o.md'], repo)
    assert.equal(codexJob.status, 0, codexJob.stderr)
    assert.equal(JSON.parse(codexJob.stdout).briefLint.jobs[0].status, 'pass')
    const allowed = cli([...base, '--allow-raw-security-terms'], repo)
    assert.equal(JSON.parse(allowed.stdout).briefLint.jobs[0].status, 'allowed')
    const real = cli(['--stream', 'brief-adv', '--prompt-file', brief, '--pool', 'local'], repo)
    assert.equal(real.status, 2)
    assert.match(real.stderr, /L2 \[real-advisory-id\] "CVE-2031-48213" -> fixture_case_id/)
  })

  it('per-job "allowRawSecurityTerms": true in a --batch manifest', () => {
    const { root, repo, bad } = setup()
    const manifest = join(root, 'jobs.json')
    writeFileSync(
      manifest,
      JSON.stringify([{ stream: 'b1', promptFile: bad, allowRawSecurityTerms: true }]),
    )
    const r = cli(['--batch', manifest, '--pool', 'local', '--dry-run'], repo)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).briefLint.jobs[0].status, 'allowed')
  })

  it('non-dry-run fails fast with BRIEF_LINT_FAIL (exit 2) before any spawn', () => {
    const { repo, bad } = setup()
    const r = cli(['--stream', 'brief-lint', '--prompt-file', bad, '--pool', 'local'], repo)
    assert.equal(r.status, 2)
    assert.match(r.stderr, /\[kovo-dispatch\] BRIEF_LINT_FAIL stream=brief-lint/)
    assert.match(r.stderr, /L2 \[actor-offensive-principal\] "attacker" -> principal_a/)
    assert.match(r.stderr, /--allow-raw-security-terms/)
  })

  it('blocks remote dispatch with hardcoded paths even with the security wording override', () => {
    const { repo, bad } = setup()
    writeFileSync(bad, HARDCODED_PATHS_BRIEF)
    const r = cli(
      [
        '--stream',
        'brief-paths',
        '--prompt-file',
        bad,
        '--pool',
        'remote',
        '--allow-raw-security-terms',
      ],
      repo,
    )
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /BRIEF_LINT_FAIL stream=brief-paths/)
    assert.match(r.stderr, /L1 \[hardcoded-home-repo-path\].*repo-relative path or \$HOME/)
    assert.match(r.stderr, /L2 \[hardcoded-home-repo-path\]/)
  })
})

describe('defensive-QA banner + safety-stop ledger', () => {
  it('banner for implement/research/ops/review when enabled', () => {
    assert.ok(
      mod
        .withDefensiveQaBanner('T.', { mode: 'implement' })
        .prompt.startsWith(mod.DEFENSIVE_QA_BANNER),
    )
    assert.ok(mod.withDefensiveQaBanner('T.', { mode: 'research' }).prompt.endsWith('T.'))
    assert.ok(
      mod
        .withDefensiveQaBanner('T.', { mode: 'review' })
        .prompt.startsWith(mod.DEFENSIVE_QA_BANNER),
    )
    assert.equal(mod.withDefensiveQaBanner('T.', { mode: 'other' }).prompt, 'T.')
    assert.equal(
      mod.withDefensiveQaBanner('T.', { mode: 'implement', enabled: false }).prompt,
      'T.',
    )
    assert.equal(mod.DEFENSIVE_QA_BANNER.trim().split('\n').length, 2)
  })

  it('appends valid secret-free JSONL under an isolated KOVO_STATE_DIR', () => {
    const state = join(tmp(), 'state')
    const env = { KOVO_STATE_DIR: state }
    const entry = mod.buildSafetyStopEntry({
      stream: 's1',
      mode: 'implement',
      model: 'claude-opus-5-5',
      node: 'local',
      reason: 'safety_stops',
      prompt: OFFENSIVE_BRIEF,
      now: 0,
    })
    const path = mod.appendSafetyStopLedger(entry, { env })
    mod.appendSafetyStopLedger({ ...entry, stream: 's2' }, { env })
    assert.equal(path, join(state, mod.SAFETY_STOP_LEDGER_FILENAME))
    const raw = readFileSync(path, 'utf8')
    const rows = raw
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.equal(rows.length, 2)
    assert.deepEqual(Object.keys(rows[0]), [
      'ts',
      'stream',
      'mode',
      'model',
      'node',
      'reason',
      'stopKind',
      'matchedTriggerTerms',
    ])
    assert.equal(rows[0].ts, '1970-01-01T00:00:00.000Z')
    assert.ok(rows[0].matchedTriggerTerms.includes('actor-offensive-principal'))
    for (const brief of OFFENSIVE_BRIEF.split('\n'))
      assert.ok(!raw.includes(brief), 'brief text never lands in the ledger')
    assert.ok(!/attacker|payload/i.test(raw))
  })

  it('ledger I/O failure only warns', () => {
    const d = tmp()
    writeFileSync(join(d, 'file'), 'x')
    const warnings: string[] = []
    const env = { KOVO_STATE_DIR: join(d, 'file', 'sub') }
    const path = mod.appendSafetyStopLedger(
      { ts: 'x' },
      { env, warn: (t: string) => warnings.push(t) },
    )
    assert.equal(path, null)
    assert.equal(warnings.length, 1)
    assert.match(warnings[0], /safety-stop ledger write skipped/)
  })
})

describe('dispatch-worker exit-42 wiring', () => {
  const MODEL = 'claude-opus-5-5'
  const gitEnv = {
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', ['-C', cwd, ...args], { env: { ...process.env, ...gitEnv } })

  it('banner reaches the implement worker; a safety stop appends one ledger row with rule IDs only', () => {
    const root = tmp()
    const wt = join(root, 'wt')
    mkdirSync(join(wt, 'scripts'), { recursive: true })
    writeFileSync(join(wt, 'scripts', 'worker-gate.sh'), '# --preflight\n')
    writeFileSync(join(wt, 'scripts', 'size-baseline.json'), '{}\n')
    git(wt, 'init', '-q', '-b', 'agents/ledger-test')
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', 'base')
    const stdinCopy = join(root, 'stdin.txt')
    const claude = join(root, 'mock-claude.mjs')
    writeFileSync(
      claude,
      `#!/usr/bin/env node
import { writeFileSync } from 'node:fs'
let input = ''
process.stdin.on('data', (c) => { input += c })
process.stdin.on('end', () => {
  writeFileSync(${JSON.stringify(stdinCopy)}, input)
  const out = (f) => process.stdout.write(JSON.stringify(f) + '\\n')
  out({ type: 'system', subtype: 'init', model: '${MODEL}', session_id: 's' })
  out({ type: 'result', subtype: 'success', is_error: false, safety_stops: 1, result: 'stopped',
        usage: { input_tokens: 1, output_tokens: 1 }, modelUsage: { '${MODEL}': { inputTokens: 1, outputTokens: 1 } } })
})
`,
    )
    chmodSync(claude, 0o755)
    const state = join(root, 'state')
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !k.startsWith('KOVO_') && !k.startsWith('CLAUDE_CODE_')) env[k] = v
    }
    Object.assign(env, gitEnv, {
      KOVO_DISPATCH_CLAUDE_BIN: claude,
      KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
      KOVO_DISPATCH_AUTO_FALLBACK: 'none',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_STATE_DIR: state,
      KOVO_POOL_NODE: 'node-a',
    })
    const argv = [WORKER, '--worktree', wt, '--prompt', OFFENSIVE_BRIEF]
    const r = spawnSync(process.execPath, argv, { env, encoding: 'utf8', timeout: 30_000 })
    assert.equal(r.status, 42, r.stderr)
    assert.ok(
      readFileSync(stdinCopy, 'utf8').startsWith(mod.DEFENSIVE_QA_BANNER),
      'banner prefixes the worker prompt',
    )
    const raw = readFileSync(join(state, mod.SAFETY_STOP_LEDGER_FILENAME), 'utf8')
    const rows = raw
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.equal(rows.length, 1)
    assert.equal(rows[0].stream, 'ledger-test')
    assert.equal(rows[0].mode, 'implement')
    assert.equal(rows[0].model, MODEL)
    assert.equal(rows[0].node, 'node-a')
    assert.match(rows[0].reason, /safety_stops/)
    assert.ok(rows[0].matchedTriggerTerms.includes('actor-offensive-principal'))
    assert.ok(!/attacker|payload/i.test(raw))
  })
})
