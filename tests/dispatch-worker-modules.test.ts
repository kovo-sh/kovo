/**
 * The four siblings of `scripts/dispatch-worker.mjs`, imported directly: options (argv, validation), invocation (worker
 * argv, env, plan), summary (log path, sink, DONE summary) and handoff (record, auto-fallback acceptance over a real git
 * repo), plus the real dispatcher process that wires them together (a `claude` / `opencode` shim is the only stand-in).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { ATTACHMENTS_DIR_ENV } from '../scripts/lib/dispatch-attachments.mts'
import {
  autoFallbackApplicability,
  buildAutoFallbackPrompt,
  buildHandoffRecord,
  gitDirtyLines,
  gitOut,
  resolveAutoFallback,
  resolveExecutable,
  resolveHandoffPath,
  verifyAutoFallbackOutcome,
  writeHandoff,
} from '../scripts/lib/dispatch-worker-handoff.mts'
import {
  buildClaudeInvocation,
  buildMemCapPlan,
  buildOpencodeInvocation,
  buildPlan,
  claudeWorkerLoadsHooks,
  prepareWorkerPrompt,
} from '../scripts/lib/dispatch-worker-invocation.mts'
import {
  DEFAULT_EXPECTED_MODEL,
  DispatchUsageError,
  OPENCODE_MODEL,
  parseArgs,
  resolveDispatchMemCapConfig,
  resolvePrompt,
  resolveTransientRetryDelayMs,
  resolveWorktree,
  startModel,
  USAGE,
} from '../scripts/lib/dispatch-worker-options.mts'
import {
  createLogSink,
  formatDispatchSummary,
  resolveWorkerLogPath,
  summaryStatus,
  teeStreams,
  truncateResultText,
} from '../scripts/lib/dispatch-worker-summary.mts'
import { runPreExitMechanicalFixer } from '../scripts/lib/pre-exit-mechanical-fixer.mts'

const ROOT = resolve(import.meta.dirname, '..')
const DISPATCHER = join(ROOT, 'scripts', 'dispatch-worker.mjs')
const flagOf = (args: readonly string[], flag: string) => args[args.indexOf(flag) + 1]

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'dw-modules-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t.t', ...args])

function repo(t: TestContext): string {
  const dir = scratch(t)
  git(dir, 'init', '-q', '-b', 'main')
  git(dir, 'commit', '-q', '--allow-empty', '-m', 'base')
  return dir
}

test('options: argv parses into validated options, and every bad value is a usage error', () => {
  const opts = parseArgs(['--prompt=p', '--mode', 'research', '--effort', 'high', '--no-preamble'])
  assert.deepEqual(
    [opts.prompt, opts.mode, opts.effort, opts.preamble, opts.expectedModel, opts.requiredModel],
    ['p', 'research', 'high', false, DEFAULT_EXPECTED_MODEL, undefined],
  )
  const cyber = ['--prompt', 'p', '--model', 'opus-cyber', '--expected-model', 'm']
  assert.equal(parseArgs(cyber).requiredModel, 'm')
  assert.equal(parseArgs(['--help']).help, true)
  const bad: [string[], RegExp][] = [
    [[], /^one of --prompt or --prompt-file is required$/],
    [['--nope'], /^unknown option --nope$/],
    [['stray'], /^unexpected positional argument "stray"$/],
    [['--tier'], /^--tier requires a value$/],
    [['--prompt', 'p', '--prompt', 'q'], /^--prompt given more than once$/],
    [['--prompt', 'p', '--prompt-file', 'f'], /mutually exclusive$/],
    [['--prompt', ' '], /^--prompt must be non-empty$/],
    [['--prompt', 'p', '--tier', 'x'], /^invalid --tier "x"/],
    [['--prompt', 'p', '--mode', 'x'], /^invalid --mode "x"/],
    [['--prompt', 'p', '--model', 'x'], /^invalid --model "x"/],
    [['--prompt', 'p', '--mem-tier', 'x'], /^invalid --mem-tier "x"/],
    [['--prompt', 'p', '--prompt-cache-ttl', 'x'], /^invalid --prompt-cache-ttl "x"/],
  ]
  for (const [argv, message] of bad)
    assert.throws(
      () => parseArgs(argv),
      (err: unknown) => err instanceof DispatchUsageError && message.test(err.message),
      argv.join(' '),
    )
})

test('options: start model, retry delay, memory cap, prompt file and worktree', t => {
  const dir = scratch(t)
  const routed = { tier: 'security-adjacent', expectedModel: 'm' }
  assert.equal(startModel({ ...routed, fallback: 'opencode' }), OPENCODE_MODEL)
  assert.equal(startModel({ ...routed, fallback: 'handoff' }), 'm')

  assert.equal(resolveTransientRetryDelayMs({ KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0' }), 0)
  assert.equal(resolveTransientRetryDelayMs({}), 5000)
  for (const raw of ['-1', '1.5', '600001'])
    assert.throws(() => resolveTransientRetryDelayMs({ KOVO_DISPATCH_TRANSIENT_RETRY_MS: raw }))

  const gib = 1024 ** 3
  const cap = (memTier: string | undefined, env: Record<string, string>, ram: number) =>
    resolveDispatchMemCapConfig({ memTier }, env, { totalMemBytes: ram * gib }).memMax
  assert.equal(cap(undefined, {}, 56), '18G')
  assert.equal(cap(undefined, {}, 55), '12G')
  assert.equal(cap(undefined, { KOVO_WORKER_MEM_MAX: '9G' }, 90), '9G')
  assert.equal(cap('heavy', { KOVO_WORKER_MEM_MAX: '9G' }, 90), '32G')

  const promptFile = join(dir, 'p.md')
  writeFileSync(promptFile, 'task\n')
  assert.equal(resolvePrompt({ prompt: undefined, promptFile }), 'task\n')
  writeFileSync(promptFile, ' \n')
  assert.throws(() => resolvePrompt({ prompt: undefined, promptFile }), /is empty$/)
  rmSync(promptFile)
  assert.throws(() => resolvePrompt({ prompt: undefined, promptFile }), /: ENOENT$/)
  assert.equal(resolveWorktree(dir), dir)
  assert.throws(() => resolveWorktree(promptFile), DispatchUsageError)
})

test('invocation: each mode gets its own tools, and cyber auth rides the child env only', t => {
  const worktree = scratch(t)
  const baseEnv = { ...process.env, KOVO_FAST_TEST_JOBS: '64', CLAUDE_CODE_OAUTH_TOKEN: 'host' }
  const build = (mode: string, extra: object = {}) =>
    buildClaudeInvocation({ mode, worktree, prompt: 'p', baseEnv, ...extra })
  assert.equal(flagOf(build('implement').args, '--permission-mode'), 'bypassPermissions')
  assert.ok(!build('implement').args.includes('--tools'))
  assert.equal(flagOf(build('review').args, '--tools'), 'Read,Grep,Glob')
  assert.equal(flagOf(build('research').args, '--tools'), 'Read,Grep,Glob,Agent')
  assert.equal(flagOf(build('ops').args, '--tools'), 'Bash,Read,Grep,Glob')
  const attached = { baseEnv: { ...baseEnv, [ATTACHMENTS_DIR_ENV]: '/r/attachments' } }
  for (const mode of ['review', 'research']) {
    assert.equal(flagOf(build(mode, attached).args, '--add-dir'), '/r/attachments', mode)
    assert.ok(!build(mode).args.includes('--add-dir'), mode)
  }
  assert.deepEqual(['implement', 'review', 'research', 'ops'].map(claudeWorkerLoadsHooks), [
    true,
    false,
    false,
    true,
  ])
  const plain = build('implement')
  assert.equal(plain.env.KOVO_FAST_TEST_JOBS, '4')
  assert.equal(plain.env.CLAUDE_CODE_NO_MODEL_FALLBACK, '1')
  assert.equal(plain.env.CLAUDE_CODE_OAUTH_TOKEN, 'host')
  assert.equal(plain.stdin, 'p')
  const cyber = build('implement', { claudeModel: 'm', authEnv: { ANTHROPIC_API_KEY: 'k' } })
  assert.equal(flagOf(cyber.args, '--model'), 'm')
  assert.equal(cyber.env.ANTHROPIC_API_KEY, 'k')
  assert.equal(cyber.env.CLAUDE_CODE_OAUTH_TOKEN, undefined)
  assert.ok(!('ANTHROPIC_API_KEY' in cyber.envOverrides))
  assert.throws(() => build('nope'), DispatchUsageError)

  const oc = (mode: string) => buildOpencodeInvocation({ worktree, prompt: 'p', mode, baseEnv })
  assert.equal(oc('implement').args.at(-1), 'p')
  assert.match(oc('research').args.at(-1) ?? '', /^READ-ONLY RESEARCH TASK: .*\n\np$/s)
  assert.match(oc('ops').args.at(-1) ?? '', /^OPS TASK: .*\n\np$/s)
})

test('invocation: the preamble is for implement jobs in a Kovo checkout; the plan follows the tier', t => {
  const worktree = scratch(t)
  const kovo = { worktree, exists: () => true }
  const sent = prepareWorkerPrompt('task', { mode: 'implement', preamble: true }, kovo)
  assert.ok(sent.preamble && sent.prompt === `${sent.preamble}task`)
  const untouched = { prompt: 'task', preamble: null }
  for (const [opts, where] of [
    [{ mode: 'research', preamble: true }, kovo],
    [{ mode: 'implement', preamble: false }, kovo],
    [{ mode: 'implement', preamble: true }, { worktree }],
  ] as const)
    assert.deepEqual(prepareWorkerPrompt('task', opts, where), untouched)

  const plan = (...argv: string[]) =>
    buildPlan(parseArgs(['--prompt', 'p', ...argv]), { worktree, prompt: 'p' })
  assert.equal(plan().action, 'spawn-claude')
  assert.equal(plan('--tier', 'security-adjacent').action, 'handoff')
  assert.equal(plan('--tier', 'security-adjacent').exitCode, 42)
  const routed = plan('--tier', 'security-adjacent', '--fallback', 'opencode')
  assert.deepEqual([routed.action, routed.command], ['handoff+opencode', 'opencode'])

  assert.deepEqual(buildMemCapPlan(null, { command: 'c', args: [] }), {
    enabled: false,
    reason: 'not-resolved',
  })
  const config = resolveDispatchMemCapConfig({}, { KOVO_WORKER_MEM_MAX: '9G' })
  const handle = { config, reason: 'why', probe: null, unitFor: (r?: string) => `u-${r}` }
  const inv = { command: 'c', args: ['a'] }
  const off = buildMemCapPlan({ ...handle, enabled: false }, inv)
  assert.deepEqual([off.enabled, off.reason, off.memMax], [false, 'why', '9G'])
  const on = buildMemCapPlan({ ...handle, enabled: true }, inv, 'opencode')
  assert.equal(on.unit, 'u-opencode')
  assert.deepEqual((on.args as string[]).slice(-3), ['--', 'c', 'a'])
})

test('summary: log names, the sink and the DONE line', t => {
  const dir = scratch(t)
  const at = { now: Date.UTC(2026, 0, 2, 3, 4, 5, 6), pid: 7, random: () => 0 }
  const env = { KOVO_DISPATCH_LOG_DIR: dir }
  const name = resolveWorkerLogPath({ worktree: '/w/wt', branch: 'agents/a b', env, ...at })
  assert.equal(name, join(dir, 'agents_a_b-20260102T030405006Z-7-0000.log'))
  assert.equal(resolveWorkerLogPath({ opts: { log: '/x/y.log' }, env }), '/x/y.log')

  const path = join(dir, 'sub', 'w.log')
  const sink = createLogSink(path)
  const seen: string[] = []
  teeStreams({ write: c => seen.push(String(c)) }, null, sink).write('one ')
  sink.write(Buffer.from('two'))
  sink.close()
  sink.write('late')
  assert.equal(readFileSync(path, 'utf8'), 'one two')
  assert.deepEqual(seen, ['one '])
  assert.equal(createLogSink(join(path, 'under-a-file.log')).path, null)

  assert.equal(truncateResultText('a\r\nb '), 'a\nb')
  assert.equal(truncateResultText('a\nb\nc', { maxLines: 2 }), 'a\nb…(see log)')
  assert.equal(truncateResultText('abcdef', { maxChars: 3 }), 'abc…(see log)')

  const statuses = [
    [{ action: 'claude', exitCode: 0 }, 'clean'],
    [{ action: 'oom', exitCode: 137, oom: true }, 'oom'],
    [{ action: 'handoff', exitCode: 42 }, 'handoff'],
    [{ action: 'handoff', exitCode: 42, postCommit: {} }, 'handoff-postcommit'],
    [{ action: 'handoff+opencode', exitCode: 0 }, 'opencode'],
    [{ action: 'auto-fallback', exitCode: 0 }, 'clean-fallback'],
    [{ action: 'auth-missing', exitCode: 77 }, 'auth-missing'],
    [{ action: 'aborted', exitCode: 130 }, 'error'],
  ] as const
  for (const [res, want] of statuses) assert.equal(summaryStatus(res), want)

  const text = formatDispatchSummary({
    res: { action: 'handoff', exitCode: 42, reason: 'r', handoffPath: '/h.json', memPeak: 5 },
    mode: 'implement',
    models: ['m1', 'm2'],
    branch: 'agents/x',
    head: 'abc',
    durationMs: 61_000,
    logPath: '/l.log',
    resultText: Array.from({ length: 99 }, (_, i) => `row ${i}`).join('\n'),
  })
  const lines = text.trimEnd().split('\n')
  assert.ok(
    lines[0]?.startsWith(
      '[dispatch-worker] DONE status=handoff exit=42 mode=implement model=m1,m2 branch=agents/x head=abc ' +
        'dur=1m01s subagents=0 mem_peak=5 mem_cap=off log=/l.log cpu_sec=-',
    ),
    lines[0],
  )
  assert.equal(lines[1], 'handoff: /h.json reason=r')
  assert.equal(lines.length, 25)
  assert.match(lines.at(-1) ?? '', /…\(see log\)$/)

  // What the host reads is never cut: every answer of an absence review, wherever it stands, and the last kernel verdict.
  const answers = ['ABSENCE_REVIEW a {"verdict":"PASS"}', '  ABSENCE_REVIEW a {"verdict":"FAIL"}']
  const prose = Array.from({ length: 99 }, (_, i) => `row ${i}`)
  const said = (...resultText: string[]) =>
    formatDispatchSummary({
      res: { action: 'claude', exitCode: 0 },
      mode: 'review',
      resultText: resultText.join('\n'),
    })
      .trimEnd()
      .split('\n')
  const both = said(...prose, answers[0]!, ...prose, answers[1]!)
  assert.deepEqual(both.slice(-2), answers)
  assert.equal(both.length, 25)
  const verdict = 'KERNEL_REVIEW_VERDICT {"verdict":"pass"}'
  assert.equal(said('KERNEL_REVIEW_VERDICT {}', ...prose, verdict, ...prose).at(-1), verdict)
  const many = said(...prose, ...Array.from({ length: 30 }, () => answers[0]!))
  assert.match(many[0]!, /DONE status=clean exit=0/)
  assert.equal(many.filter(l => l === answers[0]).length, 30)
})

test('handoff: the record path stays out of a shared checkout, and the write is atomic', t => {
  const dir = scratch(t)
  const env = { KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: join(dir, 'out') }
  const at = { worktree: '/w/wt', env, now: 1, pid: 2 }
  for (const mode of ['implement', 'review'])
    assert.equal(resolveHandoffPath({ mode, ...at }), '/w/wt/.kovo-handoff.json')
  const target = join(dir, 'out', 'wt-1-2.kovo-handoff.json')
  for (const mode of ['research', 'ops']) assert.equal(resolveHandoffPath({ mode, ...at }), target)

  const base = { tier: 'standard', worktree: '/w/wt', mode: 'ops', expectedModel: 'm' }
  const record = buildHandoffRecord({ ...base, reason: 'r', fallback: 'handoff', prompt: 'p' })
  assert.match(String(record.promptSha256), /^[0-9a-f]{64}$/)
  assert.ok(!('subagentModels' in record))
  assert.equal(writeHandoff('/w/wt', record, target), target)
  assert.equal(JSON.parse(readFileSync(target, 'utf8')).reason, 'r')
  assert.deepEqual(readdirSync(join(dir, 'out')), ['wt-1-2.kovo-handoff.json'])
})

test('auto-fallback: opt-in, standard tier with the handoff ladder only', t => {
  assert.equal(resolveAutoFallback({}, {}), 'none')
  assert.equal(resolveAutoFallback({}, { KOVO_DISPATCH_AUTO_FALLBACK: 'opencode' }), 'opencode')
  const both = { KOVO_DISPATCH_AUTO_FALLBACK: 'opencode' }
  assert.equal(resolveAutoFallback({ autoFallback: 'none' }, both), 'none')
  assert.throws(
    () => resolveAutoFallback({}, { KOVO_DISPATCH_AUTO_FALLBACK: 'x' }),
    DispatchUsageError,
  )
  const applies = (autoFallback: string, tier: string, fallback: string) =>
    autoFallbackApplicability({ autoFallback, tier, fallback }).applies
  assert.equal(applies('opencode', 'standard', 'handoff'), true)
  assert.equal(applies('none', 'standard', 'handoff'), false)
  assert.equal(applies('opencode', 'security-adjacent', 'handoff'), false)
  assert.equal(applies('opencode', 'standard', 'opencode'), false)
  assert.match(buildAutoFallbackPrompt('task', { mode: 'implement' }), /Finish by committing/)
  assert.match(buildAutoFallbackPrompt('task', { mode: 'review' }), /Do not modify, stage/)

  const dir = scratch(t)
  writeFileSync(join(dir, 'tool'), '#!/bin/sh\n', { mode: 0o755 })
  writeFileSync(join(dir, 'data'), '')
  const PATH = `/nonexistent:${dir}`
  assert.equal(resolveExecutable('tool', { PATH }), join(dir, 'tool'))
  assert.equal(resolveExecutable('data', { PATH }), null)
  assert.equal(resolveExecutable(dir, { PATH }), null)
})

test('auto-fallback acceptance over a real git repo: a new clean commit, or an untouched tree', t => {
  const worktree = repo(t)
  const beforeHead = gitOut(worktree, ['rev-parse', 'HEAD'])
  const verify = (mode: string, resultText = 'text') =>
    verifyAutoFallbackOutcome({ mode, worktree, beforeHead, beforeDirty: [], resultText }).why
  assert.equal(verify('review'), 'clean-result')
  assert.equal(verify('review', ' '), 'empty-result')
  assert.equal(verify('implement'), 'no-new-commit')

  writeFileSync(join(worktree, '.kovo-handoff.json'), '{}')
  assert.deepEqual(gitDirtyLines(worktree), [])
  writeFileSync(join(worktree, 'a.txt'), 'a')
  assert.equal(verify('review'), 'read-only-tree-mutated')
  git(worktree, 'add', 'a.txt')
  git(worktree, 'commit', '-qm', 'work')
  assert.equal(verify('implement'), 'clean-commit')
  assert.equal(verify('review'), 'read-only-head-moved')
  writeFileSync(join(worktree, 'b.txt'), 'b')
  assert.equal(verify('implement'), 'dirty-tree:1')
  git(worktree, 'add', '.')
  git(worktree, 'commit', '-qm', 'record')
  assert.equal(verify('implement'), 'handoff-record-committed')
  assert.equal(gitDirtyLines(scratch(t)), null)
})

test("pre-exit rename: the branch's own ticket-named test moves, one that a merge of main brought stays", t => {
  for (const order of ['before', 'after'] as const) {
    const dir = scratch(t)
    const commit = (file: string) => {
      mkdirSync(join(dir, 'tests'), { recursive: true })
      writeFileSync(join(dir, file), `// ${file}\n`)
      git(dir, 'add', '-A')
      git(dir, 'commit', '-qm', `add ${file}`)
    }
    git(dir, 'init', '-q', '-b', 'main')
    // The fixer amends with the repository's own identity: a machine without a global one has none otherwise.
    git(dir, 'config', 'user.name', 't')
    git(dir, 'config', 'user.email', 't@t.t')
    commit('README.md')
    const base = git(dir, 'rev-parse', 'HEAD').toString().trim()
    git(dir, 'checkout', '-qb', 'work')
    commit(order === 'before' ? 'tests/v9-own.test.ts' : 'src.ts')
    git(dir, 'checkout', '-q', 'main')
    commit('tests/v8-from-main.test.ts')
    git(dir, 'checkout', '-q', 'work')
    git(dir, 'merge', '-q', '--no-edit', 'main')
    commit(order === 'before' ? 'more.ts' : 'tests/v9-own.test.ts')
    const { actions } = runPreExitMechanicalFixer({ worktree: dir, base, pinned: new Set() })
    assert.equal(actions.filter(a => a.kind.startsWith('test_rename')).length, 1, order)
    const files = readdirSync(join(dir, 'tests')).toSorted()
    assert.deepEqual(files, ['own.test.ts', 'v8-from-main.test.ts'], order)
  }
})

test('the real dispatcher: --help, a clean run, and a safety stop that opencode cannot finish', t => {
  const dir = scratch(t)
  const worktree = repo(t)
  mkdirSync(join(dir, 'state'))
  const exe = (name: string, body: string) =>
    writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  const frames = (...list: object[]) =>
    writeFileSync(join(dir, 'frames'), list.map(f => `${JSON.stringify(f)}\n`).join(''))
  const init = { type: 'system', subtype: 'init', model: DEFAULT_EXPECTED_MODEL }
  const result = { type: 'result', subtype: 'success', is_error: false, result: 'all done' }
  exe('claude', `cat > '${dir}/stdin'; cat '${dir}/frames'`)
  exe('opencode', `touch '${dir}/opencode-ran'; echo '{}' ; exit 3`)
  const run = (...argv: string[]) =>
    spawnSync(process.execPath, [DISPATCHER, ...argv], {
      encoding: 'utf8',
      env: {
        ...process.env,
        KOVO_STATE_DIR: join(dir, 'state'),
        KOVO_TMPDIR: dir,
        KOVO_WORKER_MEM_CAP: '0',
        KOVO_WORKER_REGISTRY: '0',
        KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
        KOVO_DISPATCH_CLAUDE_BIN: join(dir, 'claude'),
        KOVO_DISPATCH_OPENCODE_BIN: join(dir, 'opencode'),
      },
    })
  const help = run('--help')
  assert.deepEqual([help.status, help.stdout], [0, USAGE])

  const job = ['--mode', 'review', '--worktree', worktree, '--prompt', 'the task']
  frames(init, result)
  const clean = run(...job)
  assert.equal(clean.status, 0, clean.stderr)
  assert.match(clean.stdout, /^\[dispatch-worker\] DONE status=clean exit=0 mode=review /m)
  assert.match(clean.stdout, /--- result ---\nall done\n$/)
  assert.equal(readFileSync(join(dir, 'stdin'), 'utf8'), 'the task')
  assert.equal(existsSync(join(worktree, '.kovo-handoff.json')), false)

  frames(init, { ...result, safety_stops: 1 })
  const stopped = run(...job, '--auto-fallback', 'opencode')
  assert.equal(stopped.status, 42, stopped.stderr)
  assert.match(stopped.stdout, /DONE status=handoff exit=42 fallback=opencode-failed /)
  assert.ok(existsSync(join(dir, 'opencode-ran')))
  const record = JSON.parse(readFileSync(join(worktree, '.kovo-handoff.json'), 'utf8'))
  assert.equal(record.stopKind, 'safety_stop')
  assert.equal(record.autoFallback.detail, 'opencode-exit:3')
})
