/**
 * AgY (Gemini) backend for scripts/kovo-dispatch.mjs (scripts/lib/dispatch-agy.mts): alias resolution, argv per mode,
 * JSON output parsing, the Gemini implement guardrail, AGY-LOCAL-ONLY placement (incl. a mixed `--dag --pool remote`
 * split), and real-process runs of `node scripts/kovo-dispatch.mjs` against a stub `agy` (zero live LLM calls).
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as agy from '../scripts/lib/dispatch-agy.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dispatch-agy-')))
  tmpRoots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

const HANDOFF = { schemaVersion: 2, stopKind: 'safety_stop', safetyStops: 1, modelMismatch: 0 }
const VALID_HANDOFF = JSON.stringify(HANDOFF)
const attempt = (model: string, exit = 1) => ({
  model,
  exit,
  reason: 'provider-turn-failed:codex-turn-failed',
  ts: '2026-12-10T00:00:00.000Z',
})
/** Exit-42 handoff carrying the escalation walker's failed Tier 2 + Tier 3 Codex attempts. */
const LADDER_PROOF = JSON.stringify({
  ...HANDOFF,
  codexAttempts: [attempt('sol-fast'), attempt('sol-6')],
})

/**
 * Temp repo whose `scripts` is a symlink to this checkout (worker-exec, run-batch and wt-new.sh run for real), a
 * stub `agy` that parses print mode like the real CLI (`-p`/`--print` TAKES the prompt: a following `--flag` or a
 * missing value exits 2), logs `{ cwd, argv, promptHasMarker }` and prints one JSON result document (editing its cwd
 * only when the prompt carries the IMPLEMENT directive), and a `claude` stub that fails loudly if ever spawned.
 */
function makeRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  mkdirSync(repo)
  mkdirSync(bin)
  makeFixtureRepo('empty-main', { repo })
  writeFileSync(join(repo, 'README.md'), 'x\n')
  symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Summarize the pool node uptime table. MARKER-9a2\n')
  const stub = join(bin, 'agy')
  writeFileSync(
    stub,
    `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
let prompt = null
for (let i = 0; i < argv.length; i++) {
  const m = /^(-p|--print)(?:=([\\s\\S]*))?$/.exec(argv[i])
  if (!m) continue
  if (m[2] !== undefined) { prompt = m[2]; continue }
  const next = argv[i + 1]
  if (next === undefined || next.startsWith('-')) {
    process.stderr.write('Error: ' + m[1] + ' took ' + JSON.stringify(String(next)) + ' as its prompt\\n')
    process.exit(2)
  }
  prompt = next
  i++
}
if (!prompt) { process.stderr.write('Error: print mode needs a prompt\\n'); process.exit(2) }
const cwd = process.cwd()
fs.appendFileSync(process.env.FAKE_AGY_LOG, JSON.stringify({ cwd, argv, promptHasMarker: prompt.includes('MARKER-9a2') }) + '\\n')
const edit = process.env.FAKE_AGY_EDIT || 'agy-edit.txt'
if (/(^|\\n)IMPLEMENT TASK/.test(prompt)) fs.writeFileSync(path.join(cwd, edit), 'edit\\n')
const usage = { input_tokens: 7, output_tokens: 3 }
process.stdout.write(JSON.stringify({ type: 'result', is_error: false, result: 'GEMINI OK', usage }))
`,
  )
  chmodSync(stub, 0o755)
  const claudeStub = join(bin, 'claude')
  writeFileSync(claudeStub, '#!/usr/bin/env bash\necho "unexpected claude spawn" >&2\nexit 97\n')
  chmodSync(claudeStub, 0o755)
  const state = join(root, 'state')
  const env = {
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_DISPATCH_AGY_BIN: stub,
    FAKE_AGY_LOG: join(root, 'agy.log'),
    KOVO_COMPUTE_POOL: 'local',
    KOVO_STATE_DIR: state,
    KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
    KOVO_WORKER_REGISTRY: '0',
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_TSC_CACHE_DIR: join(root, 'no-tsc-cache'),
    KOVO_TSC_CACHE_FILE: '',
  }
  const calls = () =>
    existsSync(env.FAKE_AGY_LOG)
      ? readFileSync(env.FAKE_AGY_LOG, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as { cwd: string; argv: string[]; promptHasMarker: boolean })
      : []
  return { root, repo, env, brief: join(root, 'brief.md'), calls }
}

/**
 * The dispatcher in-process (its exported `main`, no node boot) for plan / refusal cases that never reach a job
 * child, with the env a real child of this test process would get.
 */
function dispatchCli(args: string[], cwd: string, env: Record<string, string> = {}) {
  return runKovoDispatchCli(args, {
    cwd,
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env },
  })
}

/** Real dispatcher child (a job child runs; async, so the concurrent cases overlap). */
async function cli(t: TestContext, args: string[], cwd: string, env: Record<string, string> = {}) {
  const r = await spawnAsync(t, process.execPath, [KOVO_DISPATCH, ...args], {
    cwd,
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env },
    timeout: 15_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}
const planOf = (stdout: string) => JSON.parse(stdout).jobs as Record<string, any>[]
const flagValue = (argv: string[], flag: string) => argv[argv.indexOf(flag) + 1]

describe('agy model resolution + argv', () => {
  it('neon | neon-xhigh | carbon aliases and gemini-* ids resolve; Claude / codex models do not', () => {
    assert.deepEqual(agy.resolveAgyModel('neon'), { model: 'gemini-4-neon', effort: 'high' })
    assert.deepEqual(agy.resolveAgyModel('neon-xhigh'), { model: 'gemini-4-neon', effort: 'xhigh' })
    assert.deepEqual(agy.resolveAgyModel('neon-medium'), {
      model: 'gemini-4-neon',
      effort: 'medium',
    })
    assert.deepEqual(agy.resolveAgyModel('neon-low'), { model: 'gemini-4-neon', effort: 'low' })
    assert.deepEqual(agy.resolveAgyModel('carbon'), { model: 'gemini-4-carbon', effort: 'high' })
    assert.deepEqual(agy.resolveAgyModel('gemini-4-carbon'), {
      model: 'gemini-4-carbon',
      effort: 'high',
    })
    assert.deepEqual(agy.resolveAgyModel('gemini-4-neon-high'), {
      model: 'gemini-4-neon-high',
      effort: 'high',
    })
    for (const m of ['opus', 'fable', 'sol', 'gemini', 'neon-ultra'])
      assert.equal(agy.resolveAgyModel(m), null)
    for (const m of ['neon', 'neon-low', 'neon-medium', 'neon-xhigh', 'gemini-4-neon-low'])
      assert.ok(agy.isGeminiAgentDocsAuthor(m), m)
    for (const m of ['carbon', 'gemini-4-carbon', 'opus', 'sol-fast'])
      assert.equal(agy.isGeminiAgentDocsAuthor(m), false, m)
    assert.ok(
      agy.isLocalCliModel('sol') && agy.isLocalCliModel('neon') && !agy.isLocalCliModel('opus'),
    )
  })

  it('research runs read-only --settings; ops / implement / review run auto + skip-permissions', () => {
    const base = { model: 'gemini-4-neon', effort: 'high', printTimeoutSec: 600, prompt: 'P' }
    const research = agy.buildAgyArgv({ ...base, mode: 'research' })
    assert.ok(JSON.parse(flagValue(research, '--settings')).permissions.allow.includes('read_file'))
    assert.deepEqual(research, [
      '--model',
      'gemini-4-neon',
      '--effort',
      'high',
      '--settings',
      flagValue(research, '--settings'),
      '--disable-slash-commands',
      '--output-format',
      'json',
      '--print-timeout',
      '600s',
      '--print=P',
    ])
    for (const mode of ['ops', 'implement', 'review']) {
      const argv = agy.buildAgyArgv({ ...base, mode })
      assert.equal(flagValue(argv, '--mode'), 'auto')
      assert.ok(argv.includes('--dangerously-skip-permissions'))
    }
    for (const model of ['neon', 'neon-xhigh', 'carbon', 'opus'])
      assert.equal(agy.localCliModeError(model, 'review'), null)
    assert.match(String(agy.localCliModeError('neon', 'bogus')), /invalid --mode/)
  })

  it('print-mode argv order: every flag precedes --print=<prompt>, which is last and never followed by a flag', () => {
    const base = { model: 'gemini-4-neon', effort: 'xhigh', printTimeoutSec: 60 }
    for (const mode of ['research', 'ops', 'implement'])
      for (const prompt of ['brief', '--model trap\n-p x', agy.AGY_PROMPT_PLACEHOLDER]) {
        const argv = agy.buildAgyArgv({ ...base, mode, prompt })
        const printAt = argv.findIndex(a => /^(-p|--print)(=|$)/.test(a))
        assert.equal(printAt, argv.length - 1, `${mode}: the print flag is the final element`)
        assert.equal(
          argv[printAt],
          `--print=${prompt}`,
          'prompt attached with =, never a separate token',
        )
        assert.equal(argv.filter(a => /^(-p|--print)(=|$)/.test(a)).length, 1)
        const permissionFlag = mode === 'research' ? '--settings' : '--mode'
        for (const flag of [
          '--model',
          '--effort',
          permissionFlag,
          '--output-format',
          '--print-timeout',
        ])
          assert.ok(
            argv.indexOf(flag) > -1 && argv.indexOf(flag) < printAt,
            `${flag} precedes --print`,
          )
      }
    assert.throws(() => agy.buildAgyArgv({ ...base, mode: 'ops', prompt: '' }), /empty prompt/)
  })

  it('--print-timeout follows the job deadline, else the dispatcher job-timeout ceiling', () => {
    const now = 1_000_000_000_000
    const env = { KOVO_JOB_DEADLINE_EPOCH_SEC: String(now / 1000 + 900) }
    assert.equal(agy.agyPrintTimeoutSec(env, now), 900)
    assert.equal(agy.agyPrintTimeoutSec({}, now), 7 * 24 * 3600)
  })

  it('parseAgyJsonOutput: result document, event array, is_error, unparseable / empty output fail closed', () => {
    const ok = agy.parseAgyJsonOutput('{"type":"result","result":"A","usage":{"input_tokens":1}}\n')
    assert.deepEqual(ok, { text: 'A', tokens: { in: 1, out: null }, error: null })
    assert.equal(agy.parseAgyJsonOutput('[{"type":"init"},{"result":"B"}]').text, 'B')
    const failed = agy.parseAgyJsonOutput('{"is_error":true,"result":"quota exceeded\\nmore"}')
    assert.deepEqual(failed, {
      text: null,
      tokens: { in: null, out: null },
      error: 'quota exceeded',
    })
    assert.equal(agy.parseAgyJsonOutput('not json').error, 'agy-unparseable-output')
    assert.equal(agy.parseAgyJsonOutput('').error, 'agy-empty-output')
  })

  it('splitLocalCliPlan: a mixed --pool remote plan runs codex + agy jobs as a sibling local batch', () => {
    const jobs = [
      { stream: 'o' },
      { stream: 'n', backend: 'agy' },
      { stream: 's', backend: 'codex' },
    ]
    const [local, remote] = agy.splitLocalCliPlan({ pool: 'remote', jobs })
    assert.equal(local.pool, 'local')
    assert.deepEqual(
      local.jobs.map(j => j.stream),
      ['n', 's'],
    )
    assert.equal(remote.pool, 'remote')
    assert.deepEqual(
      remote.jobs.map(j => j.stream),
      ['o'],
    )
    const allLocal = { pool: 'remote', jobs: jobs.slice(1) }
    assert.deepEqual(agy.splitLocalCliPlan(allLocal), [allLocal])
  })
})

describe('agy token telemetry', () => {
  it('tokens_in / tokens_out come from usage, usageMetadata or per-model stats; absent counts print -', () => {
    const tokens = (doc: unknown) => agy.parseAgyJsonOutput(JSON.stringify(doc)).tokens
    assert.deepEqual(tokens({ result: 'x', usage: { input_tokens: 7, output_tokens: 3 } }), {
      in: 7,
      out: 3,
    })
    const meta = { response: 'x', usageMetadata: { promptTokenCount: 11, candidatesTokenCount: 5 } }
    assert.deepEqual(tokens(meta), { in: 11, out: 5 })
    const stats = {
      response: 'x',
      stats: {
        models: {
          'gemini-4-neon': { tokens: { prompt: 10, candidates: 4 } },
          'gemini-4-carbon': { tokens: { prompt: 2, candidates: 1 } },
        },
      },
    }
    assert.deepEqual(tokens(stats), { in: 12, out: 5 })
    assert.deepEqual(tokens({ result: 'x' }), { in: null, out: null })
    assert.deepEqual(tokens({ result: 'x', usage: { input_tokens: -1, output_tokens: 'n' } }), {
      in: null,
      out: null,
    })
    const res = {
      exitCode: 0,
      reason: null,
      text: 'x',
      tokens: { in: 12, out: 5 },
      error: null,
      committed: false,
      logPath: null,
      bin: 'agy',
      argv: [],
      model: 'gemini-4-neon',
      reasoningEffort: 'high',
    }
    assert.match(agy.formatAgyDone(res, { mode: 'research' }), / tokens_in=12 tokens_out=5 /)
    const none = agy.formatAgyDone({ ...res, tokens: { in: null, out: null } }, { mode: 'ops' })
    assert.match(none, / tokens_in=- tokens_out=- /)
  })
})

// Every case owns its temp repo/state/logs/stream names (or a fresh tmp() dir) and none mutates process.env, so the
// guardrail, placement and real-process describes overlap under one concurrent parent.
describe('kovo-dispatch agy CLI', { concurrency: true }, () => {
  describe('Gemini ladder guardrail (geminiDispatchRefusal)', { concurrency: true }, () => {
    const job = { stream: 'g', mode: 'implement', model: 'neon' }
    const refuse = (j: Record<string, unknown>, wt: string, lease: string[] | null = null) =>
      agy.geminiDispatchRefusal({ ...job, ...j }, wt, lease)

    it('Opus exit-42 handoff WITHOUT Codex attempts is refused; WITH failed sol-fast + sol-6 it is allowed', () => {
      const wt = tmp()
      assert.match(String(refuse({}, wt)), /^GEMINI_LADDER_SKIP_REFUSED: g: .*handoff-missing/)
      writeFileSync(join(wt, '.kovo-handoff.json'), JSON.stringify({ stopKind: 'safety_stop' }))
      assert.match(String(refuse({}, wt)), /handoff-legacy-v1/, 'a corrupt proof is no proof')
      writeFileSync(join(wt, '.kovo-handoff.json'), VALID_HANDOFF)
      assert.match(String(refuse({}, wt)), /codex-attempts-missing:sol-fast,sol-6/)
      const partial = { ...HANDOFF, codexAttempts: [attempt('sol-fast'), attempt('sol-6', 0)] }
      writeFileSync(join(wt, '.kovo-handoff.json'), JSON.stringify(partial))
      assert.match(
        String(refuse({}, wt)),
        /codex-attempts-missing:sol-6/,
        'a clean rung is no failure',
      )
      const forged = { ...HANDOFF, codexAttempts: [{ model: 'sol-fast' }, attempt('sol-6')] }
      writeFileSync(join(wt, '.kovo-handoff.json'), JSON.stringify(forged))
      assert.match(
        String(refuse({}, wt)),
        /codex-attempts-missing:sol-fast/,
        'malformed entries drop',
      )
      writeFileSync(join(wt, '.kovo-handoff.json'), LADDER_PROOF)
      assert.equal(refuse({}, wt), null)
      assert.equal(refuse({ model: 'carbon' }, wt), null)
    })

    it('--allow-gemini-implement admits only a Neon agent-docs-only lease; any other lease needs the Codex proof', () => {
      const wt = tmp()
      const allow = { allowGeminiImplement: true }
      assert.equal(refuse(allow, wt, ['AGENTS.md', 'CLAUDE.md', '.agents/**']), null)
      assert.equal(
        refuse({ ...allow, model: 'neon-xhigh' }, wt, ['.agents/skills/x/SKILL.md']),
        null,
      )
      for (const model of ['neon-low', 'neon-medium'])
        assert.equal(refuse({ ...allow, model }, wt, ['AGENTS.md', '.agents/**']), null, model)
      for (const lease of [['src/**'], ['AGENTS.md', 'scripts/x.mjs'], ['**/AGENTS.md'], null]) {
        assert.match(String(refuse(allow, wt, lease)), /^GEMINI_LADDER_SKIP_REFUSED/, String(lease))
      }
      assert.match(String(refuse({}, wt, ['AGENTS.md'])), /GEMINI_LADDER_SKIP_REFUSED/, 'no opt-in')
      const carbon = refuse({ ...allow, model: 'carbon' }, wt, ['AGENTS.md'])
      assert.match(String(carbon), /GEMINI_LADDER_SKIP_REFUSED/, 'only Neon authors agent docs')
      writeFileSync(join(wt, '.kovo-handoff.json'), LADDER_PROOF)
      assert.equal(refuse(allow, wt, ['src/**']), null, 'the Codex proof admits any lease')
    })

    it('research / ops need their explicit opt-in; review is admitted; Claude jobs unaffected', () => {
      const wt = tmp()
      const research = refuse({ mode: 'research' }, wt)
      assert.match(
        String(research),
        /^GEMINI_RESEARCH_OPT_IN_REQUIRED: g: .*--allow-gemini-research/,
      )
      assert.match(String(research), /--model opus \| fable \| sol/)
      assert.equal(refuse({ mode: 'research', allowGeminiResearch: true }, wt), null)
      assert.match(
        String(refuse({ mode: 'ops' }, wt)),
        /^GEMINI_OPS_OPT_IN_REQUIRED: .*--allow-gemini-ops/,
      )
      assert.match(String(refuse({ mode: 'ops', allowGeminiResearch: true }, wt)), /GEMINI_OPS_OPT/)
      assert.equal(refuse({ mode: 'ops', allowGeminiOps: true }, wt), null)
      assert.equal(refuse({ mode: 'review' }, wt), null)
      for (const mode of ['implement', 'research', 'ops', 'review'])
        assert.equal(refuse({ mode, model: 'opus' }, wt), null)
    })
  })

  describe('AGY-LOCAL-ONLY placement (dry-run)', { concurrency: true }, () => {
    it('--model neon --mode research --pool remote pins to local with a read-only --settings invocation', async t => {
      const { repo, brief, env } = makeRepo()
      const args = [
        '--stream',
        'gem-r',
        '--prompt-file',
        brief,
        '--model',
        'neon',
        '--mode',
        'research',
      ]
      const optIn = ['--allow-gemini-research', '--pool', 'remote', '--out', 'o.md', '--dry-run']
      const r = await dispatchCli([...args, ...optIn], repo, env)
      assert.equal(r.code, 0, r.stderr)
      const [j] = planOf(r.stdout)
      assert.equal(j.backend, 'agy')
      assert.equal(j.expectedModel, 'gemini-4-neon')
      assert.equal(j.placement.pool, 'local')
      assert.deepEqual(j.placement.candidates, ['local'])
      assert.equal(j.placement.pinnedLocal, agy.AGY_LOCAL_ONLY_REASON)
      assert.equal(j.remote, null)
      assert.equal(j.kind, 'codex-worker', 'light local-CLI profile, never the Claude quota lanes')
      assert.deepEqual(j.agyArgv.slice(0, 6), [
        '--model',
        'gemini-4-neon',
        '--effort',
        'high',
        '--settings',
        flagValue(j.agyArgv, '--settings'),
      ])
      assert.ok(!j.agyArgv.includes('--mode'))
      assert.ok(!j.agyArgv.includes('--dangerously-skip-permissions'))
      assert.ok(j.agyArgv.includes('--disable-slash-commands'))
      assert.equal(j.agyArgv.at(-1), `--print=${agy.AGY_PROMPT_PLACEHOLDER}`)
      assert.doesNotMatch(JSON.stringify(j), /MARKER-9a2/, 'the plan never carries the brief')
    })
  })

  describe('real-process kovo-dispatch + stub agy', { concurrency: true }, () => {
    it('review CLI: the R3-05 reviewer session attests gemini-4-neon-high; a mismatched pin never spawns agy', async t => {
      const { root, repo, brief, env, calls } = makeRepo()
      const script = join(REPO_ROOT, 'scripts', 'lib', 'dispatch-agy.mts')
      const run = (expected: string) =>
        spawnAsync(
          t,
          process.execPath,
          [
            script,
            'review',
            '--model',
            'neon',
            '--expected-model',
            expected,
            '--worktree',
            repo,
            '--prompt-file',
            brief,
          ],
          { cwd: root, env: { ...process.env, ...env }, timeout: 15_000 },
        )
      assert.equal(agy.agyReviewerModelId('neon'), 'gemini-4-neon-high')
      assert.equal(agy.agyReviewerModelId('opus'), null)
      const bad = await run('claude-opus-5-5')
      assert.equal(bad.status, 2, bad.stderr)
      assert.match(
        bad.stderr,
        /REVIEW_MODEL_MISMATCH model=neon attests=gemini-4-neon-high expected=claude-opus-5-5/,
      )
      assert.equal(calls().length, 0)
      const ok = await run('gemini-4-neon-high')
      assert.equal(ok.status, 0, ok.stderr)
      assert.equal(
        ok.stdout.trim(),
        'GEMINI OK',
        'the final message (verdict line) is the session stdout',
      )
      assert.match(
        ok.stderr,
        /\[dispatch-agy\] DONE status=clean exit=0 backend=agy mode=review .*reviewer=gemini-4-neon-high/,
      )
      const [call] = calls()
      assert.equal(call.cwd, repo)
      assert.equal(flagValue(call.argv, '--mode'), 'auto')
      assert.equal(
        git(repo, 'rev-list', '--count', 'HEAD'),
        '1',
        'review mode makes no host checkpoint commit',
      )
    })
  })
})
