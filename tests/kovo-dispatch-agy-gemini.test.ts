/**
 * AgY (Gemini) backend for scripts/kovo-dispatch.mjs (scripts/lib/dispatch-agy.mts): alias resolution, argv per mode,
 * JSON output parsing, the Gemini implement guardrail, AGY-LOCAL-ONLY placement (incl. a mixed `--dag --pool remote`
 * split), and real-process runs of `node scripts/kovo-dispatch.mjs` against a stub `agy` (zero live LLM calls).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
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

const VALID_HANDOFF = JSON.stringify({
  schemaVersion: 2,
  stopKind: 'safety_stop',
  safetyStops: 1,
  modelMismatch: 0,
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
  git(repo, 'init', '-q', '-b', 'main')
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
if (/(^|\\n)IMPLEMENT TASK/.test(prompt)) fs.writeFileSync(path.join(cwd, 'agy-edit.txt'), 'edit\\n')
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

/** Dry-run repo with a committed `scripts/kovo-dispatch.mjs` (remote placement needs it in HEAD). */
function stubRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Summarize the pool node uptime table.\n')
  return { root, repo, brief: join(root, 'brief.md') }
}

function cli(args: string[], cwd: string, env: Record<string, string> = {}) {
  const r = spawnSync(process.execPath, [KOVO_DISPATCH, ...args], {
    cwd,
    encoding: 'utf8',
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
    assert.ok(
      agy.isLocalCliModel('sol') && agy.isLocalCliModel('neon') && !agy.isLocalCliModel('opus'),
    )
  })

  it('research is read-only plan mode; ops / implement run auto + skip-permissions; review is forbidden', () => {
    const base = { model: 'gemini-4-neon', effort: 'high', printTimeoutSec: 600, prompt: 'P' }
    const research = agy.buildAgyArgv({ ...base, mode: 'research' })
    assert.deepEqual(research, [
      '--model',
      'gemini-4-neon',
      '--effort',
      'high',
      '--mode',
      'plan',
      '--disable-slash-commands',
      '--output-format',
      'json',
      '--print-timeout',
      '600s',
      '--print=P',
    ])
    for (const mode of ['ops', 'implement']) {
      const argv = agy.buildAgyArgv({ ...base, mode })
      assert.equal(flagValue(argv, '--mode'), 'auto')
      assert.ok(argv.includes('--dangerously-skip-permissions'))
    }
    assert.throws(() => agy.buildAgyArgv({ ...base, mode: 'review' }), /R3-05/)
    assert.match(String(agy.localCliModeError('carbon', 'review')), /fresh Claude Opus/)
    assert.equal(agy.localCliModeError('opus', 'review'), null)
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
        for (const flag of ['--model', '--effort', '--mode', '--output-format', '--print-timeout'])
          assert.ok(
            argv.indexOf(flag) > -1 && argv.indexOf(flag) < printAt,
            `${flag} precedes --print`,
          )
      }
    assert.throws(() => agy.buildAgyArgv({ ...base, mode: 'ops', prompt: '' }), /empty prompt/)
  })

  it('--print-timeout follows the job deadline, else the dispatcher job-timeout ceiling', () => {
    const now = 1_000_000_000_000
    const env = { KOVO_DISPATCH_DEADLINE_EPOCH_SEC: String(now / 1000 + 900) }
    assert.equal(agy.agyPrintTimeoutSec(env, now), 900)
    assert.equal(agy.agyPrintTimeoutSec({}, now), 7 * 24 * 3600)
  })

  it('parseAgyJsonOutput: result document, event array, is_error, unparseable / empty output fail closed', () => {
    const ok = agy.parseAgyJsonOutput('{"type":"result","result":"A","usage":{"input_tokens":1}}\n')
    assert.deepEqual(ok, { text: 'A', usage: { input_tokens: 1 }, error: null })
    assert.equal(agy.parseAgyJsonOutput('[{"type":"init"},{"result":"B"}]').text, 'B')
    const failed = agy.parseAgyJsonOutput('{"is_error":true,"result":"quota exceeded\\nmore"}')
    assert.deepEqual(failed, { text: null, usage: null, error: 'quota exceeded' })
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

describe('Gemini implement guardrail', () => {
  const job = { stream: 'g', mode: 'implement', model: 'neon' }
  it('refuses without opt-in, accepts allowGeminiImplement or a valid exit-42 handoff; research / Claude unaffected', () => {
    const wt = tmp()
    assert.match(
      String(agy.geminiImplementRefusal(job, wt)),
      /--allow-gemini-implement .*handoff-missing/,
    )
    assert.equal(agy.geminiImplementRefusal({ ...job, allowGeminiImplement: true }, wt), null)
    assert.equal(agy.geminiImplementRefusal({ ...job, mode: 'research' }, wt), null)
    assert.equal(agy.geminiImplementRefusal({ ...job, model: 'opus' }, wt), null)
    writeFileSync(join(wt, '.kovo-handoff.json'), JSON.stringify({ stopKind: 'safety_stop' }))
    assert.match(
      String(agy.geminiImplementRefusal(job, wt)),
      /handoff-legacy-v1/,
      'a corrupt proof is no proof',
    )
    writeFileSync(join(wt, '.kovo-handoff.json'), VALID_HANDOFF)
    assert.equal(agy.geminiImplementRefusal(job, wt), null)
  })

  it('CLI: implement without opt-in exits 2 before any spawn; --allow-gemini-implement plans the normal branch/merge path', () => {
    const { repo, brief, env, calls } = makeRepo()
    const args = [
      '--stream',
      'gem-impl',
      '--prompt-file',
      brief,
      '--model',
      'neon',
      '--mode',
      'implement',
    ]
    const refused = cli([...args, '--dry-run'], repo, env)
    assert.equal(refused.code, 2, refused.stdout)
    assert.match(
      refused.stderr,
      /gem-impl: --mode implement --model neon needs --allow-gemini-implement/,
    )
    const live = cli(args, repo, env)
    assert.equal(live.code, 2, live.stdout)
    assert.equal(calls().length, 0, 'agy never spawned')
    const ok = cli([...args, '--allow-gemini-implement', '--dry-run'], repo, env)
    assert.equal(ok.code, 0, ok.stderr)
    const [j] = planOf(ok.stdout)
    assert.equal(j.backend, 'agy')
    assert.equal(j.branch, 'agents/gem-impl')
    assert.equal(j.allowGeminiImplement, true)
    assert.match(j.autoMerge.cmd.join(' '), /agents\/gem-impl/)
    assert.equal(flagValue(j.agyArgv, '--mode'), 'auto')
    assert.ok(j.agyArgv.includes('--dangerously-skip-permissions'))
    assert.equal(j.worker.commit, 'host checkpoint commit after a clean exit')
  })

  it('CLI: a valid .kovo-handoff.json in the stream worktree (or DAG allowGeminiImplement) admits implement', () => {
    const { root, repo, brief, env } = makeRepo()
    const wt = join(root, 'wts', 'gem-h')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/gem-h', wt, 'main')
    writeFileSync(join(wt, '.kovo-handoff.json'), VALID_HANDOFF)
    const r = cli(
      ['--stream', 'gem-h', '--prompt-file', brief, '--model', 'carbon', '--dry-run'],
      repo,
      env,
    )
    assert.equal(r.code, 0, r.stderr)
    assert.equal(planOf(r.stdout)[0].local.worktree, wt)
    const dag = join(root, 'dag.json')
    const node = { stream: 'gem-d', promptFile: brief, model: 'neon-xhigh', mode: 'implement' }
    writeFileSync(dag, JSON.stringify([node]))
    const no = cli(['--dag', dag, '--dry-run', '--json'], repo, env)
    assert.equal(no.code, 2, no.stdout)
    writeFileSync(dag, JSON.stringify([{ ...node, allowGeminiImplement: true }]))
    const yes = cli(['--dag', dag, '--dry-run', '--json'], repo, env)
    assert.equal(yes.code, 0, yes.stderr)
    assert.equal(flagValue(planOf(yes.stdout)[0].agyArgv, '--effort'), 'xhigh')
  })
})

describe('AGY-LOCAL-ONLY placement (dry-run)', () => {
  it('--model neon --mode research --pool remote pins to local with a read-only plan-mode invocation', () => {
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
    const r = cli([...args, '--pool', 'remote', '--out', 'o.md', '--dry-run'], repo, env)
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
      '--mode',
      'plan',
    ])
    assert.ok(!j.agyArgv.includes('--dangerously-skip-permissions'))
    assert.ok(j.agyArgv.includes('--disable-slash-commands'))
    assert.equal(j.agyArgv.at(-1), `--print=${agy.AGY_PROMPT_PLACEHOLDER}`)
    assert.doesNotMatch(JSON.stringify(j), /MARKER-9a2/, 'the plan never carries the brief')
  })

  it('mixed --dag --pool remote: opus stays remote, neon splits onto local', () => {
    const { root, repo, brief } = stubRepo()
    const env = {}
    const dag = join(root, 'mixed.json')
    writeFileSync(
      dag,
      JSON.stringify([
        { stream: 'mx-opus', promptFile: brief, mode: 'research', out: 'opus.md' },
        { stream: 'mx-neon', promptFile: brief, model: 'neon', mode: 'research', out: 'neon.md' },
      ]),
    )
    const r = cli(['--dag', dag, '--pool', 'remote', '--dry-run', '--json'], repo, env)
    assert.equal(r.code, 0, r.stderr)
    assert.deepEqual(
      planOf(r.stdout).map(j => [
        j.stream,
        j.backend ?? 'claude',
        j.placement.pool,
        j.runBatchJob.remoteBundle,
      ]),
      [
        ['mx-opus', 'claude', 'remote', true],
        ['mx-neon', 'agy', 'local', false],
      ],
    )
    const bad = join(root, 'bad.json')
    writeFileSync(
      bad,
      JSON.stringify([{ stream: 'b', promptFile: brief, model: 'neon', effort: 'max' }]),
    )
    assert.match(
      cli(['--dag', bad, '--dry-run'], repo, env).stderr,
      /effort only applies to Claude models/,
    )
  })
})

describe('real-process kovo-dispatch + stub agy', () => {
  it('--model carbon --mode ops --out: runs agy in the repo root, relays the JSON result to --out', () => {
    const { root, repo, brief, env, calls } = makeRepo()
    const out = join(root, 'ops.md')
    const args = [
      '--stream',
      'gem-ops',
      '--prompt-file',
      brief,
      '--model',
      'carbon',
      '--mode',
      'ops',
    ]
    const r = cli([...args, '--out', out, '--pool', 'local'], repo, env)
    assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
    assert.equal(readFileSync(out, 'utf8').trim(), 'GEMINI OK')
    const [call] = calls()
    assert.equal(call.cwd, repo)
    assert.equal(flagValue(call.argv, '--model'), 'gemini-4-carbon')
    assert.equal(flagValue(call.argv, '--mode'), 'auto')
    assert.ok(call.argv.includes('--dangerously-skip-permissions'))
    assert.ok(call.promptHasMarker, 'brief arrives as the --print value')
    assert.match(String(call.argv.at(-1)), /^--print=[\s\S]*MARKER-9a2/)
    assert.match(r.stdout, /gem-ops \| ops \| carbon \| local \| 0/)
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('--pool remote --model neon research runs locally end to end; the remote node is never contacted', () => {
    const { root, repo, brief, env, calls } = makeRepo()
    const sshLog = join(root, 'ssh.log')
    const ssh = join(root, 'ssh-shim')
    writeFileSync(ssh, `#!/usr/bin/env bash\necho "$@" >>${JSON.stringify(sshLog)}\nexit 255\n`)
    chmodSync(ssh, 0o755)
    const out = join(root, 'r.md')
    const args = [
      '--stream',
      'gem-rr',
      '--prompt-file',
      brief,
      '--model',
      'neon',
      '--mode',
      'research',
    ]
    const remoteEnv = { ...env, KOVO_COMPUTE_POOL: 'local,kw-a', KOVO_SSH_BIN: ssh }
    const r = cli([...args, '--out', out, '--pool', 'remote'], repo, remoteEnv)
    assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /AGY_LOCAL_ONLY job=gem-rr model=neon requested_pool=remote node=local/)
    assert.equal(flagValue(calls()[0].argv, '--mode'), 'plan')
    assert.equal(readFileSync(out, 'utf8').trim(), 'GEMINI OK')
    assert.equal(existsSync(sshLog), false)
  })

  it('--mode implement --allow-gemini-implement --hold: edits land as one host commit on agents/<stream>', () => {
    const { repo, brief, env, calls } = makeRepo()
    const args = [
      '--stream',
      'gem-i',
      '--prompt-file',
      brief,
      '--model',
      'neon',
      '--allow-gemini-implement',
    ]
    const r = cli([...args, '--pool', 'local', '--hold'], repo, env)
    assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stdout, /gem-i \| implement \| neon \| local \| 0 \| clean/)
    const [call] = calls()
    assert.notEqual(call.cwd, repo, 'agy runs inside the stream worktree')
    assert.equal(
      git(repo, 'log', '-1', '--format=%s', 'agents/gem-i'),
      'chore(gem-i): agy gemini-4-neon implement',
    )
    assert.equal(git(repo, 'show', '--format=', '--name-only', 'agents/gem-i'), 'agy-edit.txt')
    assert.equal(git(repo, 'rev-parse', 'HEAD'), git(repo, 'rev-parse', 'main'), 'main untouched')
  })
})
