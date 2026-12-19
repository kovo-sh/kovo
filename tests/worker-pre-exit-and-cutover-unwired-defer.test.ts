/**
 * Cutover unwired deferral + worker pre-exit provenance (COORD-AUTOMATION-UPGRADES: c), over real processes (< 5s):
 *   (a) a non-main `--target-branch` preflight (the real `runTargetPreflightGate` -> gate spawn) sets
 *       KOVO_GATE_DEFER_UNWIRED=1, and the real `worker-gate.sh --preflight --defer-unwired` resolves `deferred`;
 *   (b) a `main` preflight strips an ambient deferral, and worker-gate.sh ignores it without `--preflight`
 *       (merge-stream / `--promote-main`) or against a main base;
 *   (p) placement parity: the pool remote-gate script (it exports KOVO_MERGE_STREAM_BASE=<target> beside a sha
 *       KOVO_GATE_BASE_REF) runs the dispatcher's gate command with the same policy as a local preflight;
 *   (c) the pre-exit provenance re-check (pure helper + the real `dispatch-worker.mjs` CLI over a mock `claude`)
 *       catches a kernel commit missing its `Fixes:` trailer and passes once it carries a well-formed ticket ID.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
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
import {
  DEFER_UNWIRED_ENV,
  DEFER_UNWIRED_FLAG,
  PRE_EXIT_HEADING,
  deferUnwiredForTarget,
  formatPreExitProvenance,
  runPreExitProvenanceCheck,
} from '../scripts/lib/dispatch-preflight.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE = join(REPO_ROOT, 'scripts', 'worker-gate.sh')
const WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const pr = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-preflight-review.mjs')).href
)
const ps = await import(pathToFileURL(join(REPO_ROOT, 'scripts/pool-scheduler.mjs')).href)
const MODEL = 'claude-opus-5-5'
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function tmp(t: TestContext, prefix: string): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** process.env minus every KOVO_* var (the gate runner injects KOVO_MERGE_STREAM_BASE / KOVO_GATE_BASE_REF / ...). */
function hermeticEnv(extra: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('KOVO_') && !k.startsWith('CLAUDE_CODE_')) env[k] = v
  return { ...env, ...GIT_ENV, ...extra }
}

/** The real worker-gate.sh policy resolution (`--print-unwired-policy` exits before any check runs). */
function gatePolicy(args: string[], env: Record<string, string>): string {
  const r = spawnSync('bash', [GATE, ...args, '--print-unwired-policy'], {
    cwd: REPO_ROOT,
    env: hermeticEnv(env),
    encoding: 'utf8',
    timeout: 10_000,
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

/** Kovo-like checkout: `src/k.ts` is the only kernel-manifest file. */
function kernelRepo(t: TestContext, branch = 'main'): string {
  const repo = join(tmp(t, 'pre-exit-prov-'), 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'src'))
  git(repo, 'init', '-q', '-b', branch)
  const manifest = { version: 1, generator: 'scripts/gen-kernel-manifest.ts', files: ['src/k.ts'] }
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    `${JSON.stringify(manifest, null, 2)}\n`,
  )
  writeFileSync(join(repo, 'scripts', 'worker-gate.sh'), '#!/usr/bin/env bash\n# --preflight\n')
  writeFileSync(
    join(repo, 'scripts', 'size-baseline.json'),
    '{"version":1,"files":{},"functions":{}}\n',
  )
  writeFileSync(join(repo, 'src', 'k.ts'), 'export const k = 1\n')
  writeFileSync(join(repo, 'src', 'other.ts'), 'export const o = 1\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  return repo
}

describe('(a) non-main --target-branch preflight defers check-unwired', () => {
  test('policy helper: only a named, non-main integration ref defers', () => {
    for (const ref of ['agents/c59-cutover', 'agents/exp-wave0', 'refs/heads/agents/c59-cutover'])
      assert.equal(deferUnwiredForTarget(ref), true, ref)
    for (const ref of [
      'main',
      'origin/main',
      'refs/heads/main',
      'refs/remotes/origin/main',
      '',
      ' ',
      null,
      undefined,
    ])
      assert.equal(deferUnwiredForTarget(ref), false, String(ref))
  })

  test('runTargetPreflightGate on a cutover target spawns the gate with KOVO_GATE_DEFER_UNWIRED=1', t => {
    const repo = kernelRepo(t)
    git(repo, 'branch', 'agents/c59-cutover')
    for (const [target, ambient, want] of [
      ['agents/c59-cutover', undefined, '1'],
      ['main', '1', 'unset'], // (b) an ambient deferral never reaches a main-targeted gate
    ] as const) {
      const stream = `w-${want}`
      const wt = join(dirname(repo), stream)
      git(repo, 'worktree', 'add', '-q', '-b', `agents/${stream}`, wt, target)
      writeFileSync(join(wt, 'feature.txt'), 'x\n')
      git(wt, 'add', '-A')
      git(wt, 'commit', '-q', '-m', 'feature')
      const marks = join(dirname(repo), `${stream}.marks`)
      const env = hermeticEnv({
        KOVO_STATE_DIR: join(dirname(repo), 'state'),
        KOVO_PREFLIGHT_GATE_CMD: `echo "\${${DEFER_UNWIRED_ENV}:-unset}" > ${marks}`,
        ...(ambient ? { [DEFER_UNWIRED_ENV]: ambient } : {}),
      })
      const job = {
        stream,
        mode: 'implement',
        branch: `agents/${stream}`,
        localWorktree: wt,
        reviewBase: target,
      }
      const lines: string[] = []
      const out = pr.runTargetPreflightGate(job, {
        repoRoot: repo,
        env,
        say: (l: string) => lines.push(l),
      })
      assert.equal(out.ok, true, lines.join('\n'))
      assert.equal(readFileSync(marks, 'utf8').trim(), want, target)
    }
  })

  test('the self-repair brief re-runs the deferred gate only for a cutover target', () => {
    const base = {
      stream: 's',
      branch: 'agents/s',
      base: 'a'.repeat(40),
      gate: { ok: false, tail: 'x' },
      findings: [],
    }
    assert.match(
      pr.buildSelfRepairPrompt({ ...base, deferUnwired: true }),
      /--preflight --defer-unwired/,
    )
    assert.doesNotMatch(pr.buildSelfRepairPrompt(base), /defer-unwired/)
  })

  test('worker-gate.sh --preflight resolves `deferred` on a cutover (sha) base via flag or env', () => {
    const sha = 'b'.repeat(40)
    assert.equal(
      gatePolicy(['--preflight', DEFER_UNWIRED_FLAG], { KOVO_GATE_BASE_REF: sha }),
      'UNWIRED_POLICY deferred',
    )
    assert.equal(
      gatePolicy(['--preflight'], { KOVO_GATE_BASE_REF: sha, [DEFER_UNWIRED_ENV]: '1' }),
      'UNWIRED_POLICY deferred',
    )
    assert.equal(gatePolicy(['--preflight'], { KOVO_GATE_BASE_REF: sha }), 'UNWIRED_POLICY strict')
  })
})

describe('(b) main merges and --promote-main never defer check-unwired', () => {
  test('worker-gate.sh ignores the deferral without --preflight or on a main base', () => {
    const sha = 'c'.repeat(40)
    // merge-stream.sh (every main merge and --promote-main's one integration-branch merge) never passes --preflight.
    assert.equal(
      gatePolicy([DEFER_UNWIRED_FLAG], { KOVO_GATE_BASE_REF: sha, [DEFER_UNWIRED_ENV]: '1' }),
      'UNWIRED_POLICY strict (defer ignored: not --preflight)',
    )
    for (const base of ['main', 'origin/main'])
      assert.equal(
        gatePolicy(['--preflight', DEFER_UNWIRED_FLAG], {
          KOVO_GATE_BASE_REF: sha,
          KOVO_MERGE_STREAM_BASE: base,
        }),
        'UNWIRED_POLICY strict (defer ignored: main base)',
        `a main-named KOVO_MERGE_STREAM_BASE (${base}) beside a sha base never defers`,
      )
    for (const base of ['main', 'origin/main', 'refs/heads/main'])
      assert.equal(
        gatePolicy(['--preflight', DEFER_UNWIRED_FLAG], { KOVO_GATE_BASE_REF: base }),
        'UNWIRED_POLICY strict (defer ignored: main base)',
        base,
      )
    assert.equal(
      gatePolicy(['--preflight', DEFER_UNWIRED_FLAG], {}),
      'UNWIRED_POLICY strict (defer ignored: main base)',
      'an unset base is main',
    )
  })

  test('merge-stream.sh and the --promote-main path never request the deferral', () => {
    for (const rel of [
      'scripts/merge-stream.sh',
      'scripts/kovo-dispatch.mjs',
      'scripts/merge-batch.mjs',
    ]) {
      const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
      assert.ok(!src.includes(DEFER_UNWIRED_FLAG) && !src.includes(DEFER_UNWIRED_ENV), rel)
    }
  })
})

/** The real pool remote-gate script's env exports + gate line (from `cd "$WT"` to `bash -c`), run in this checkout. */
function remoteGatePolicy(baseRef: string, deferUnwired: boolean): string {
  const gateCmd = `${pr.preflightGateCommand(deferUnwired)} --print-unwired-policy`
  const script: string = ps.buildRemoteGateScript({
    remoteTmp: '/remote/kovo-gate-1',
    runId: 'r1',
    sha: 'a'.repeat(40),
    baseSha: 'b'.repeat(40),
    baseRef,
    gateCmd,
    nodeName: 'n1',
  })
  const lines = script.split('\n')
  const from = lines.indexOf('cd "$WT"')
  // The gate runs as its own recorded process group (remote-gate ceiling); this line relays its exit status.
  const to = lines.findIndex(l => l.startsWith('if [ "$cmd_rc" -ne 0 ]'))
  assert.ok(from >= 0 && to > from, script)
  const tail = lines.slice(from, to + 1)
  assert.ok(tail.includes(`export KOVO_MERGE_STREAM_BASE='${baseRef}'`), tail.join('\n'))
  const remoteTmp = mkdtempSync(join(tmpdir(), 'kovo-rg-policy-'))
  const r = spawnSync('bash', ['-c', tail.join('\n')], {
    cwd: REPO_ROOT,
    env: hermeticEnv({ WT: REPO_ROOT, REMOTE_TMP: remoteTmp }),
    encoding: 'utf8',
    timeout: 10_000,
  })
  rmSync(remoteTmp, { recursive: true, force: true })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

describe('(p) the deferral is the same capability in every gate placement', () => {
  test('a pool remote-gate cutover preflight defers exactly like the local one; main stays strict', () => {
    assert.equal(remoteGatePolicy('agents/c59-cutover', true), 'UNWIRED_POLICY deferred')
    assert.equal(remoteGatePolicy('agents/c59-cutover', false), 'UNWIRED_POLICY strict')
    assert.equal(remoteGatePolicy('main', true), 'UNWIRED_POLICY strict (defer ignored: main base)')
  })

  test('the self-repair brief re-runs the exact command the placed gate ran', () => {
    for (const deferUnwired of [true, false]) {
      const prompt = pr.buildSelfRepairPrompt({
        stream: 's',
        branch: 'agents/s',
        base: 'a'.repeat(40),
        gate: { ok: false, tail: 'x' },
        findings: [],
        deferUnwired,
      })
      assert.ok(prompt.includes(`Re-run \`${pr.preflightGateCommand(deferUnwired)}\``), prompt)
    }
  })
})

describe('(c) pre-exit provenance catches missing Fixes: trailers on kernel diffs', () => {
  test('a provenance checker process fault leaves the trailer verdict inconclusive', t => {
    const repo = kernelRepo(t)
    const base = git(repo, 'rev-parse', 'HEAD')
    writeFileSync(join(repo, 'src', 'k.ts'), 'export const k = 2\n')
    git(repo, 'commit', '-qam', 'kernel change')
    for (const [fault, code] of [
      ['setup', 'process.exit(75)'],
      ['timeout', 'setInterval(() => {}, 100)'],
      ['crash', "process.kill(process.pid, 'SIGKILL')"],
      ['spawn', null],
      ['fail', 'process.exit(1)'],
    ] as const) {
      const result = runPreExitProvenanceCheck({
        worktree: repo,
        base,
        spawn: (cmd, args, opts) => {
          if (cmd === 'git') return spawnSync(cmd, args, opts)
          if (code === null) return spawnSync(join(repo, 'missing-checker'), [], opts)
          return spawnSync(cmd, ['-e', code], { ...opts, timeout: 1000, killSignal: 'SIGKILL' })
        },
      })
      assert.deepEqual(result.kernelFiles, ['src/k.ts'])
      const log = formatPreExitProvenance(result, base).join('\n')
      if (fault === 'fail') {
        assert.equal(result.status, 'fail')
        assert.match(log, /PRE_EXIT_PROVENANCE_FAIL.*Fixes:/)
      } else {
        assert.equal(result.status, 'inconclusive', JSON.stringify(result))
        assert.equal(result.fault, fault)
        assert.match(log, /PRE_EXIT_PROVENANCE_INCONCLUSIVE.*retry/)
        assert.doesNotMatch(log, /Fixes:|PROVENANCE_FAIL/)
      }
    }
  })

  test('kernel commit without Fixes: fails; with a well-formed Fixes: ticket passes; non-kernel skips', t => {
    const repo = kernelRepo(t)
    const base = git(repo, 'rev-parse', 'HEAD')
    writeFileSync(join(repo, 'src', 'other.ts'), 'export const o = 2\n')
    git(repo, 'commit', '-qam', 'non-kernel tweak')
    const skipped = runPreExitProvenanceCheck({ worktree: repo, base })
    assert.equal(skipped.status, 'skipped', skipped.detail)

    writeFileSync(join(repo, 'src', 'k.ts'), 'export const k = 2\n')
    git(repo, 'commit', '-qam', 'kernel change')
    const missing = runPreExitProvenanceCheck({ worktree: repo, base })
    assert.equal(missing.status, 'fail', missing.detail)
    assert.deepEqual(missing.kernelFiles, ['src/k.ts'])
    assert.match(
      formatPreExitProvenance(missing, base)[0],
      /^PRE_EXIT_PROVENANCE_FAIL kernel=1 .*Fixes: <ID>/,
    )

    git(repo, 'commit', '-q', '--amend', '-m', 'kernel change\n\nFixes: COORD-C-77')
    const fixed = runPreExitProvenanceCheck({ worktree: repo, base })
    assert.equal(fixed.status, 'pass', fixed.detail)
    assert.deepEqual(formatPreExitProvenance(fixed, base), [
      `PRE_EXIT_PROVENANCE_PASS kernel=1 base=${base.slice(0, 12)}`,
    ])
  })

  test('dispatch-worker CLI: checklist is injected and a trailer-less kernel commit logs PRE_EXIT_PROVENANCE_FAIL', t => {
    const repo = kernelRepo(t, 'agents/pre-exit')
    const root = dirname(repo)
    const promptSeen = join(root, 'prompt.txt')
    const claude = join(root, 'mock-claude.mjs')
    const frames = [
      { type: 'system', subtype: 'init', model: MODEL, session_id: 's' },
      { type: 'assistant', message: { model: MODEL, content: [{ type: 'text', text: 'ok' }] } },
      {
        type: 'result',
        subtype: 'success',
        is_error: false,
        result: 'done',
        usage: { input_tokens: 1, output_tokens: 1 },
        modelUsage: { [MODEL]: {} },
      },
    ]
    writeFileSync(
      claude,
      `#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
let input = ''
process.stdin.on('data', c => { input += c })
process.stdin.on('end', () => {
  writeFileSync(${JSON.stringify(promptSeen)}, input)
  writeFileSync('src/k.ts', 'export const k = 3\\n')
  execFileSync('git', ['commit', '-qam', 'kernel edit without trailer'])
  for (const f of ${JSON.stringify(frames)}) process.stdout.write(JSON.stringify(f) + '\\n')
})
`,
    )
    chmodSync(claude, 0o755)
    const env = hermeticEnv({
      KOVO_DISPATCH_CLAUDE_BIN: claude,
      KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
      KOVO_DISPATCH_AUTO_FALLBACK: 'none',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_STATE_DIR: join(root, 'state'),
    })
    const r = spawnSync(process.execPath, [WORKER, '--worktree', repo, '--prompt', 'Task.'], {
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.ok(
      readFileSync(promptSeen, 'utf8').includes(PRE_EXIT_HEADING),
      'pre-exit checklist injected',
    )
    assert.match(r.stderr, /\[dispatch-worker\] PRE_EXIT_PROVENANCE_FAIL kernel=1 /, r.stderr)
  })
})
