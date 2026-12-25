/**
 * Declarative `exit_commands` + the auditable `handoff_override` escape hatch of the worker deliverable gate:
 * schema + ADT normalization, brief-lint duplicate-gate rejection, fail-closed local execution, the host job-done
 * gate, the `kovo-gate-override.mts` / `check-cutover-manifest.mts` CLIs (real processes), committed-receipt fail
 * closed, the remote GATE_OVERRIDE marker relay, and the `state=handoff_override` auto-merge bypass (job-done result,
 * summary, DAG). Real git + real child processes; no network.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type DeliverableManifest,
  evaluateDeliverableCheck,
  type ExitCommandRule,
  findDuplicateGateExitCommands,
  localCommandRunner,
  manifestFromValue,
  manifestToWire,
  parseDeliverableCheck,
} from '../scripts/lib/cutover-manifest-check.mts'
import {
  GATE_OVERRIDE_MARKER,
  GATE_OVERRIDE_REL,
  GATE_OVERRIDE_SCHEMA,
  HANDOFF_OVERRIDE_DETAIL,
  formatGateOverrideChecklist,
  gateOverrideMarkerLine,
  hasCommittedGateOverride,
  parseGateOverrideReceipt,
  settleGateOverride,
} from '../scripts/lib/gate-override.mts'
import { parseJobDoneResultV1 } from '../scripts/lib/harness-contracts.mts'
import { runHostDeliverableGate } from '../scripts/lib/host-deliverable-gate.mts'
import { checkerClosure, seedGraderTree } from './helpers/pinned-grader-fixture.ts'
import { JOB_DONE_HEAVY } from '../scripts/lib/job-done-offload.mts'
import { formatPreExitChecklist } from '../scripts/lib/dispatch-preflight.mts'

type AnyFn = (...args: any[]) => any
const results = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as {
  parseJobLog: AnyFn
  runJobDone: AnyFn
  formatSummary: AnyFn
}
const dag = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as {
  runDag: AnyFn
}

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const NODE = process.execPath
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.test',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.test',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const scratchRoot = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-exit-cmd-')))
after(() => rmSync(scratchRoot, { recursive: true, force: true }))
let n = 0
const scratch = () => {
  const d = join(scratchRoot, `d${(n += 1)}`)
  mkdirSync(d, { recursive: true })
  return d
}

const sh = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  }).trim()
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  })
  return {
    code: r.status ?? 1,
    stdout: String(r.stdout ?? '').trim(),
    stderr: String(r.stderr ?? ''),
  }
}
function write(repo: string, rel: string, body: string): void {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}
function commit(repo: string, rel: string, body: string, force = false): string {
  write(repo, rel, body)
  sh(repo, 'add', ...(force ? ['-f'] : []), rel)
  sh(repo, 'commit', '-q', '-m', `add ${rel}`)
  return sh(repo, 'rev-parse', 'HEAD')
}
/**
 * `main` at base (src/a.ts, then a .gitignore hiding .kovo/ + node_modules and the real deliverable checker closure the
 * host gate pins to main), `agents/feat` checked out with one own commit.
 */
function repoFixture() {
  const root = scratch()
  const repo = join(root, 'repo')
  mkdirSync(repo)
  sh(repo, 'init', '-q', '-b', 'main')
  write(repo, '.gitignore', '/.kovo/\n/node_modules/\n')
  const base = commit(repo, 'src/a.ts', 'export const a = 1\n')
  seedGraderTree(repo, checkerClosure())
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', 'ignore + checker')
  const baseSha = sh(repo, 'rev-parse', 'HEAD')
  sh(repo, 'checkout', '-q', '-b', 'agents/feat')
  const tip = commit(repo, 'src/b.ts', 'export const b = 2\n')
  return { root, repo, base, baseSha, tip }
}
function brief(dir: string, manifest: object | null, stream = 'feat'): string {
  const p = join(dir, `brief-${(n += 1)}.md`)
  const block = manifest
    ? `\n## Deliverable Check\n\n\`\`\`json\n${JSON.stringify(manifest)}\n\`\`\`\n`
    : ''
  writeFileSync(p, `# Stream: ${stream}\n\nDo the thing.\n${block}`)
  return p
}
const present = (value: unknown): DeliverableManifest => {
  const p = manifestFromValue(value, 1)
  assert.equal(p.kind, 'present', JSON.stringify(p))
  return (p as Extract<typeof p, { kind: 'present' }>).manifest
}
const invalid = (value: unknown): string => {
  const p = manifestFromValue(value, 1)
  assert.equal(p.kind, 'invalid', JSON.stringify(p))
  return (p as Extract<typeof p, { kind: 'invalid' }>).errors.join('\n')
}
const receipt = (o: Record<string, unknown> = {}) =>
  JSON.stringify({
    schema: GATE_OVERRIDE_SCHEMA,
    rule_id: 'proof',
    reason: 'stale_path',
    evidence: 'scripts/old.mts was renamed to scripts/new.mts in 1a2b3c4',
    created_at: '2026-12-19T10:00:00.000Z',
    ...o,
  })
const runScript = (
  script: string,
  args: string[],
  env: Record<string, string | undefined> = {},
  cwd = ROOT,
) => {
  const r = spawnSync(NODE, [join(ROOT, script), ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV, NODE_TEST_CONTEXT: undefined, ...env },
  })
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

describe('exit_commands schema + normalized ADT', () => {
  it('normalizes defaults and every stdout assertion shape; an exit_commands-only manifest is non-empty', () => {
    const m = present({
      exit_commands: [
        { id: 'a', cmd: ['node', '--version'] },
        { id: 'b', cmd: ['x'], expect_exit: 3, cwd: 'scripts', must_match_stdout: 'ok' },
        { id: 'c', cmd: ['x'], must_not_match_stdout: 'FP' },
        { id: 'd.e-f', cmd: ['x'], must_match_stdout: 'ok', must_not_match_stdout: 'FP' },
      ],
    })
    assert.deepEqual(m.must_exist, [])
    assert.deepEqual(m.must_not_exist, [])
    assert.deepEqual(m.exit_commands, [
      { id: 'a', cmd: ['node', '--version'], expectExit: 0, stdout: { kind: 'any' }, cwd: '.' },
      {
        id: 'b',
        cmd: ['x'],
        expectExit: 3,
        stdout: { kind: 'match', pattern: 'ok' },
        cwd: 'scripts',
      },
      {
        id: 'c',
        cmd: ['x'],
        expectExit: 0,
        stdout: { kind: 'not_match', pattern: 'FP' },
        cwd: '.',
      },
      {
        id: 'd.e-f',
        cmd: ['x'],
        expectExit: 0,
        stdout: { kind: 'both', match: 'ok', notMatch: 'FP' },
        cwd: '.',
      },
    ])
    // The host's --manifest-b64 payload round-trips to the same ADT.
    assert.deepEqual(present(JSON.parse(JSON.stringify(manifestToWire(m)))), m)
  })

  it('rejects unknown keys, bad argv, duplicate / reserved ids, shell evaluation, bad regex, exit and cwd', () => {
    const one = (rule: object) => invalid({ exit_commands: [rule] })
    assert.match(one({ id: 'a', cmd: ['x'], shell: true }), /unknown key "shell"/)
    assert.match(one({ id: 'a', cmd: [] }), /non-empty argv array/)
    assert.match(one({ id: 'a', cmd: 'node x' }), /non-empty argv array/)
    assert.match(one({ id: 'a', cmd: ['node', ''] }), /non-empty strings/)
    assert.match(one({ id: 'A', cmd: ['x'] }), /"id" must match/)
    assert.match(one({ id: 'brief', cmd: ['x'] }), /reserved/)
    assert.match(
      invalid({
        exit_commands: [
          { id: 'a', cmd: ['x'] },
          { id: 'a', cmd: ['y'] },
        ],
      }),
      /duplicate id "a"/,
    )
    for (const cmd of [
      ['bash', '-c', 'true'],
      ['/bin/sh', '-lc', 'true'],
      ['zsh', '-xc', 'true'],
      ['cmd', '/c', 'dir'],
      ['pwsh', '-Command', 'ls'],
      ['dash', '--command', 'true'],
    ])
      assert.match(one({ id: 'a', cmd }), /must not evaluate a shell string/, cmd.join(' '))
    assert.match(one({ id: 'a', cmd: ['x'], must_match_stdout: '(' }), /not a valid RegExp/)
    assert.match(one({ id: 'a', cmd: ['x'], expect_exit: 256 }), /0\.\.255/)
    assert.match(one({ id: 'a', cmd: ['x'], expect_exit: 1.5 }), /0\.\.255/)
    assert.match(one({ id: 'a', cmd: ['x'], cwd: '../up' }), /"cwd" must not contain/)
    assert.match(one({ id: 'a', cmd: ['x'], cwd: '/abs' }), /"cwd" must be repo-relative/)
    assert.match(invalid({ exit_commands: {} }), /"exit_commands" must be an array/)
    assert.match(
      invalid({ exit_commands: [] }),
      /no must_exist \/ must_not_exist \/ exit_commands rules/,
    )
    // A script path without -c stays allowed.
    assert.equal(
      present({ exit_commands: [{ id: 'a', cmd: ['bash', 'scripts/foo.sh'] }] }).exit_commands
        .length,
      1,
    )
  })
})

describe('findDuplicateGateExitCommands + brief lint (real process)', () => {
  const rule = (id: string, cmd: [string, ...string[]]): ExitCommandRule => ({
    id,
    cmd,
    expectExit: 0,
    stdout: { kind: 'any' },
    cwd: '.',
  })
  it('flags whole-repo gate re-runs, keeps targeted checks', () => {
    const found = findDuplicateGateExitCommands([
      rule('gate', ['bash', 'scripts/worker-gate.sh']),
      rule('tsc', ['npx', 'tsc', '--noEmit']),
      rule('npm', ['npm', 'test']),
      rule('fast', ['bash', 'scripts/run-fast-tests.sh']),
      rule('fast-one', ['bash', 'scripts/run-fast-tests.sh', 'tests/a.test.ts']),
      rule('npm-one', ['npm', 'test', '--', 'tests/a.test.ts']),
      rule('node-test', ['node', '--test', 'tests/a.test.ts']),
      rule('proof', ['node', 'scripts/proof-gt-replay.mts', '--fail-on-fp', '--summary']),
    ])
    assert.deepEqual(
      found.map(f => f.id),
      ['gate', 'tsc', 'npm', 'fast'],
    )
  })

  it('check-worker-brief rejects a duplicate-gate exit command (unwaivable) and passes a targeted one', () => {
    const dir = scratch()
    const bad = brief(dir, {
      exit_commands: [{ id: 'gate', cmd: ['bash', 'scripts/worker-gate.sh'] }],
    })
    const r = runScript('scripts/check-worker-brief.mjs', [bad, '--json'])
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /deliverable-exit-cmd-duplicate-gate/)
    const good = brief(dir, {
      exit_commands: [{ id: 'one', cmd: ['node', '--test', 'tests/a.test.ts'] }],
    })
    const ok = runScript('scripts/check-worker-brief.mjs', [good])
    assert.equal(ok.status, 0, ok.out)
  })
})

describe('localCommandRunner + evaluateDeliverableCheck (fail closed)', () => {
  const rule = (o: Partial<ExitCommandRule> & Pick<ExitCommandRule, 'cmd'>): ExitCommandRule => ({
    id: 'r',
    expectExit: 0,
    stdout: { kind: 'any' },
    cwd: '.',
    ...o,
  })
  it('passes on the expected exit + stdout, fails on exit / stdout / cwd / spawn errors', async () => {
    const dir = scratch()
    mkdirSync(join(dir, 'sub'))
    const echo = (code: number, text: string) =>
      [NODE, '-e', `console.log(${JSON.stringify(text)});process.exit(${code})`] as [
        string,
        ...string[],
      ]
    assert.equal(
      localCommandRunner(
        rule({ cmd: echo(0, 'ok 3 rules'), stdout: { kind: 'match', pattern: 'ok \\d' } }),
        dir,
      ),
      null,
    )
    assert.equal(localCommandRunner(rule({ cmd: echo(4, 'x'), expectExit: 4 }), dir), null)
    const cwdRule = rule({
      cmd: [NODE, '-e', 'console.log(process.cwd())'],
      cwd: 'sub',
      stdout: { kind: 'match', pattern: 'sub\\s*$' },
    })
    assert.equal(localCommandRunner(cwdRule, dir), null)
    const exit = localCommandRunner(rule({ cmd: echo(1, 'x') }), dir)
    assert.equal(exit?.code, 'DELIVERABLE_EXIT_COMMAND_FAILED')
    assert.match(exit?.detail ?? '', /exit 1 \(want 0\)/)
    const fp = localCommandRunner(
      rule({ cmd: echo(0, 'FP: 1'), stdout: { kind: 'both', match: 'FP', notMatch: 'FP: [1-9]' } }),
      dir,
    )
    assert.match(fp?.detail ?? '', /stdout matches/)
    const miss = localCommandRunner(
      rule({ cmd: echo(0, 'nope'), stdout: { kind: 'match', pattern: 'ok' } }),
      dir,
    )
    assert.match(miss?.detail ?? '', /does not match/)
    assert.equal(
      localCommandRunner(rule({ cmd: echo(0, ''), cwd: 'gone' }), dir)?.code,
      'DELIVERABLE_ANCHOR_MISSING',
    )
    const enoent = localCommandRunner(rule({ cmd: ['kovo-no-such-binary-xyz'] }), dir)
    assert.match(enoent?.detail ?? '', /spawn failed/)
    const killed = localCommandRunner(
      rule({ cmd: [NODE, '-e', 'process.kill(process.pid, "SIGTERM")'] }),
      dir,
    )
    assert.match(killed?.detail ?? '', /killed by SIGTERM/)
  })

  it('evaluateDeliverableCheck runs exit commands through the injected runner after the static rules', async () => {
    const dir = scratch()
    const m = present({
      must_exist: [{ kind: 'file', path: 'x.ts' }],
      exit_commands: [{ id: 'a', cmd: ['x'] }],
    })
    const seen: string[] = []
    const failures = await evaluateDeliverableCheck(m, dir, r => {
      seen.push(r.id)
      return { code: 'DELIVERABLE_EXIT_COMMAND_FAILED', rule: r.id, detail: 'stub' }
    })
    assert.deepEqual(seen, ['a'])
    assert.deepEqual(
      failures.map(f => f.code),
      ['DELIVERABLE_MISSING', 'DELIVERABLE_EXIT_COMMAND_FAILED'],
    )
  })
})

describe('check-cutover-manifest CLI (real process)', () => {
  const b64 = (v: object) => Buffer.from(JSON.stringify(v), 'utf8').toString('base64')
  it('--manifest-b64 runs exit_commands fail closed', () => {
    const dir = scratch()
    const pass = runScript('scripts/check-cutover-manifest.mts', [
      '--manifest-b64',
      b64({
        exit_commands: [
          { id: 'a', cmd: [NODE, '-e', 'console.log("ok")'], must_match_stdout: 'ok' },
        ],
      }),
      '--repo',
      dir,
    ])
    assert.equal(pass.status, 0, pass.out)
    assert.match(pass.out, /OK 1 deliverable rule\(s\) hold/)
    const fail = runScript('scripts/check-cutover-manifest.mts', [
      '--manifest-b64',
      b64({ exit_commands: [{ id: 'a', cmd: [NODE, '-e', 'process.exit(2)'] }] }),
      '--repo',
      dir,
    ])
    assert.equal(fail.status, 1, fail.out)
    assert.match(fail.out, /DELIVERABLE_EXIT_COMMAND_FAILED exit_command a/)
    const bad = runScript('scripts/check-cutover-manifest.mts', [
      '--manifest-b64',
      b64({ exit_commands: [{ id: 'a', cmd: ['bash', '-c', 'x'] }] }),
      '--repo',
      dir,
    ])
    assert.equal(bad.status, 1, bad.out)
    assert.match(bad.out, /DELIVERABLE_SCHEMA_INVALID/)
    assert.equal(runScript('scripts/check-cutover-manifest.mts', ['--repo', dir]).status, 2)
  })

  it('--allow-override: a valid receipt passes, an invalid or git-tracked one fails; without the flag it is ignored', () => {
    const f = repoFixture()
    const failing = brief(f.root, {
      exit_commands: [{ id: 'proof', cmd: [NODE, '-e', 'process.exit(1)'] }],
    })
    const args = ['--brief', failing, '--repo', f.repo]
    write(f.repo, GATE_OVERRIDE_REL, receipt())
    assert.equal(runScript('scripts/check-cutover-manifest.mts', args).status, 1)
    const ok = runScript('scripts/check-cutover-manifest.mts', [...args, '--allow-override'])
    assert.equal(ok.status, 0, ok.out)
    assert.match(ok.out, /HANDOFF_OVERRIDE_RECORDED rule_id=proof reason=stale_path/)
    write(f.repo, GATE_OVERRIDE_REL, receipt({ rule_id: 'not-a-rule' }))
    const wrong = runScript('scripts/check-cutover-manifest.mts', [...args, '--allow-override'])
    assert.equal(wrong.status, 1, wrong.out)
    assert.match(wrong.out, /GATE_OVERRIDE_INVALID .*names no Deliverable Check rule/)
    write(f.repo, GATE_OVERRIDE_REL, receipt())
    sh(f.repo, 'add', '-f', GATE_OVERRIDE_REL)
    const tracked = runScript('scripts/check-cutover-manifest.mts', [...args, '--allow-override'])
    assert.equal(tracked.status, 1, tracked.out)
    assert.match(tracked.out, /GATE_OVERRIDE_COMMITTED/)
  })
})

describe('kovo-gate-override CLI (real process)', () => {
  it('writes a valid receipt atomically, validated against $KOVO_WORKER_BRIEF', () => {
    const f = repoFixture()
    const b = brief(f.root, {
      must_exist: [{ kind: 'file', path: 'src/b.ts' }],
      exit_commands: [{ id: 'proof', cmd: ['x'] }],
    })
    const args = [
      '--rule-id',
      'proof',
      '--reason',
      'wrong_premise',
      '--evidence',
      ' the route was removed in 9f8e7d6 ',
      '--repo',
      f.repo,
    ]
    const r = runScript('scripts/kovo-gate-override.mts', args, { KOVO_WORKER_BRIEF: b })
    assert.equal(r.status, 0, r.out)
    assert.match(r.out, /HANDOFF_OVERRIDE_RECORDED rule_id=proof reason=wrong_premise/)
    const raw = readFileSync(join(f.repo, GATE_OVERRIDE_REL), 'utf8')
    const parsed = parseGateOverrideReceipt(raw, parseDeliverableCheckManifest(b))
    assert.equal(parsed.kind, 'valid', JSON.stringify(parsed))
    assert.equal(
      parsed.kind === 'valid' && parsed.receipt.evidence,
      'the route was removed in 9f8e7d6',
    )
    for (const id of ['must_exist:0', 'brief']) {
      const ok = runScript(
        'scripts/kovo-gate-override.mts',
        ['--rule-id', id, '--reason', 'non_repro', '--evidence', 'x', '--repo', f.repo],
        { KOVO_WORKER_BRIEF: b },
      )
      assert.equal(ok.status, 0, ok.out)
    }
  })

  it('exits 2 on a bad reason, empty evidence, an unknown rule id, an unreadable brief, or a tracked receipt', () => {
    const f = repoFixture()
    const b = brief(f.root, { exit_commands: [{ id: 'proof', cmd: ['x'] }] })
    const run = (args: string[], env: Record<string, string> = { KOVO_WORKER_BRIEF: b }) =>
      runScript('scripts/kovo-gate-override.mts', [...args, '--repo', f.repo], env)
    assert.equal(run(['--rule-id', 'proof', '--reason', 'because', '--evidence', 'x']).status, 2)
    assert.equal(run(['--rule-id', 'proof', '--reason', 'non_repro', '--evidence', '  ']).status, 2)
    assert.match(
      run(['--rule-id', 'must_exist:0', '--reason', 'non_repro', '--evidence', 'x']).out,
      /names no Deliverable Check rule/,
    )
    assert.equal(
      run(['--rule-id', 'proof', '--reason', 'non_repro', '--evidence', 'x'], {
        KOVO_WORKER_BRIEF: join(f.root, 'gone.md'),
      }).status,
      2,
    )
    assert.equal(run(['--rule-id', 'proof']).status, 2)
    assert.equal(existsSync(join(f.repo, GATE_OVERRIDE_REL)), false)
    write(f.repo, GATE_OVERRIDE_REL, receipt())
    sh(f.repo, 'add', '-f', GATE_OVERRIDE_REL)
    const tracked = run(['--rule-id', 'proof', '--reason', 'non_repro', '--evidence', 'x'])
    assert.equal(tracked.status, 2, tracked.out)
    assert.match(tracked.out, /GATE_OVERRIDE_COMMITTED/)
  })
})

function parseDeliverableCheckManifest(path: string): DeliverableManifest {
  const p = parseDeliverableCheck(readFileSync(path, 'utf8'))
  assert.equal(p.kind, 'present')
  return (p as Extract<typeof p, { kind: 'present' }>).manifest
}

describe('receipt ADT + committed receipt', () => {
  it('parseGateOverrideReceipt is strict', () => {
    const m = present({
      must_not_exist: [{ kind: 'file', path: 'x' }],
      exit_commands: [{ id: 'proof', cmd: ['x'] }],
    })
    assert.equal(parseGateOverrideReceipt(receipt(), m).kind, 'valid')
    assert.equal(
      parseGateOverrideReceipt(receipt({ rule_id: 'must_not_exist:0' }), m).kind,
      'valid',
    )
    assert.equal(parseGateOverrideReceipt(receipt({ rule_id: 'anything-ok' }), null).kind, 'valid')
    const bad = (raw: string) => {
      const p = parseGateOverrideReceipt(raw, m)
      assert.equal(p.kind, 'invalid', raw)
      return p.kind === 'invalid' ? p.errors.join('\n') : ''
    }
    assert.match(bad('{'), /malformed JSON/)
    assert.match(bad('[]'), /JSON object/)
    assert.match(bad(receipt({ extra: 1 })), /unknown key "extra"/)
    assert.match(bad(JSON.stringify({ schema: GATE_OVERRIDE_SCHEMA })), /missing key "rule_id"/)
    assert.match(bad(receipt({ reason: 'meh' })), /"reason" must be one of/)
    assert.match(bad(receipt({ evidence: ' ' })), /"evidence"/)
    assert.match(bad(receipt({ created_at: 'yesterday' })), /ISO-8601/)
    assert.match(bad(receipt({ created_at: '2026-13-45T99:99:00Z' })), /ISO-8601/)
    assert.match(bad(receipt({ rule_id: 'must_exist:0' })), /names no Deliverable Check rule/)
    assert.match(bad(receipt({ schema: 'v0' })), /"schema"/)
  })

  it('hasCommittedGateOverride: tip-tracked or touched by any commit since base (even if later removed)', () => {
    const f = repoFixture()
    assert.equal(hasCommittedGateOverride(f.repo, f.baseSha, 'agents/feat', git), false)
    assert.equal(hasCommittedGateOverride(f.repo, f.baseSha, 'agents/missing', git), false)
    commit(f.repo, GATE_OVERRIDE_REL, receipt(), true)
    assert.equal(hasCommittedGateOverride(f.repo, f.baseSha, 'agents/feat', git), true)
    sh(f.repo, 'rm', '-q', '--cached', GATE_OVERRIDE_REL)
    sh(f.repo, 'commit', '-q', '-m', 'drop receipt')
    assert.equal(hasCommittedGateOverride(f.repo, null, 'agents/feat', git), false)
    assert.equal(hasCommittedGateOverride(f.repo, f.baseSha, 'agents/feat', git), true)
  })
})

describe('remote relay + host settlement', () => {
  const quiet = () => {
    const lines: string[] = []
    return { lines, say: (l: string) => void lines.push(l) }
  }
  it('worker-exec marker round-trips through parseJobLog; settleGateOverride settles handoff / fails closed', () => {
    const f = repoFixture()
    const b = brief(f.root, { exit_commands: [{ id: 'proof', cmd: ['x'] }] })
    write(f.repo, GATE_OVERRIDE_REL, receipt())
    const line = gateOverrideMarkerLine(f.repo)
    assert.ok(line?.startsWith(GATE_OVERRIDE_MARKER))
    assert.equal(gateOverrideMarkerLine(f.root), null)
    const markers = results.parseJobLog(
      `noise\n${line}\n[kovo-dispatch] DONE status=clean exit=0\n`,
    )
    assert.equal(markers.gateOverrideRaw, receipt())
    const job = {
      stream: 'feat',
      mode: 'implement',
      branch: 'agents/feat',
      baseSha: f.baseSha,
      promptFile: b,
    }
    const q = quiet()
    const settled = settleGateOverride(job, markers.gateOverrideRaw, true, {
      repoRoot: f.repo,
      git,
      say: q.say,
    })
    assert.deepEqual(settled, {
      exit: 0,
      detail: HANDOFF_OVERRIDE_DETAIL,
      gateOverride: {
        ruleId: 'proof',
        reason: 'stale_path',
        evidence: JSON.parse(receipt()).evidence,
        sha: f.tip,
      },
    })
    assert.match(
      q.lines.join('\n'),
      /HANDOFF_OVERRIDE job=feat state=handoff_override rule_id=proof reason=stale_path sha=[0-9a-f]{40} branch=agents\/feat evidence="/,
    )
    // Local job without a marker: the worktree receipt; a non-zero worker exit settles nothing.
    assert.equal(
      settleGateOverride({ ...job, localWorktree: f.repo }, null, true, {
        repoRoot: f.repo,
        git,
        say: q.say,
      })?.detail,
      HANDOFF_OVERRIDE_DETAIL,
    )
    assert.equal(
      settleGateOverride(job, receipt(), false, { repoRoot: f.repo, git, say: q.say }),
      null,
    )
    assert.equal(settleGateOverride(job, null, true, { repoRoot: f.repo, git, say: q.say }), null)
    const inv = settleGateOverride(job, receipt({ rule_id: 'nope' }), true, {
      repoRoot: f.repo,
      git,
      say: q.say,
    })
    assert.deepEqual(inv, { exit: 1, detail: 'gate-override-invalid' })
    commit(f.repo, GATE_OVERRIDE_REL, receipt(), true)
    assert.deepEqual(settleGateOverride(job, null, false, { repoRoot: f.repo, git, say: q.say }), {
      exit: 1,
      detail: 'gate-override-committed',
    })
    assert.match(q.lines.join('\n'), /GATE_OVERRIDE_INVALID[\s\S]*GATE_OVERRIDE_COMMITTED/)
  })

  it('JobDoneResultV1 validates gateOverride strictly', () => {
    const base = {
      schema: 'kovo.job-done/v1',
      stream: 's',
      node: 'local',
      exit: 0,
      detail: HANDOFF_OVERRIDE_DETAIL,
      out: null,
      merge: null,
      worktree: null,
      handoffPath: null,
    }
    const g = { ruleId: 'proof', reason: 'non_repro', evidence: 'x', sha: null }
    assert.deepEqual(parseJobDoneResultV1({ ...base, gateOverride: g }).value?.gateOverride, g)
    for (const bad of [
      { ...g, reason: 'x' },
      { ...g, evidence: '' },
      { ...g, sha: 'abc' },
      { ...g, extra: 1 },
      { ruleId: 'p' },
    ])
      assert.equal(
        parseJobDoneResultV1({ ...base, gateOverride: bad }).ok,
        false,
        JSON.stringify(bad),
      )
  })
})

describe('job-done: handoff_override bypass + host deliverable gate (runJobDone)', () => {
  function jobDone(f: ReturnType<typeof repoFixture>, job: Record<string, unknown>, log: string) {
    const resultsDir = join(f.root, 'results')
    mkdirSync(resultsDir, { recursive: true })
    const ctxFile = join(f.root, `ctx-${(n += 1)}.json`)
    writeFileSync(
      ctxFile,
      JSON.stringify({
        repoRoot: f.repo,
        resultsDir,
        jobs: {
          feat: {
            stream: 'feat',
            mode: 'implement',
            branch: 'agents/feat',
            baseSha: f.baseSha,
            ...job,
          },
        },
      }),
    )
    const logFile = join(f.root, `job-${n}.log`)
    writeFileSync(logFile, `${log}[kovo-dispatch] DONE status=clean exit=0 stream=feat\n`)
    const state = join(f.root, 'state')
    mkdirSync(state, { recursive: true })
    const lines: string[] = []
    const env = {
      ...process.env,
      ...GIT_ENV,
      JOB_NAME: 'feat',
      JOB_EXIT: '0',
      JOB_LOG: logFile,
      JOB_NODE: 'remote-1',
      KOVO_TMPDIR: join(f.root, 'tmp'),
      KOVO_STATE_DIR: state,
    }
    return results
      .runJobDone(['--ctx', ctxFile], { env, stderr: { write: (s: string) => void lines.push(s) } })
      .then((code: number) => ({
        code,
        lines: lines.join(''),
        result: JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8')),
      }))
  }

  it('a relayed valid receipt settles handoff_override: exit 0, branch preserved, never merge-pending', async () => {
    const f = repoFixture()
    const b = brief(f.root, {
      exit_commands: [{ id: 'proof', cmd: [NODE, '-e', 'process.exit(1)'] }],
    })
    const marker = `${GATE_OVERRIDE_MARKER}${Buffer.from(receipt(), 'utf8').toString('base64')}\n`
    const r = await jobDone(f, { promptFile: b, autoMerge: true, deferMerge: true }, marker)
    assert.equal(r.code, 0)
    assert.equal(r.result.exit, 0)
    assert.equal(r.result.detail, HANDOFF_OVERRIDE_DETAIL)
    assert.equal(r.result.mergePending, undefined)
    assert.deepEqual(r.result.gateOverride, {
      ruleId: 'proof',
      reason: 'stale_path',
      evidence: JSON.parse(receipt()).evidence,
      sha: f.tip,
    })
    assert.match(r.lines, /HANDOFF_OVERRIDE job=feat state=handoff_override/)
    assert.doesNotMatch(r.lines, /MERGE_DEFERRED|DELIVERABLE_CHECK_FAILED/)
    assert.equal(sh(f.repo, 'rev-parse', 'refs/heads/agents/feat'), f.tip)
  })

  it('a committed receipt or an invalid one fails closed; never enqueued', async () => {
    const f = repoFixture()
    const b = brief(f.root, {
      exit_commands: [{ id: 'proof', cmd: [NODE, '-e', 'process.exit(0)'] }],
    })
    const bad = `${GATE_OVERRIDE_MARKER}${Buffer.from(receipt({ reason: 'meh' }), 'utf8').toString('base64')}\n`
    const inv = await jobDone(f, { promptFile: b, autoMerge: true, deferMerge: true }, bad)
    assert.deepEqual(
      [inv.result.exit, inv.result.detail, inv.result.mergePending],
      [1, 'gate-override-invalid', undefined],
    )
    commit(f.repo, GATE_OVERRIDE_REL, receipt(), true)
    const committed = await jobDone(f, { promptFile: b, autoMerge: true, deferMerge: true }, '')
    assert.deepEqual(
      [committed.result.exit, committed.result.detail],
      [1, 'gate-override-committed'],
    )
  })

  it('the host deliverable gate runs exit_commands on the branch tip before any gate (fail closed)', async () => {
    const f = repoFixture()
    const failing = brief(f.root, {
      must_exist: [{ kind: 'file', path: 'src/b.ts' }],
      exit_commands: [
        {
          id: 'proof',
          cmd: [NODE, '-e', 'process.exit(require("fs").existsSync("src/b.ts") ? 3 : 0)'],
        },
      ],
    })
    const red = await jobDone(f, { promptFile: failing }, '')
    assert.deepEqual([red.result.exit, red.result.detail], [1, 'deliverable-check-failed'])
    assert.match(
      red.lines,
      /DELIVERABLE_CHECK_FAILED job=feat branch=agents\/feat exit=1 .*DELIVERABLE_EXIT_COMMAND_FAILED exit_command proof/,
    )
    const passing = brief(f.root, {
      exit_commands: [
        {
          id: 'proof',
          cmd: [NODE, '-e', 'console.log(require("fs").readFileSync("src/b.ts","utf8"))'],
          must_match_stdout: 'b = 2',
        },
      ],
    })
    const green = await jobDone(f, { promptFile: passing }, '')
    assert.deepEqual([green.result.exit, green.result.detail], [0, null])
  })
})

describe('runHostDeliverableGate placement', () => {
  it('exit_commands on a local-disabled host go through the deliverableExitCmd heavy runner (unplaced = fail)', () => {
    const f = repoFixture()
    const b = brief(f.root, { exit_commands: [{ id: 'proof', cmd: ['true'] }] })
    const state = join(f.root, 'state')
    mkdirSync(state, { recursive: true })
    writeFileSync(
      join(state, 'compute-pool.json'),
      JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'kovo-test-nohost-1'] }),
    )
    // Drop the runner's ambient CI=true: poolOffByEnv pins CI hosts local, bypassing the heavy runner.
    const { CI: _ambientCi, ...hostEnv } = process.env
    const env = {
      ...hostEnv,
      ...GIT_ENV,
      KOVO_STATE_DIR: state,
      KOVO_TMPDIR: join(f.root, 'tmp'),
    }
    const specs: { kind: string; argv: readonly string[] }[] = []
    const lines: string[] = []
    const verdict = runHostDeliverableGate(
      { stream: 'feat', branch: 'agents/feat', promptFile: b },
      {
        repoRoot: f.repo,
        env,
        git,
        say: l => void lines.push(l),
        runHeavy: s => {
          specs.push({ kind: s.kind, argv: s.argv })
          return {
            status: null,
            stdout: '',
            stderr: 'deliverable-exit-cmd not run (no remote); failing closed',
          }
        },
      },
    )
    assert.equal(verdict.ok, false)
    assert.deepEqual(
      specs.map(s => s.kind),
      ['deliverableExitCmd'],
    )
    // The placed argv is the base-pinned checker program (base-pinned-grader.mts), never the branch's own copy.
    assert.deepEqual(specs[0]!.argv.slice(0, 2), ['bash', '-c'])
    assert.match(
      specs[0]!.argv[2]!,
      /git archive .*node "\$G\/tree\/"'scripts\/check-cutover-manifest\.mts' '--manifest-b64'/s,
    )
    assert.equal(JOB_DONE_HEAVY.deliverableExitCmd.jobKind, 'pre-enqueue-check')
    assert.match(lines.join('\n'), /DELIVERABLE_CHECK_INFRA_FAULT .*exit=none/)
    // No brief block on a cutover-shaped stream is a failure; on an ad-hoc stream it passes.
    const none = brief(f.root, null)
    const deps = {
      repoRoot: f.repo,
      env,
      git,
      say: () => {},
      runHeavy: () => assert.fail('no run'),
    }
    assert.equal(
      runHostDeliverableGate({ stream: 'feat', branch: 'agents/feat', promptFile: none }, deps).ok,
      true,
    )
    assert.equal(
      runHostDeliverableGate({ stream: 'x-cutover', branch: 'agents/feat', promptFile: none }, deps)
        .ok,
      false,
    )
  })
})

describe('summary + DAG: handoff_override is counted apart and never unlocks strict dependents', () => {
  it('formatSummary counts handoff_override separately with rule facts on the row', () => {
    const g = { ruleId: 'proof', reason: 'non_repro', evidence: 'x', sha: 'a'.repeat(40) }
    const text = results.formatSummary(
      [
        {
          stream: 's1',
          mode: 'implement',
          model: 'm',
          exit: 0,
          detail: HANDOFF_OVERRIDE_DETAIL,
          gateOverride: g,
          branch: 'agents/s1',
        },
        { stream: 's2', mode: 'implement', model: 'm', exit: 0, detail: null },
        {
          stream: 's3',
          mode: 'implement',
          model: 'm',
          exit: 1,
          detail: 'deliverable-check-failed',
        },
      ],
      1,
    )
    assert.match(text, /DONE exit=1 jobs=3 ok=1 handoff=0 handoff_override=1 failed=1 merged=0/)
    assert.match(text, /s1 \| .*state=handoff_override rule_id=proof reason=non_repro sha=aaaaaaaa/)
  })

  it('runDag records status handoff_override: dependsOn dependents skip, leaseWait dependents run', async () => {
    const state = scratch()
    const nodes = [
      { id: 'a', kind: 'job', dependsOn: [] },
      { id: 'strict', kind: 'job', dependsOn: ['a'] },
      { id: 'soft', kind: 'job', dependsOn: [], leaseWait: ['a'] },
    ]
    const ran: string[] = []
    const res: Map<string, { status: string }> = await dag.runDag(nodes, {
      env: { ...process.env, KOVO_STATE_DIR: state },
      runNode: async (node: { id: string }) => {
        ran.push(node.id)
        return node.id === 'a'
          ? { exit: 0, detail: HANDOFF_OVERRIDE_DETAIL }
          : { exit: 0, detail: null }
      },
    })
    assert.equal(res.get('a')?.status, 'handoff_override')
    assert.equal(res.get('strict')?.status, 'skipped-upstream-failed')
    assert.equal(res.get('soft')?.status, 'ok')
    assert.deepEqual(ran.sort(), ['a', 'soft'])
  })
})

describe('worker prompt discoverability', () => {
  it('the pre-exit checklist documents exit_commands and the override CLI', () => {
    const text = formatPreExitChecklist()
    assert.ok(text.includes(formatGateOverrideChecklist()))
    assert.match(
      text,
      /node scripts\/kovo-gate-override\.mts --rule-id <id> --reason <stale_path\|wrong_premise\|non_repro\|env_unavailable>/,
    )
    assert.match(text, /state=handoff_override/)
  })
})
