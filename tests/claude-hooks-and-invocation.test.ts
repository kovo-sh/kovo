/**
 * Tracked Claude Code hooks (`.claude/settings.json` -> `scripts/lib/claude-hooks.mts`) and the pinned
 * `dispatch-worker.mjs` claude invocation. Real processes only: the hook CLI is spawned with real hook JSON on
 * stdin inside a throwaway linked git worktree, and `dispatch-worker.mjs --dry-run` is spawned end to end.
 */
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HOOKS = join(ROOT, 'scripts', 'lib', 'claude-hooks.mts')
const DISPATCH = join(ROOT, 'scripts', 'dispatch-worker.mjs')

let tmp = ''
let mainRepo = ''
let worktree = ''
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

before(() => {
  tmp = mkdtempSync(join(tmpdir(), 'kovo-claude-hooks-'))
  mainRepo = join(tmp, 'repo')
  worktree = join(tmp, 'wt')
  mkdirSync(join(mainRepo, 'src'), { recursive: true })
  git(tmp, 'init', '-q', '-b', 'main', mainRepo)
  writeFileSync(join(mainRepo, 'src', 'big.ts'), 'export const a = 1\n'.repeat(790))
  git(mainRepo, 'add', '.')
  git(mainRepo, 'commit', '-q', '-m', 'init')
  git(mainRepo, 'worktree', 'add', '-q', '-b', 'agents/hooks', worktree)
})
after(() => rmSync(tmp, { recursive: true, force: true }))

/** Hermetic: a dispatched worker running this suite inherits `KOVO_WORKER_GUARD=1`; only `guard` sets it here. */
function hook(event: string, input: Record<string, unknown>, guard?: string) {
  const env = { ...process.env }
  delete env.KOVO_WORKER_GUARD
  if (guard !== undefined) env.KOVO_WORKER_GUARD = guard
  const r = spawnSync(process.execPath, [HOOKS, event], {
    input: JSON.stringify(input),
    encoding: 'utf8',
    cwd: ROOT,
    env,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}
const bash = (command: string, cwd = worktree, guard?: string) =>
  hook('PreToolUse', { cwd, tool_name: 'Bash', tool_input: { command } }, guard)

describe('claude-hooks PreToolUse (Bash) in a linked worker worktree', () => {
  it('blocks full worker-gate, bare npm test, git push, git stash, and checkout main with exit 2', () => {
    for (const command of [
      'bash scripts/worker-gate.sh',
      'cd . && bash scripts/worker-gate.sh 2>&1 | tail -20',
      'npm test',
      'git push origin HEAD',
      'git -C . push',
      'git stash',
      'git checkout main',
      "bash -c 'npm run test'",
      'git --git-dir .git push origin HEAD',
      'git --work-tree . --namespace x stash',
      'echo `git push`',
      'echo "$(git stash)"',
      'x=$(cd . && git checkout main)',
      'eval "git push"',
      'cat <<EOF\n$(git push)\nEOF',
      'cat <<\'EOF\' && echo "$(git stash)"\nliteral\nEOF',
    ]) {
      const r = bash(command)
      assert.equal(r.code, 2, command)
      assert.match(r.stderr, /^\[kovo-hooks\] blocked: /, command)
    }
  })

  it('allows preflight, targeted tests, tsc, sim-gate, reads of the gate script, and commits', () => {
    for (const command of [
      'bash scripts/worker-self-check.sh --fix',
      'bash scripts/worker-gate.sh --preflight',
      'bash scripts/worker-gate.sh --print-static-checks',
      'npx vitest run tests/foo.test.ts',
      'node --test tests/foo.test.ts',
      'npm test -- tests/foo.test.ts',
      'npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo',
      'bash scripts/sim-gate.sh',
      'grep -n preflight scripts/worker-gate.sh',
      'git commit -m "feat: x" && git log -1',
      'git stash list',
      'git merge-base HEAD main',
      "git commit -m 'fix `git push` guard'",
      "echo '$(git stash)'",
      'git --git-dir=.git log -1',
      'echo "$(git rev-parse HEAD)"',
      "python3 - <<'EOF'\nprint('echo \"$(git stash)\" `git push`')\nEOF",
      'cat <<-"EOF" > f.txt\n\techo "$(git push)"\n\tEOF\ngit status',
      'cat <<< "git push"',
    ]) {
      const r = bash(command)
      assert.equal(r.code, 0, `${command}: ${r.stderr}`)
    }
  })

  it('never blocks the unmarked main checkout (orchestrator owns push/merge) and fails open on malformed stdin', () => {
    assert.equal(bash('git push origin main', mainRepo).code, 0)
    assert.equal(
      bash('git push origin main', mainRepo, '0').code,
      0,
      'only KOVO_WORKER_GUARD=1 arms it',
    )
    const r = spawnSync(process.execPath, [HOOKS, 'PreToolUse'], {
      input: '{not json',
      encoding: 'utf8',
    })
    assert.equal(r.status, 0)
    assert.match(r.stderr, /not JSON; allowing/)
  })
})

describe('claude-hooks PreToolUse under KOVO_WORKER_GUARD=1 (ops workers in the main checkout)', () => {
  it('blocks git push / stash / checkout main in a non-linked checkout; allows reads and commits', () => {
    for (const command of [
      'git push origin main',
      'git stash push -m wip',
      'git checkout main',
      'git switch origin/main',
    ]) {
      const r = bash(command, mainRepo, '1')
      assert.equal(r.code, 2, command)
      assert.match(r.stderr, /^\[kovo-hooks\] blocked: /, command)
      assert.equal(bash(command, mainRepo).code, 0, `${command}: unmarked main checkout stays open`)
    }
    for (const command of ['git status', 'git log -1', 'git stash list', 'docker ps'])
      assert.equal(bash(command, mainRepo, '1').code, 0, command)
  })
})

describe('claude-hooks PostToolUse + Stop', () => {
  it('warns via additionalContext only when an edit newly crosses 800 lines', () => {
    const file = join(worktree, 'src', 'big.ts')
    writeFileSync(file, 'export const a = 1\n'.repeat(795))
    assert.equal(hook('PostToolUse', { cwd: worktree, tool_input: { file_path: file } }).stdout, '')
    writeFileSync(file, 'export const a = 1\n'.repeat(820))
    const r = hook('PostToolUse', { cwd: worktree, tool_input: { file_path: file } })
    assert.equal(r.code, 0)
    const ctx = JSON.parse(r.stdout).hookSpecificOutput.additionalContext as string
    assert.match(ctx, /src\/big\.ts now has 821 lines \(newly over the 800-line cap\)/)
    const doc = hook('PostToolUse', {
      cwd: worktree,
      tool_input: { file_path: join(worktree, 'README.md') },
    })
    assert.deepEqual([doc.code, doc.stdout], [0, ''])
  })

  it('Stop asks once to commit dirty tracked files on agents/*, then lets the session end', () => {
    const r = hook('Stop', { cwd: worktree, stop_hook_active: false })
    assert.equal(r.code, 0)
    const out = JSON.parse(r.stdout) as { decision: string; reason: string }
    assert.equal(out.decision, 'block')
    assert.match(out.reason, /1 tracked file\(s\) on agents\/hooks are uncommitted/)
    assert.equal(hook('Stop', { cwd: worktree, stop_hook_active: true }).stdout, '')
    assert.equal(hook('Stop', { cwd: mainRepo }).stdout, '', 'main checkout is never nagged')
  })

  it('.claude/settings.json wires all three events to the tracked dispatcher', () => {
    const settings = JSON.parse(readFileSync(join(ROOT, '.claude', 'settings.json'), 'utf8')) as {
      hooks: Record<string, { matcher?: string; hooks: { command: string }[] }[]>
    }
    const wired = Object.entries(settings.hooks).map(([event, groups]) => [
      event,
      groups[0].matcher ?? '',
      groups[0].hooks[0].command,
    ])
    assert.deepEqual(
      wired.map(([event, matcher]) => [event, matcher]),
      [
        ['PreToolUse', 'Bash'],
        ['PostToolUse', 'Edit|Write'],
        ['Stop', ''],
      ],
    )
    for (const [event, , command] of wired)
      assert.ok(command.endsWith(`/scripts/lib/claude-hooks.mts ${event}`), command)
  })
})

describe('dispatch-worker --dry-run claude invocation pins', () => {
  it('passes --strict-mcp-config, explicit --effort, no --agents, and exports the gate base env', () => {
    const r = spawnSync(
      process.execPath,
      [DISPATCH, '--dry-run', '--mode', 'research', '--worktree', worktree, '--prompt', 'Trace X.'],
      {
        encoding: 'utf8',
        env: { ...process.env, KOVO_WORKER_REGISTRY: '0', KOVO_WORKER_MEM_CAP: '0' },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout) as {
      args: string[]
      gateEnv: Record<string, string>
      handoffPreview: { nextTier: string }
    }
    assert.ok(plan.args.includes('--strict-mcp-config'))
    assert.equal(plan.args[plan.args.indexOf('--effort') + 1], 'high')
    assert.ok(!plan.args.includes('--agents'))
    const base = git(worktree, 'merge-base', 'HEAD', 'main')
    assert.deepEqual(plan.gateEnv, { KOVO_GATE_BASE_REF: base, KOVO_CONTRACT_BASE: base })
    assert.equal(plan.handoffPreview.nextTier, 'sol-fast')
  })
})
