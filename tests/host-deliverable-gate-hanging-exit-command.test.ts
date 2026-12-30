/**
 * QA bug hunt 023a1b9f8 (proof 1): the host deliverable gate's local checker run (host-deliverable-gate.mts localRun)
 * and the exit-command runner inside it (cutover-manifest-check.mts localCommandRunner) spawned with no timeout, so a
 * brief whose exit_command never exits blocked job-done forever and froze the dispatcher. Both now run under the
 * registered pre-enqueue remote budget (`deliverableTimeoutMs`, test override KOVO_DELIVERABLE_TIMEOUT_MS): a stuck
 * exit command is a failed check naming the timeout, and a prompt one (the clean twin) still passes.
 *
 * Real processes: a temp git repo whose main holds the real checker closure (the gate runs main's checker), a real
 * scratch worktree of the branch tip, and the real check-cutover-manifest CLI.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  DELIVERABLE_TIMEOUT_ENV,
  localCommandRunner,
} from '../scripts/lib/cutover-manifest-check.mts'
import { runHostDeliverableGate } from '../scripts/lib/host-deliverable-gate.mts'
import { checkerClosure, seedGraderTree } from './helpers/pinned-grader-fixture.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const NODE = process.execPath
const TIMEOUT_MS = 1500
const HANG: [string, ...string[]] = [NODE, '-e', 'setInterval(() => {}, 1000)']
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-deliv-hang-')))
after(() => rmSync(root, { recursive: true, force: true }))
const repo = join(root, 'repo')
const gitEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { env: gitEnv, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim(), stderr: String(r.stderr) }
}
const sh = (...args: string[]): string => {
  const r = git(repo, args)
  assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}
const put = (rel: string, body: string) => {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}

mkdirSync(repo)
sh('init', '-q', '-b', 'main')
put('.gitignore', '/node_modules/\n/.kovo/\n')
seedGraderTree(repo, checkerClosure())
sh('add', '-A')
sh('commit', '-q', '-m', 'base: the checker')
sh('checkout', '-q', '-b', 'agents/feat')
put('src/b.ts', 'export const b = 2\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'feat')

let n = 0
function brief(exitCommands: unknown[]): string {
  const p = join(root, `brief-${(n += 1)}.md`)
  const manifest = JSON.stringify({ exit_commands: exitCommands })
  writeFileSync(p, `# Stream: feat\n\n## Deliverable Check\n\n\`\`\`json\n${manifest}\n\`\`\`\n`)
  return p
}
/** `timeoutMs` shortens the bound for a command that hangs; undefined = the registered bound production runs under. */
function gate(promptFile: string, timeoutMs: number | undefined) {
  const lines: string[] = []
  const env = {
    ...gitEnv,
    KOVO_POOL_OFF: '1',
    KOVO_TMPDIR: root,
    KOVO_STATE_DIR: join(root, 'state'),
    [DELIVERABLE_TIMEOUT_ENV]: timeoutMs === undefined ? undefined : String(timeoutMs),
  }
  const verdict = runHostDeliverableGate(
    { stream: 'feat', branch: 'agents/feat', promptFile },
    {
      repoRoot: repo,
      env,
      git,
      say: l => void lines.push(l),
      runHeavy: () => assert.fail('pool off: the gate runs locally'),
    },
  )
  return { verdict, lines }
}

test('a never-exiting exit_command fails the host deliverable gate on the timeout instead of hanging', () => {
  const r = gate(brief([{ id: 'stuck', cmd: HANG }]), TIMEOUT_MS)
  assert.equal(r.verdict.ok, false, JSON.stringify(r))
  assert.match(r.verdict.why, new RegExp(`timed out after ${TIMEOUT_MS}ms`))
  // Same budget inside and out: the checker's exit-1 timeout verdict, or the outer kill (no verdict, an infra fault);
  // either way never a pass.
  assert.match(
    r.lines.join('\n'),
    /DELIVERABLE_CHECK_(?:FAILED|INFRA_FAULT) job=feat branch=agents\/feat/,
  )
})

test('clean twin: a prompt exit_command reading the branch tip still passes under the registered bound', () => {
  const cmd = [NODE, '-e', 'console.log(require("fs").readFileSync("src/b.ts","utf8"))']
  // Not the shortened bound: on a busy host the start of the checker and of the command can take longer than that.
  const r = gate(brief([{ id: 'proof', cmd, must_match_stdout: 'b = 2' }]), undefined)
  assert.deepEqual(r.verdict.ok, true, JSON.stringify(r))
})

test('the exit-command runner itself bounds a stuck command and names the timeout', () => {
  const before = process.env[DELIVERABLE_TIMEOUT_ENV]
  process.env[DELIVERABLE_TIMEOUT_ENV] = '300'
  try {
    const f = localCommandRunner(
      { id: 'stuck', cmd: HANG, cwd: '.', expectExit: 0, stdout: { kind: 'any' } },
      root,
    )
    assert.equal(f?.code, 'DELIVERABLE_EXIT_COMMAND_FAILED')
    assert.match(f?.detail ?? '', /timed out after 300ms \(killed\)/)
  } finally {
    if (before === undefined) delete process.env[DELIVERABLE_TIMEOUT_ENV]
    else process.env[DELIVERABLE_TIMEOUT_ENV] = before
  }
})

test('check-cutover-manifest CLI (real process): a stuck exit_command exits 1 with the timeout line', () => {
  const manifest = {
    must_exist: [],
    must_not_exist: [],
    exit_commands: [{ id: 'stuck', cmd: HANG }],
  }
  const b64 = Buffer.from(JSON.stringify(manifest), 'utf8').toString('base64')
  const r = spawnSync(
    NODE,
    [join(ROOT, 'scripts/check-cutover-manifest.mts'), '--manifest-b64', b64, '--repo', root],
    {
      encoding: 'utf8',
      env: { ...process.env, NODE_TEST_CONTEXT: undefined, [DELIVERABLE_TIMEOUT_ENV]: '300' },
    },
  )
  assert.equal(r.status, 1, `${r.stdout}${r.stderr}`)
  assert.match(
    r.stderr,
    /DELIVERABLE_EXIT_COMMAND_FAILED exit_command stuck .*timed out after 300ms/,
  )
})
