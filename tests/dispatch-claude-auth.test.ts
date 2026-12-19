/**
 * AUTH_MISSING (scripts/lib/dispatch-claude-auth.mts), end to end over the REAL `scripts/dispatch-worker.mjs` CLI
 * against a PATH-free mock `claude` (KOVO_DISPATCH_CLAUDE_BIN) in a temp HOME / KOVO_STATE_DIR:
 *   - an unauthenticated session (`<synthetic>` frame + `is_error` login-prompt result) exits 77 `status=auth-missing`
 *     after ONE attempt: no transient retry, no `.kovo-handoff.json`, no safety-stop ledger row (never exit 42);
 *   - a clean session whose answer merely quotes the login prompt stays clean (exit 0);
 *   - the pre-spawn readiness warning fires only when no credential env / credentials file is visible.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  AUTH_MISSING_EXIT_CODE,
  claudeAuthWarning,
  isClaudeAuthMissing,
} from '../scripts/lib/dispatch-claude-auth.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const MODEL = 'claude-opus-5-5'
const LOGIN = 'Not logged in · Please run /login'
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

type Frame = Record<string, unknown>
const init = { type: 'system', subtype: 'init', model: MODEL, session_id: 's' }
const syntheticLogin = {
  type: 'assistant',
  message: { model: '<synthetic>', content: [{ type: 'text', text: LOGIN }] },
}
const result = (extra: Frame = {}) => ({
  type: 'result',
  subtype: 'success',
  is_error: false,
  result: 'done',
  usage: { input_tokens: 1, output_tokens: 1 },
  modelUsage: { [MODEL]: {} },
  ...extra,
})

function tmp(t: TestContext, prefix: string) {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Real worker CLI run; the mock claude emits `frames` then exits `exit`. HOME has no Claude credentials. */
function dispatch(t: TestContext, frames: Frame[], exit = 0) {
  const root = tmp(t, 'dispatch-claude-auth-')
  const wt = join(root, 'wt')
  mkdirSync(wt)
  const git = (...args: string[]) =>
    assert.equal(spawnSync('git', args, { cwd: wt, env: { ...process.env, ...GIT_ENV } }).status, 0)
  git('init', '-q', '-b', 'agents/auth')
  writeFileSync(join(wt, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const counter = join(root, 'attempts')
  const claude = join(root, 'mock-claude.mjs')
  writeFileSync(
    claude,
    `#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
const counter = ${JSON.stringify(counter)}
writeFileSync(counter, String((existsSync(counter) ? Number(readFileSync(counter, 'utf8')) : 0) + 1))
process.stdin.resume()
process.stdin.on('end', () => {
  for (const f of ${JSON.stringify(frames)}) process.stdout.write(JSON.stringify(f) + '\\n')
  process.exitCode = ${exit}
})
`,
  )
  chmodSync(claude, 0o755)
  const state = join(root, 'state')
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) {
    const auth = k.startsWith('ANTHROPIC_') || k.startsWith('CLAUDE_')
    if (v !== undefined && !k.startsWith('KOVO_') && !auth) env[k] = v
  }
  Object.assign(env, GIT_ENV, {
    HOME: join(root, 'home'),
    KOVO_TMPDIR: join(root, 'scratch'),
    KOVO_DISPATCH_CLAUDE_BIN: claude,
    KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
    KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
    KOVO_DISPATCH_AUTO_FALLBACK: 'none',
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_WORKER_REGISTRY: '0',
    KOVO_STATE_DIR: state,
  })
  const r = spawnSync(process.execPath, [WORKER, '--worktree', wt, '--prompt', 'Task.'], {
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
  return {
    status: r.status,
    stdout: r.stdout,
    stderr: r.stderr,
    attempts: Number(readFileSync(counter, 'utf8')),
    handoff: existsSync(join(wt, '.kovo-handoff.json')),
    ledger: existsSync(join(state, 'safety-stop-ledger.jsonl')),
  }
}

describe('dispatch-worker AUTH_MISSING (real process, mock claude)', () => {
  test('an unauthenticated session exits 77 status=auth-missing: no retry, no handoff, no ledger row', t => {
    const loginResult = result({ is_error: true, result: LOGIN, modelUsage: {} })
    const r = dispatch(t, [init, syntheticLogin, loginResult], 1)
    assert.equal(r.status, AUTH_MISSING_EXIT_CODE, r.stderr)
    assert.equal(r.attempts, 1, 'AUTH_MISSING never takes the transient retry')
    assert.equal(r.handoff, false, 'no exit-42 handoff')
    assert.equal(r.ledger, false, 'no safety-stop ledger row')
    assert.match(r.stdout, /^\[dispatch-worker\] DONE status=auth-missing exit=77 /)
    assert.match(r.stderr, /WARN claude auth: no .*\.credentials\.json/)
    assert.match(r.stderr, /auth-missing: claude is not logged in on this node/)
  })

  test('a clean session whose answer quotes the login prompt stays clean (exit 0)', t => {
    const assistant = {
      type: 'assistant',
      message: { model: MODEL, content: [{ type: 'text', text: LOGIN }] },
    }
    const r = dispatch(t, [init, assistant, result({ result: `the CLI prints "${LOGIN}"` })])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^\[dispatch-worker\] DONE status=clean exit=0 /)
  })
})

describe('isClaudeAuthMissing + claudeAuthWarning', () => {
  const isError = { signals: [{ kind: 'is_error' }] }
  test('only an is_error login-prompt result with zero safety stops is AUTH_MISSING', () => {
    assert.equal(isClaudeAuthMissing({ state: { resultText: LOGIN }, violation: isError }), true)
    assert.equal(
      isClaudeAuthMissing({
        state: { resultText: 'Invalid API key · Please run /login' },
        violation: isError,
      }),
      true,
    )
    assert.equal(
      isClaudeAuthMissing({ state: { resultText: LOGIN }, violation: null }),
      false,
      'clean result',
    )
    assert.equal(
      isClaudeAuthMissing({ state: { resultText: LOGIN, safetyStops: 1 }, violation: isError }),
      false,
    )
    assert.equal(
      isClaudeAuthMissing({ state: { resultText: 'overloaded' }, violation: isError }),
      false,
    )
  })

  test('warns only when no credential env / credentials file is visible (never on macOS)', () => {
    const none = () => false
    assert.match(
      claudeAuthWarning({ HOME: '/h' }, { platform: 'linux', exists: none }) ?? '',
      /\/h\/\.claude\/\.credentials\.json/,
    )
    assert.equal(
      claudeAuthWarning(
        { HOME: '/h', ANTHROPIC_AUTH_TOKEN: 'x' },
        { platform: 'linux', exists: none },
      ),
      null,
    )
    assert.equal(
      claudeAuthWarning(
        { CLAUDE_CONFIG_DIR: '/c' },
        { platform: 'linux', exists: p => p === '/c/.credentials.json' },
      ),
      null,
    )
    assert.equal(claudeAuthWarning({ HOME: '/h' }, { platform: 'darwin', exists: none }), null)
  })
})
