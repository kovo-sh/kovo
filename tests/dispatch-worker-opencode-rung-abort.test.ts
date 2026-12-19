/**
 * QA bug-hunt 1fcb55c19: the `--fallback opencode` rung (dispatch-worker `escalate`) returned an opencode run killed
 * by a dispatcher abort (SIGTERM / operator stop) as a terminal result. It now shares the auto-fallback's abort
 * classification (f2f9de3b7ac7): exit 130 `aborted` (inconclusive, retryable), never the opencode exit as a verdict.
 * Real process: the real dispatch-worker.mjs with a mock opencode on a throwaway worktree.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(ROOT, 'scripts', 'dispatch-worker.mjs')
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-oc-rung-abort-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  mkdirSync(wt)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', wt, ...a], { encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  git('init', '-q', '-b', 'agents/qa-oc-rung')
  writeFileSync(join(wt, 'README.md'), 'base\n')
  git('add', 'README.md')
  git('commit', '-q', '-m', 'base')
  const log = join(dir, 'calls.log')
  const opencode = join(dir, 'mock-opencode.mjs')
  writeFileSync(
    opencode,
    `#!/usr/bin/env node
import { appendFileSync } from 'node:fs'
appendFileSync(process.env.MOCK_LOG, 'opencode\\n')
if (process.env.MOCK_OPENCODE_MODE === 'hang') setInterval(() => {}, 1000)
else console.log('opencode done')
`,
    { mode: 0o755 },
  )
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('KOVO_') && !k.startsWith('CLAUDE_CODE_')) env[k] = v
  const envFor = (mode: string) => ({
    ...env,
    ...GIT_ENV,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_DISPATCH_CLAUDE_BIN: join(dir, 'no-claude'),
    KOVO_DISPATCH_OPENCODE_BIN: opencode,
    KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_WORKER_REGISTRY: '0',
    MOCK_LOG: log,
    MOCK_OPENCODE_MODE: mode,
  })
  // security-adjacent + `--fallback opencode`: escalate runs the opencode rung directly (no claude session).
  const args = [
    DISPATCH,
    '--worktree',
    wt,
    '--prompt',
    'Implement the widget stream.',
    '--tier',
    'security-adjacent',
    '--fallback',
    'opencode',
  ]
  const opencodeRuns = () =>
    existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean).length : 0
  return { envFor, args, opencodeRuns }
}

test('an aborted --fallback opencode rung is inconclusive (exit 130 aborted), and the retry runs it again', async t => {
  const f = fixture(t)
  const { child } = spawnDisposable(t, process.execPath, f.args, {
    env: f.envFor('hang'),
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  child.stdout?.on('data', (b: Buffer) => (out += b.toString()))
  child.stderr?.on('data', (b: Buffer) => (out += b.toString()))
  const exited = new Promise<number | null>(done => child.once('exit', code => done(code)))
  const until = Date.now() + 4_000
  while (f.opencodeRuns() < 1) {
    if (Date.now() > until) throw new Error(`opencode never spawned:\n${out}`)
    await new Promise(r => setTimeout(r, 10))
  }
  child.kill('SIGTERM') // operator stop / consumer shutdown mid-rung
  assert.equal(await exited, 130, out)
  assert.match(out, /aborted \(dispatcher-aborted\); worktree preserved, not escalated/)
  assert.match(out, /DONE status=\S+ exit=130 /)
  assert.doesNotMatch(
    out,
    /DONE status=opencode/,
    'the killed opencode exit is never the rung result',
  )

  const retry = spawnSync(process.execPath, f.args, {
    env: f.envFor('done'),
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.equal(retry.status, 0, `${retry.stdout}\n${retry.stderr}`)
  assert.equal(f.opencodeRuns(), 2)
})
