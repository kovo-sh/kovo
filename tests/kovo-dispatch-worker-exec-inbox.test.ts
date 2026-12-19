/**
 * Real-process `kovo-dispatch.mjs worker-exec` operator-inbox ownership (WORKER-STEER-3). The inbox file lives in the
 * job's worktree, so only a job that owns its checkout may open one. Pins that a read-only job whose worktree is a
 * shared directory (a `--target-mirror` mirror, or the repo root a local research/review/ops job runs in) announces no inbox and never
 * writes the checkout's `info/exclude`: a read-only mirror used to crash the audit with EACCES before the worker
 * spawned, and a shared repo root handed one inbox (and cursor) to every concurrent job, so a steer reached the wrong
 * stream. A `codex` shim boundary (KOVO_DISPATCH_CODEX_BIN) stands in for the worker.
 */
import { describe, test, type TestContext } from 'node:test'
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
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { WORKER_INBOX_MARKER } from '../scripts/lib/worker-inbox.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const DONE = '[kovo-dispatch] DONE'

const CODEX_SHIM = `#!/usr/bin/env node
const out = (e) => process.stdout.write(JSON.stringify(e) + '\\n')
out({ type: 'thread.started', thread_id: 'thread-1' })
out({ type: 'item.completed', item: { type: 'agent_message', text: 'done' } })
out({ type: 'turn.completed', usage: { input_tokens: 1, output_tokens: 1 } })
`

function shim(root: string, name: string, body: string): string {
  const p = join(root, 'bin', name)
  mkdirSync(dirname(p), { recursive: true })
  writeFileSync(p, body)
  chmodSync(p, 0o755)
  return p
}

function repo(dir: string, env: Record<string, string>): string {
  mkdirSync(dir, { recursive: true })
  const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, env, stdio: 'ignore' })
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, env, encoding: 'utf8' }).trim()
}

function host(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-worker-exec-inbox-')))
  t.after(() => {
    execFileSync('chmod', ['-R', 'u+w', root])
    rmSync(root, { recursive: true, force: true })
  })
  const env = hermeticHostEnv(root, {
    KOVO_DISPATCH_CODEX_BIN: shim(root, 'codex', CODEX_SHIM),
  })
  return { root, env }
}

const excludeOf = (dir: string) => {
  const f = join(dir, '.git', 'info', 'exclude')
  return existsSync(f) ? readFileSync(f, 'utf8') : null
}

function workerExec(
  t: TestContext,
  env: Record<string, string>,
  cwd: string,
  o: { mode: string; model: string; base: string; extra?: string[] },
) {
  const args = [
    DISPATCH,
    'worker-exec',
    '--stream',
    'audit-shared-dir',
    '--mode',
    o.mode,
    '--model',
    o.model,
    '--base',
    o.base,
    '--prompt-b64',
    Buffer.from('brief').toString('base64'),
    ...(o.extra ?? []),
  ]
  return spawnAsync(t, process.execPath, args, { cwd, env, signal: t.signal })
}

describe(
  'kovo-dispatch.mjs worker-exec inbox ownership (real process)',
  { concurrency: true },
  () => {
    test('a codex research job on a read-only --target-mirror runs without touching the shared mirror', async t => {
      const h = host(t)
      const cwd = join(h.root, 'repo')
      const base = repo(cwd, h.env)
      const mirror = join(h.root, 'mirror')
      repo(mirror, h.env)
      const before = excludeOf(mirror)
      execFileSync('chmod', ['-R', 'a-w', mirror]) // oss-mirror-cache hydrate: the content-addressed mirror is read-only
      const r = await workerExec(t, h.env, cwd, {
        mode: 'research',
        model: 'sol',
        base,
        extra: ['--target-mirror', mirror],
      })
      assert.ok(
        r.stdout.includes(DONE),
        `worker-exec never reached DONE:\n${r.stdout}\n${r.stderr}`,
      )
      assert.ok(!r.stderr.includes(WORKER_INBOX_MARKER), r.stderr)
      assert.equal(excludeOf(mirror), before, 'the shared mirror info/exclude stays untouched')
      assert.ok(!existsSync(join(mirror, '.kovo-inbox.jsonl')))
    })

    test('a codex research job in the shared repo root announces no inbox other jobs would share', async t => {
      const h = host(t)
      const cwd = join(h.root, 'repo')
      const base = repo(cwd, h.env)
      const before = excludeOf(cwd)
      const r = await workerExec(t, h.env, cwd, { mode: 'research', model: 'sol', base })
      assert.ok(
        r.stdout.includes(DONE),
        `worker-exec never reached DONE:\n${r.stdout}\n${r.stderr}`,
      )
      assert.ok(!r.stderr.includes(WORKER_INBOX_MARKER), r.stderr)
      assert.equal(excludeOf(cwd), before, 'the shared repo root info/exclude stays untouched')
      assert.ok(!existsSync(join(cwd, '.kovo-inbox.jsonl')))
    })
  },
)
