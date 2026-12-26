/**
 * Real-process `kovo-dispatch.mjs worker-exec` operator-inbox ownership (WORKER-STEER-3). The inbox file lives in the
 * job's worktree, so only a job that owns its checkout may open one. Pins that a read-only job whose worktree is a
 * shared directory (a `--target-mirror` mirror, or the repo root a local research/review/ops job runs in) announces no inbox and never
 * writes the checkout's `info/exclude`: a read-only mirror used to crash the audit with EACCES before the worker
 * spawned, and a shared repo root handed one inbox (and cursor) to every concurrent job, so a steer reached the wrong
 * stream. A `codex` shim boundary (KOVO_DISPATCH_CODEX_BIN) stands in for the worker.
 *
 * Also pins the implement-mode pre-exit mechanical fixer wiring: a ticket-prefixed test the brief's
 * `## Deliverable Check` pins (must_exist or an exit_commands argv argument) is reported, never renamed; an unpinned
 * one is still renamed (the brief lives outside the repo, so the fixer's `git grep` reference check cannot see it).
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
  o: { mode: string; model: string; base: string; extra?: string[]; brief?: string },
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
    Buffer.from(o.brief ?? 'brief').toString('base64'),
    ...(o.extra ?? []),
  ]
  return spawnAsync(t, process.execPath, args, { cwd, env, signal: t.signal })
}

/** A codex implement shim that adds three ticket-prefixed tests (the host commits them, then runs the pre-exit fixer). */
const CODEX_ADD_TESTS_SHIM = `#!/usr/bin/env node
const fs = require('node:fs')
fs.mkdirSync('tests', { recursive: true })
for (const n of ['zq9-must-map', 'zq9-argv-map', 'zq9-free-map']) fs.writeFileSync('tests/' + n + '.test.ts', 'export {}\\n')
${CODEX_SHIM.split('\n').slice(1).join('\n')}`

describe(
  'kovo-dispatch.mjs worker-exec inbox ownership and pre-exit fixer (real process)',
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

    test('a codex implement job never renames a test the brief Deliverable Check pins (real process)', async t => {
      const h = host(t)
      const env = {
        ...h.env,
        KOVO_DISPATCH_CODEX_BIN: shim(h.root, 'codex-add-tests', CODEX_ADD_TESTS_SHIM),
      }
      const cwd = join(h.root, 'repo')
      mkdirSync(join(cwd, 'scripts'), { recursive: true })
      writeFileSync(join(cwd, 'scripts', 'worker-gate.sh'), '') // isKovoWorktree marker
      const wtNew = '[ "$1" = --reuse ] && shift\nexec git worktree add -q -b "$1" "$2" "$3"\n'
      writeFileSync(join(cwd, 'scripts', 'wt-new.sh'), wtNew)
      repo(cwd, env)
      execFileSync('git', ['add', '.'], { cwd, env })
      execFileSync('git', ['commit', '-q', '-m', 'scripts'], { cwd, env })
      const manifest = {
        must_exist: [{ kind: 'file', path: 'tests/zq9-must-map.test.ts' }],
        exit_commands: [{ id: 't', cmd: ['node', '--test', 'zq9-argv-map.test.ts'], cwd: 'tests' }],
      }
      const brief = [
        '# job',
        '',
        '## Deliverable Check',
        '',
        '```json',
        JSON.stringify(manifest),
        '```',
        '',
      ].join('\n')
      const wt = join(h.root, 'wt')
      const r = await workerExec(t, env, cwd, {
        mode: 'implement',
        model: 'sol',
        base: execFileSync('git', ['rev-parse', 'HEAD'], { cwd, env, encoding: 'utf8' }).trim(),
        extra: ['--local-worktree', wt],
        brief,
      })
      const out = `${r.stdout}\n${r.stderr}`
      assert.ok(r.stdout.includes(`${DONE} status=clean`), out)
      for (const name of ['must', 'argv']) {
        const from = `tests/zq9-${name}-map.test.ts`
        assert.ok(!out.includes(`from=${from}`), `a pinned test yields no action:\n${out}`)
        assert.ok(!out.includes(`Rename ${from}`), `a pinned test yields no repair line:\n${out}`)
        assert.ok(existsSync(join(wt, from)), `${from} stays in place`)
      }
      assert.ok(
        out.includes(
          'action=test_renamed from=tests/zq9-free-map.test.ts to=tests/free-map.test.ts',
        ),
        out,
      )
      assert.ok(existsSync(join(wt, 'tests/free-map.test.ts')))
    })
  },
)
