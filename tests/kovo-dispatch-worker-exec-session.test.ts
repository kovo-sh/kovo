/**
 * Real-process `kovo-dispatch.mjs worker-exec` on a pool node (KOVO_POOL_REMOTE=1) with a same-conversation session:
 * the real dispatcher -> dispatch-worker -> claude spawn chain runs end to end against a `claude` PATH-shim boundary
 * (KOVO_DISPATCH_CLAUDE_BIN) that persists a transcript the way Claude Code does (`<config>/projects/<cwd>/<id>.jsonl`).
 * Pins runWorkerExec's `finally` order: `session.settle()` stashes the transcript into the stream-keyed store BEFORE
 * `session.marker()` reports it, so the WORKER_SESSION marker carries `kind: remote` + the store file; and a repair
 * round in a fresh one-off worktree on the same node re-roots that transcript and runs `claude --resume <id>`.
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
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const SID = '0f8fad5b-d9cb-469f-a165-70867728950e'
const STREAM = 'feat-remote-session'
const MARKER = '[kovo-dispatch] WORKER_SESSION b64='

/** The `claude` boundary: logs its argv + cwd, appends one transcript line naming its cwd, prints a clean result. */
const CLAUDE_SHIM = `#!/usr/bin/env node
const fs = require('node:fs'), path = require('node:path')
const a = process.argv.slice(2)
const cwd = fs.realpathSync(process.cwd())
const flag = a.includes('--resume') ? '--resume' : '--session-id'
const sid = a[a.indexOf(flag) + 1]
const file = path.join(process.env.CLAUDE_CONFIG_DIR, 'projects', cwd.replace(/[^A-Za-z0-9]/g, '-'), sid + '.jsonl')
const staged = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null
fs.appendFileSync(process.env.STUB_LOG, JSON.stringify({ args: a, cwd, staged }) + '\\n')
fs.mkdirSync(path.dirname(file), { recursive: true })
fs.appendFileSync(file, JSON.stringify({ cwd }) + '\\n')
process.stdout.write(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'done' }) + '\\n')
`

interface Host {
  readonly root: string
  readonly env: Record<string, string>
  readonly base: string
  calls(): { args: string[]; cwd: string; staged: string | null }[]
}

function host(t: TestContext): Host {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-worker-exec-session-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const shim = join(root, 'bin', 'claude')
  mkdirSync(dirname(shim), { recursive: true })
  writeFileSync(shim, CLAUDE_SHIM)
  chmodSync(shim, 0o755)
  const log = join(root, 'claude-calls.jsonl')
  const env = hermeticHostEnv(root, {
    CLAUDE_CONFIG_DIR: join(root, 'claude'),
    KOVO_DISPATCH_CLAUDE_BIN: shim,
    KOVO_POOL_REMOTE: '1',
    KOVO_POOL_NODE: 'node-b',
    STUB_LOG: log,
  })
  const seed = oneOffWorktree(root, 'seed', env)
  const base = execFileSync('git', ['rev-parse', 'HEAD'], {
    cwd: seed,
    env,
    encoding: 'utf8',
  }).trim()
  const calls = () =>
    existsSync(log)
      ? readFileSync(log, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l))
      : []
  return { root, env, base, calls }
}

/** A pool node's one-off job worktree (`<kovo tmp>/kovo-remote-XXXXXX/wt`): a fresh git repo per job. */
function oneOffWorktree(root: string, name: string, env: Record<string, string>): string {
  const wt = join(root, 'tmp', `kovo-remote-${name}`, 'wt')
  mkdirSync(wt, { recursive: true })
  const git = (...args: string[]) => execFileSync('git', args, { cwd: wt, env, stdio: 'ignore' })
  git('init', '-q', '-b', `agents/${STREAM}`)
  git('commit', '-q', '--allow-empty', '-m', 'base')
  return wt
}

function workerExec(t: TestContext, h: Host, wt: string, session: string) {
  const args = [
    DISPATCH,
    'worker-exec',
    '--stream',
    STREAM,
    '--mode',
    'implement',
    '--model',
    'opus',
    '--base',
    h.base,
    '--local-worktree',
    wt,
    '--prompt-b64',
    Buffer.from('repair brief').toString('base64'),
  ]
  const env = { ...h.env, KOVO_JOB_SESSION: session }
  return spawnAsync(t, process.execPath, args, { cwd: wt, env, signal: t.signal })
}

function markerOf(stdout: string): Record<string, string> {
  const line = stdout.split('\n').findLast(l => l.startsWith(MARKER))
  assert.ok(line, `no WORKER_SESSION marker in:\n${stdout}`)
  return JSON.parse(Buffer.from(line.slice(MARKER.length), 'base64').toString('utf8'))
}

const projectsFile = (h: Host, cwd: string) =>
  join(h.env.CLAUDE_CONFIG_DIR, 'projects', cwd.replace(/[^A-Za-z0-9]/g, '-'), `${SID}.jsonl`)

describe(
  'kovo-dispatch.mjs worker-exec remote session custody (real process)',
  { concurrency: true },
  () => {
    test('settle stashes the transcript before the marker; a repair on the node re-roots and resumes it', async t => {
      const h = host(t)
      const store = join(h.env.HOME, '.cache', 'kovo', 'worker-sessions', STREAM)

      // Round 1: a fresh worker in one-off worktree A.
      const wtA = oneOffWorktree(h.root, 'aaaaaa', h.env)
      const first = await workerExec(t, h, wtA, `fresh:${SID}`)
      assert.equal(first.status, 0, `${first.stdout}\n${first.stderr}`)
      const factsA = markerOf(first.stdout)
      assert.deepEqual(factsA, {
        kind: 'remote', // only settle() (run before marker()) yields remote facts; a reorder drops the marker
        sessionId: SID,
        node: 'node-b',
        stream: STREAM,
        remoteWorktreeDir: wtA,
        storeFile: join(store, `${SID}.jsonl`),
      })
      assert.equal(readFileSync(factsA.storeFile, 'utf8'), `${JSON.stringify({ cwd: wtA })}\n`)
      assert.ok(
        !existsSync(projectsFile(h, wtA)),
        'the one-off worktree projects copy moved into the store',
      )
      const fresh = h.calls()[0].args
      assert.equal(fresh[fresh.indexOf('--session-id') + 1], SID)
      assert.ok(!fresh.includes('--no-session-persistence'))

      // remote-exec tears worktree A down; the repair round lands in one-off worktree B on the same node.
      rmSync(dirname(wtA), { recursive: true, force: true })
      const wtB = oneOffWorktree(h.root, 'bbbbbb', h.env)
      const repair = await workerExec(t, h, wtB, `resume:${SID}`)
      assert.equal(repair.status, 0, `${repair.stdout}\n${repair.stderr}`)
      assert.match(
        repair.stderr,
        new RegExp(`REMOTE_SESSION_STAGED job=${STREAM} session=${SID} node=node-b rerooted=true`),
      )
      assert.doesNotMatch(repair.stderr, /REPAIR_RESUME_FALLBACK/)
      const call = h.calls()[1]
      assert.equal(call.cwd, wtB)
      assert.equal(call.args[call.args.indexOf('--resume') + 1], SID)
      assert.equal(
        call.staged,
        `${JSON.stringify({ cwd: wtB })}\n`,
        'old cwd re-rooted onto worktree B',
      )
      const factsB = markerOf(repair.stdout)
      assert.equal(factsB.kind, 'remote')
      assert.equal(factsB.remoteWorktreeDir, wtB)
      assert.equal(
        readFileSync(factsB.storeFile, 'utf8'),
        `${JSON.stringify({ cwd: wtB })}\n${JSON.stringify({ cwd: wtB })}\n`,
      )
      assert.ok(!existsSync(projectsFile(h, wtB)))
    })

    test('a resume whose transcript is not on this node falls back loudly to a fresh session', async t => {
      const h = host(t)
      const wt = oneOffWorktree(h.root, 'cccccc', h.env)
      const r = await workerExec(t, h, wt, `resume:${SID}`)
      assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
      assert.match(
        r.stderr,
        new RegExp(`REPAIR_RESUME_FALLBACK job=${STREAM} reason=session_gone node=node-b`),
      )
      const [call] = h.calls()
      assert.equal(call.args[call.args.indexOf('--session-id') + 1], SID)
      assert.ok(!call.args.includes('--resume'))
      assert.equal(markerOf(r.stdout).kind, 'remote')
    })
  },
)
