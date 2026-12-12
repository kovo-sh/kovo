/**
 * kovo-dispatch `--dag`: process-level SIGTERM/SIGINT custody. The DAG owns ONE listener pair on `process`
 * and fans signals out to every concurrently running node's run-batch over a run-scoped emitter, so >= 10
 * parallel nodes never trip MaxListenersExceededWarning and a SIGTERM still aborts every in-flight node.
 * Real process: spawns the actual CLI against a temp git repo with a PATH-shim `claude` that parks forever. Nodes
 * are `mode: ops` (lightweight, never parked behind a pool capacity wait) so the fan-out holds on a loaded host.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const NODES = 11 // one more than EventEmitter.defaultMaxListeners: the pre-fix code warned at exactly this fan-out

const roots: string[] = []
after(() => {
  for (const d of roots) {
    // A regressed fan-out leaves parked workers in their own process groups: reap everything under the fixture.
    spawnSync('pkill', ['-KILL', '-f', d])
    rmSync(d, { recursive: true, force: true })
  }
})

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-signals-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const started = join(root, 'started')
  mkdirSync(started)
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const claude = join(bin, 'claude')
  // Records which node's brief reached it (the ops-mode cwd is shared), then parks until the dispatcher's kill
  // reaches its process group.
  writeFileSync(
    claude,
    `#!/usr/bin/env node
const fs = require('node:fs')
const path = require('node:path')
let seen = ''
process.stdin.on('data', c => {
  seen += c
  const m = /dag-signal-node=(sig-n\\d+)/.exec(seen)
  if (m) fs.writeFileSync(path.join(process.env.FAKE_STARTED_DIR, m[1]), '')
})
setInterval(() => {}, 1000)
`,
  )
  chmodSync(claude, 0o755)
  const dag = join(root, 'dag.json')
  // mode ops = lightweight run-batch jobs: admitted without a pool capacity wait, so all NODES run
  // concurrently even when the host is saturated (implement nodes on a loaded merge-gate host get exactly
  // one POOL_FLOOR token between them and the rest park in POOL_WAIT).
  const nodes = Array.from({ length: NODES }, (_, i) => {
    const promptFile = join(root, `brief-n${i}.md`)
    writeFileSync(promptFile, `Report on the seam. dag-signal-node=sig-n${i}\n`)
    return { id: `n${i}`, stream: `sig-n${i}`, mode: 'ops', promptFile }
  })
  writeFileSync(dag, JSON.stringify(nodes))
  const state = join(root, 'state')
  const env = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_DISPATCH_VERBOSE: '1', // asserts mid-run markers past the 2 KB compact-output cap
    FAKE_STARTED_DIR: started,
    KOVO_DISPATCH_CLAUDE_BIN: claude,
    KOVO_COMPUTE_POOL: 'local',
    KOVO_POOL_OFF: '1',
    CI: '',
    KOVO_STATE_DIR: state,
    KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
    KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: join(state, 'handoffs'),
    KOVO_WORKER_REGISTRY: '0',
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_DISPATCH_AUTO_FALLBACK: 'none',
    KOVO_NO_REMOTE_SYNC: '1',
    KOVO_TSC_CACHE_DIR: join(root, 'no-tsc-cache'),
    KOVO_TSC_CACHE_FILE: '',
  }
  return { repo, dag, started, env }
}

describe('kovo-dispatch --dag signal fan-out', () => {
  it(
    `${NODES} parallel nodes: no MaxListenersExceededWarning, and one SIGTERM aborts every in-flight node`,
    { timeout: 30_000 },
    async () => {
      const { repo, dag, started, env } = fixture()
      const child = spawn(process.execPath, [SCRIPT, '--dag', dag], {
        cwd: repo,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', c => (stdout += c))
      child.stderr.on('data', c => (stderr += c))
      const exited = new Promise<number | null>(r => child.on('close', code => r(code)))
      const deadline = Date.now() + 25_000
      while (readdirSync(started).length < NODES) {
        assert.ok(
          child.exitCode === null,
          `dispatcher exited before every node started:\n${stderr}`,
        )
        assert.ok(
          Date.now() < deadline,
          `only ${readdirSync(started).length}/${NODES} workers started:\n${stderr}`,
        )
        await new Promise(r => setTimeout(r, 50))
      }
      child.kill('SIGTERM')
      const code = await exited
      const why = `${stdout}\n${stderr}`
      assert.doesNotMatch(stderr, /MaxListenersExceededWarning/, why)
      assert.notEqual(code, 0, why)
      assert.match(stderr, /DAG_ABORT signal=SIGTERM; no new nodes start/)
      for (let i = 0; i < NODES; i++) {
        assert.ok(existsSync(join(started, `sig-n${i}`)), `node sig-n${i} reached its worker`)
        assert.match(
          stderr,
          new RegExp(`DAG_DONE id=n${i} exit=(?!0\\b)\\d+`),
          `node n${i} was aborted, not left running`,
        )
      }
    },
  )
})
