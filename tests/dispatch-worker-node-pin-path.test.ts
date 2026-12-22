/**
 * A worker shell on a pool host resolved `node` to the system node (off the `mise.toml` pin) because `/usr/bin`
 * preceded the mise paths on PATH; under it `node:test` arms promise hooks and the prove host refuses every round,
 * so a worker misread green suites as failing on main. dispatch-worker now forces the pinned Node bin dir first on
 * every worker child's PATH, and refuses the worker (NODE_RUNTIME_MISMATCH, exit 78) on a host without the pin.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  NODE_RUNTIME_MISMATCH,
  NODE_RUNTIME_MISMATCH_EXIT,
  readNodePin,
  resolveWorkerNodeBin,
} from '../scripts/lib/node-runtime-pin.mts'

type Runtime = { version: string; execPath: string }
const { resolveWorkerEnv, runDispatch } = (await import(
  new URL('../scripts/dispatch-worker.mjs', import.meta.url).href
)) as {
  resolveWorkerEnv: (env: Record<string, string>, runtime?: Runtime) => Record<string, string>
  runDispatch: (
    argv: string[],
    deps: Record<string, unknown>,
  ) => Promise<{ exitCode: number; action: string; reason?: string }>
}

const ROOT = join(dirname(new URL(import.meta.url).pathname), '..')
const PIN = readNodePin()
const OFF_PIN: Runtime = { version: 'v0.0.1', execPath: '/usr/bin/node' }

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'dw-node-pin-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A fake mise data dir holding an executable `installs/node/<pin>/bin/node`; returns [dataDir, binDir]. */
function fakeMise(t: TestContext): [string, string] {
  const dataDir = scratch(t)
  const bin = join(dataDir, 'installs', 'node', PIN, 'bin')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'node'), '#!/bin/sh\nexit 0\n')
  chmodSync(join(bin, 'node'), 0o755)
  return [dataDir, bin]
}

test('worker PATH starts with the pinned mise install bin dir, keeping the inherited PATH after it', t => {
  const [dataDir, bin] = fakeMise(t)
  const env = resolveWorkerEnv({ MISE_DATA_DIR: dataDir, PATH: '/usr/bin:/bin' }, OFF_PIN)
  assert.equal(env.PATH, `${bin}${delimiter}/usr/bin:/bin`)
  assert.match(env.KOVO_FAST_TEST_JOBS ?? '', /^\d+$/)
})

test('a dispatcher already on the pin (no mise install, e.g. a scratch HOME) pins its own bin dir', t => {
  const node = resolveWorkerNodeBin({ MISE_DATA_DIR: scratch(t) }, { version: `v${PIN}`, execPath: '/opt/n/bin/node' })
  assert.deepEqual(node, { kind: 'pinned', binDir: '/opt/n/bin' })
})

test('no pinned install and an off-pin dispatcher: resolveWorkerEnv throws, never the system node', t => {
  const env = { MISE_DATA_DIR: scratch(t), PATH: '/usr/bin' }
  assert.throws(() => resolveWorkerEnv(env, OFF_PIN), (err: Error & { code?: string }) => {
    assert.equal(err.code, NODE_RUNTIME_MISMATCH)
    assert.ok(err.message.includes(`pinned=v${PIN}`), err.message)
    return true
  })
})

test('runDispatch refuses the worker with NODE_RUNTIME_MISMATCH before any spawn when the pin is missing', async t => {
  const worktree = scratch(t)
  const lines: string[] = []
  let spawned = 0
  const res = await runDispatch(['--mode', 'implement', '--worktree', worktree, '--prompt', 'x'], {
    env: { MISE_DATA_DIR: scratch(t), PATH: '/usr/bin', HOME: worktree },
    nodeRuntime: OFF_PIN,
    stderr: { write: (s: string) => lines.push(s) },
    stdout: { write: () => true },
    spawnImpl: () => {
      spawned++
      throw new Error('must not spawn')
    },
  })
  assert.equal(res.exitCode, NODE_RUNTIME_MISMATCH_EXIT)
  assert.equal(res.action, NODE_RUNTIME_MISMATCH)
  assert.equal(spawned, 0)
  assert.ok(lines.join('').includes(`${NODE_RUNTIME_MISMATCH} running=v0.0.1 pinned=v${PIN}`), lines.join(''))
})

test('real dispatch-worker --dry-run plans the worker PATH with the pinned mise bin dir first', t => {
  const [dataDir, bin] = fakeMise(t)
  const worktree = scratch(t)
  const r = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts', 'dispatch-worker.mjs'), '--dry-run', '--mode', 'implement', '--worktree', worktree, '--prompt', 'x'],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env, MISE_DATA_DIR: dataDir, PATH: `/usr/bin${delimiter}/bin`, KOVO_STATE_DIR: worktree },
    },
  )
  assert.equal(r.status, 0, r.stderr)
  const plan = JSON.parse(r.stdout) as { workerEnv: { PATH: string } }
  assert.equal(plan.workerEnv.PATH, `${bin}${delimiter}/usr/bin${delimiter}/bin`)
})
