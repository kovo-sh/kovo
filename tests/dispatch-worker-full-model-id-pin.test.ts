/**
 * dispatch-worker launch pins (what every worker child is started with):
 *  - model id: a Claude CLI update re-pointed the `opus` alias at a newer model, so every plain Opus worker launched
 *    with `--model opus` stopped at once on model-mismatch:init. dispatch-worker must launch Claude with the full
 *    expected model id, never the alias.
 *  - Node runtime: a worker shell on a pool host resolved `node` to the system node (off the `mise.toml` pin) because
 *    `/usr/bin` preceded the mise paths on PATH; under it `node:test` arms promise hooks and the prove host refuses
 *    every round, so a worker misread green suites as failing on main. Every worker child's PATH now starts with the
 *    pinned Node bin dir, and a host without the pin refuses the worker (NODE_RUNTIME_MISMATCH, exit 78).
 *  - `kovo-dispatch.mjs worker-exec` runs that same pin preflight for every backend (claude, the fable seam probe,
 *    codex) before any worker-env build: the typed exit-78 line, never an untyped `resolveWorkerEnv` throw or a spawn.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'

type Runtime = { version: string; execPath: string }
type DispatchResult = {
  exitCode: number
  action: string
  plan?: { workerEnv: Record<string, string> }
}
const { buildPlan, DEFAULT_EXPECTED_MODEL, parseArgs, resolveWorkerEnv, runDispatch } =
  (await import(new URL('../scripts/dispatch-worker.mjs', import.meta.url).href)) as {
    buildPlan: (
      opts: unknown,
      deps: { worktree: string; prompt: string; opencodeAvailable: boolean },
    ) => { action: string; args: string[] }
    DEFAULT_EXPECTED_MODEL: string
    parseArgs: (argv: string[]) => unknown
    resolveWorkerEnv: (env: Record<string, string>, runtime?: Runtime) => Record<string, string>
    runDispatch: (argv: string[], deps: Record<string, unknown>) => Promise<DispatchResult>
  }

const pinLib = (await import(
  new URL('../scripts/lib/node-runtime-pin.mts', import.meta.url).href
)) as typeof import('../scripts/lib/node-runtime-pin.mts')
const { NODE_RUNTIME_MISMATCH, NODE_RUNTIME_MISMATCH_EXIT, resolveWorkerNodeBin } = pinLib
const PIN = pinLib.readNodePin()
const OFF_PIN: Runtime = { version: 'v0.0.1', execPath: '/usr/bin/node' }

function scratch(t: TestContext, prefix = 'dw-pin-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A fake mise data dir holding an executable `installs/node/<pin>/bin/node`; returns [dataDir, binDir]. */
function fakeMise(t: TestContext): [string, string] {
  const dataDir = scratch(t, 'dw-mise-')
  const bin = join(dataDir, 'installs', 'node', PIN, 'bin')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'node'), '#!/bin/sh\nexit 0\n')
  chmodSync(join(bin, 'node'), 0o755)
  return [dataDir, bin]
}

const silent = { write: () => true }

test('plain opus launches claude with the full expected model id, not the alias', t => {
  const worktree = scratch(t, 'dw-model-pin-')
  const opts = parseArgs([
    '--mode',
    'implement',
    '--model',
    'opus',
    '--worktree',
    worktree,
    '--prompt',
    'x',
  ])
  const plan = buildPlan(opts, { worktree, prompt: 'x', opencodeAvailable: false })
  assert.equal(plan.action, 'spawn-claude')
  assert.equal(plan.args[plan.args.indexOf('--model') + 1], DEFAULT_EXPECTED_MODEL)
  assert.equal(plan.args.includes('opus'), false)
})

test('worker PATH starts with the pinned mise install bin dir, keeping the inherited PATH after it', t => {
  const [dataDir, bin] = fakeMise(t)
  const env = resolveWorkerEnv({ MISE_DATA_DIR: dataDir, PATH: '/usr/bin:/bin' }, OFF_PIN)
  assert.equal(env.PATH, `${bin}${delimiter}/usr/bin:/bin`)
  assert.match(env.KOVO_FAST_TEST_JOBS ?? '', /^\d+$/)
})

test('a dispatcher already on the pin (no mise install, e.g. a scratch HOME) pins its own bin dir', t => {
  const runtime = { version: `v${PIN}`, execPath: '/opt/n/bin/node' }
  assert.deepEqual(resolveWorkerNodeBin({ MISE_DATA_DIR: scratch(t) }, runtime), {
    kind: 'pinned',
    binDir: '/opt/n/bin',
  })
})

test('no pinned install and an off-pin dispatcher: resolveWorkerEnv throws, never the system node', t => {
  const env = { MISE_DATA_DIR: scratch(t), PATH: '/usr/bin' }
  assert.throws(
    () => resolveWorkerEnv(env, OFF_PIN),
    (err: Error & { code?: string }) =>
      err.code === NODE_RUNTIME_MISMATCH && err.message.includes(`pinned=v${PIN}`),
  )
})

test('runDispatch refuses the worker with NODE_RUNTIME_MISMATCH before any spawn when the pin is missing', async t => {
  const worktree = scratch(t)
  const lines: string[] = []
  let spawned = 0
  const res = await runDispatch(['--mode', 'implement', '--worktree', worktree, '--prompt', 'x'], {
    env: { MISE_DATA_DIR: scratch(t), PATH: '/usr/bin', HOME: worktree },
    nodeRuntime: OFF_PIN,
    stderr: { write: (s: string) => lines.push(s) },
    stdout: silent,
    spawnImpl: () => {
      spawned++
      throw new Error('must not spawn')
    },
  })
  assert.equal(res.exitCode, NODE_RUNTIME_MISMATCH_EXIT)
  assert.equal(res.action, NODE_RUNTIME_MISMATCH)
  assert.equal(spawned, 0)
  const text = lines.join('')
  assert.ok(text.includes(`${NODE_RUNTIME_MISMATCH} running=v0.0.1 pinned=v${PIN}`), text)
})

test('runDispatch --dry-run plans the worker PATH with the pinned mise bin dir first', async t => {
  const [dataDir, bin] = fakeMise(t)
  const worktree = scratch(t)
  const argv = ['--dry-run', '--mode', 'implement', '--worktree', worktree, '--prompt', 'x']
  const env = {
    ...process.env,
    MISE_DATA_DIR: dataDir,
    PATH: `/usr/bin${delimiter}/bin`,
    KOVO_STATE_DIR: worktree,
  }
  const res = await runDispatch(argv, { env, nodeRuntime: OFF_PIN, stdout: silent, stderr: silent })
  assert.equal(res.exitCode, 0)
  assert.equal(res.plan?.workerEnv.PATH, `${bin}${delimiter}/usr/bin${delimiter}/bin`)
})

type Sink = { write: (s: string) => boolean }
const { runWorkerExec } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as {
  runWorkerExec: (
    argv: string[],
    deps: Record<string, unknown> & { stdout: Sink; stderr: Sink },
  ) => Promise<number>
}

for (const model of ['opus', 'fable', 'sol']) {
  test(`worker-exec --model ${model}: host without the pinned Node gets the typed exit-78 refusal`, async t => {
    const miseDataDir = scratch(t, 'worker-exec-node-pin-')
    let out = ''
    let err = ''
    const spawned: string[] = []
    const prompt = Buffer.from('x').toString('base64')
    const argv = [
      '--stream',
      'node-pin-probe',
      '--mode',
      'research',
      '--model',
      model,
      '--base',
      'a'.repeat(40),
      '--prompt-b64',
      prompt,
    ]
    const code = await runWorkerExec(argv, {
      env: { MISE_DATA_DIR: miseDataDir, PATH: '/nonexistent' },
      nodeRuntime: OFF_PIN,
      cwd: miseDataDir,
      stdout: { write: (s: string) => ((out += s), true) },
      stderr: { write: (s: string) => ((err += s), true) },
      runCodexWorker: async () => (spawned.push('codex'), { exitCode: 0 }),
      runDispatch: async () => (spawned.push('claude'), { exitCode: 0 }),
    })
    assert.equal(code, NODE_RUNTIME_MISMATCH_EXIT)
    assert.match(err, new RegExp(`${NODE_RUNTIME_MISMATCH} running=v0\\.0\\.1`))
    assert.match(out, /status=failed exit=78 stream=node-pin-probe .*reason=node-runtime-mismatch/)
    assert.deepEqual(spawned, [])
  })
}
