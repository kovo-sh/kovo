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
 *  - mise launchers: a bare `claude` that resolved to mise's command wrapper (or shim) started under a PATH mise had
 *    rebuilt with the system dirs first, so the pin above was undone in the started process. The worker CLI now starts
 *    as the real binary, and a host where mise names none refuses the worker.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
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

/**
 * A host whose `claude` / `codex` are links to a fake mise that, like the real one, puts the system dir ahead of the
 * pinned Node before it execs the real CLI. The real CLI records the first `node` on the PATH it was started with.
 */
function miseLauncherHost(t: TestContext, linkDir: string, { installed = true } = {}) {
  const [dataDir, pinnedBin] = fakeMise(t)
  const root = scratch(t, 'dw-launcher-')
  const exe = (path: string, body: string) => {
    mkdirSync(join(path, '..'), { recursive: true })
    writeFileSync(path, `#!/bin/sh\n${body}\n`)
    chmodSync(path, 0o755)
  }
  const sys = join(root, 'sys')
  const real = join(root, 'real')
  const seen = join(root, 'first-node')
  const frames = [
    { type: 'system', subtype: 'init', model: DEFAULT_EXPECTED_MODEL },
    { type: 'result', subtype: 'success', is_error: false, result: 'ok' },
  ]
  exe(join(sys, 'node'), 'exit 0')
  exe(
    join(sys, 'mise'),
    `case "\${0##*/}" in
  mise) [ "$1" = which ] && [ -x "${real}/$2" ] && echo "${real}/$2" ;;
  *) PATH="${sys}:$PATH" exec "${real}/\${0##*/}" "$@" ;;
esac`,
  )
  const links = join(dataDir, linkDir)
  mkdirSync(links, { recursive: true })
  for (const cli of ['claude', 'codex']) {
    const say = frames.map(f => `echo '${JSON.stringify(f)}'`).join('\n')
    if (installed) exe(join(real, cli), `cat >/dev/null\ncommand -v node >"${seen}"\n${say}`)
    symlinkSync(join(sys, 'mise'), join(links, cli))
  }
  const env: Record<string, string | undefined> = {
    ...process.env,
    MISE_DATA_DIR: dataDir,
    PATH: [links, sys, '/usr/bin', '/bin'].join(delimiter),
    KOVO_STATE_DIR: root,
    KOVO_DISPATCH_CODEX_BIN: join(links, 'codex'),
  }
  delete env.KOVO_DISPATCH_CLAUDE_BIN
  return { env, seen, links, sys, pinnedBin, pinnedNode: join(pinnedBin, 'node') }
}

const { runCodexWorker } = (await import(
  new URL('../scripts/lib/dispatch-codex.mjs', import.meta.url).href
)) as {
  runCodexWorker: (o: Record<string, unknown>) => Promise<{ exitCode: number; reason: string }>
}
const claudeArgv = (worktree: string) => [
  '--mode',
  'research',
  '--worktree',
  worktree,
  '--prompt',
  'x',
]

for (const linkDir of ['command-wrappers/bin', 'shims']) {
  test(`a claude started from mise ${linkDir} still has the pinned node first`, async t => {
    const host = miseLauncherHost(t, linkDir)
    const res = await runDispatch(claudeArgv(scratch(t)), {
      env: host.env,
      stdout: silent,
      stderr: silent,
    })
    assert.equal(readFileSync(host.seen, 'utf8').trim(), host.pinnedNode)
    assert.equal(res.exitCode, 0)
  })

  test(`a codex started from mise ${linkDir} still has the pinned node first`, async t => {
    const host = miseLauncherHost(t, linkDir)
    const worktree = scratch(t)
    await runCodexWorker({
      mode: 'research',
      model: 'sol',
      worktree,
      prompt: 'x',
      env: host.env,
      logPath: join(worktree, 'codex.log'),
    })
    assert.equal(readFileSync(host.seen, 'utf8').trim(), host.pinnedNode)
  })
}

test('the worker PATH leaves out the mise command-wrapper dir and keeps the rest in order', t => {
  const { env, sys, pinnedBin } = miseLauncherHost(t, 'command-wrappers/bin')
  const PATH = resolveWorkerEnv(env as Record<string, string>).PATH
  assert.equal(PATH, [pinnedBin, sys, '/usr/bin', '/bin'].join(delimiter))
})

test('a host with only the mise wrapper refuses the worker with a clear reason, never a mise start', async t => {
  const host = miseLauncherHost(t, 'command-wrappers/bin', { installed: false })
  const worktree = scratch(t)
  let err = ''
  const res = await runDispatch(claudeArgv(worktree), {
    env: host.env,
    stdout: silent,
    stderr: { write: (s: string) => ((err += s), true) },
  })
  assert.equal(res.exitCode, NODE_RUNTIME_MISMATCH_EXIT)
  assert.equal(res.action, NODE_RUNTIME_MISMATCH)
  assert.ok(err.includes(`launcher=${join(host.links, 'claude')}`), err)
  assert.match(err, /remediation: mise install claude/)

  const logPath = join(worktree, 'codex.log')
  const codex = await runCodexWorker({
    mode: 'research',
    model: 'sol',
    worktree,
    prompt: 'x',
    env: host.env,
    logPath,
  })
  assert.equal(codex.reason, 'requires_codex')
  assert.match(readFileSync(logPath, 'utf8'), /remediation: mise install codex/)
  assert.equal(existsSync(host.seen), false)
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
