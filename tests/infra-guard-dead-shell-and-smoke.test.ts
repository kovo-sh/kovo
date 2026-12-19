/**
 * `INFRA-GUARD: a` (< 5 s, no Docker, no network):
 *   - dead-shell demos through the real coding-swarm engine (`codingSwarmEngine.run`, scripted Root, fake sandbox):
 *     a sandbox dead on turn 1 (`sandbox_unavailable`), a shell that works for 2 turns then dies
 *     (`sandbox_dead_shell_mid_run` after 3 consecutive failed retries), 1 success + 20 sandbox failures
 *     (`infra_dead_shell` at run end), and the healthy control (non-zero command exits + one recovered transient
 *     failure never trip); the failure message feeds `infra-error-counters` and the real babysitter refuses GREEN;
 *   - `scripts/kovo-runtime-smoke.mts` as a real process against `podman` / `docker` / `ssh` PATH shims: a pass,
 *     a rootless-Docker `ROOTLESS_DOCKER_MOUNT_IDENTITY` refusal, a missing image, a real 1 s deadline, the ssh arm.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { release, tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { scanInfraErrors } from '../scripts/lib/infra-error-counters.mts'
import type { RuntimeSandboxExecOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  settlementFailsClosed,
  SwarmRunFailedError,
  type SwarmRunFailureSettlement,
} from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import {
  deadShellAtRunEnd,
  emptyShellHealthTally,
  WorkerShellHealth,
} from '../src/server/engine/coding-swarm/shell-health.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { WorkerSandboxStartupError } from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TARGET = 'http://app.test'
const dirs: string[] = []
const fresh = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

// ---------------------------------------------------------------------------------------------------------------
// Dead-shell demos (real engine)
// ---------------------------------------------------------------------------------------------------------------

const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 }
const bash = (id: string, command: string) => ({
  id,
  type: 'function' as const,
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})
const turn = (...commands: string[]): SwarmLlmResponse => ({
  text: '',
  toolCalls: commands.map((c, i) => bash(`c${i}`, c)),
  finishReason: 'tool_calls',
  usage,
  model: 'mock',
})
const exec = (exitCode: number, stdout = ''): RuntimeSandboxExecOutcome => ({
  exitCode,
  signal: null,
  timedOut: false,
  durationMs: 1,
  totalBytes: stdout.length,
  truncated: false,
  stdout,
  stderr: '',
})

/** A Root that plays `turns` in order (then idles on `ls`) against `sandbox`, under a shared `maxTurns` gate. */
async function runEngine(
  turns: readonly SwarmLlmResponse[],
  sandbox: (n: number) => RuntimeSandboxExecOutcome,
  maxTurns: number,
) {
  const counters = new Map<string, number>()
  let llmCalls = 0
  let shellCalls = 0
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => llmCalls,
    spendUsd: () => 0,
    complete: async () => turns[llmCalls++] ?? turn('ls'),
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'anonymous', authenticated: false, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      prove: async i => ({
        confirmed: false,
        oracle: i.oracle,
        reasonCode: 'insufficient_evidence',
      }),
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    sandbox: { execBash: async () => sandbox(++shellCalls) },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
    repo: null,
  }
  const signal = AbortSignal.timeout(10_000)
  const error = await withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
    codingSwarmEngine.run(rt, { target: TARGET, budgetUsd: 1, maxTurns, signal }),
  ).then(
    () => null,
    (e: unknown) => e,
  )
  return { error, llmCalls: () => llmCalls, c: (k: string) => counters.get(k) }
}

const died = (): never => {
  throw new Error('container exited (137): OCI runtime exec failed')
}

/** The real babysitter around a child that prints `lines` and exits 0 (no LLM: no anomaly ever fires). */
function babysit(t: TestContext, lines: string[]) {
  const dir = fresh('kovo-dead-shell-babysit-')
  const out = join(dir, 'incident.json')
  const child = join(dir, 'child.cjs')
  writeFileSync(
    child,
    `JSON.parse(process.env.CHILD_LINES).forEach(l => process.stdout.write(l + '\\n'))\n`,
  )
  const args = [
    join(REPO_ROOT, 'scripts/run-babysitter.mjs'),
    '--out',
    out,
    '--',
    process.execPath,
    child,
  ]
  return new Promise<{ code: number | null; stderr: string; report: Record<string, any> }>(res => {
    const { child: p } = spawnDisposable(t, process.execPath, args, {
      env: { ...process.env, KOVO_TMPDIR: dir, CHILD_LINES: JSON.stringify(lines) },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stderr = ''
    p.stdout?.resume()
    p.stderr?.on('data', c => (stderr += c))
    p.on('close', code => res({ code, stderr, report: JSON.parse(readFileSync(out, 'utf8')) }))
  })
}

describe('dead-shell fail-closed guard (real engine)', () => {
  test('startup: a sandbox dead on turn 1 fails the run fast as sandbox_unavailable, never GREEN', async t => {
    const refusal = new WorkerSandboxStartupError(
      'ROOTLESS_DOCKER_MOUNT_IDENTITY',
      'no safe mapping',
    )
    const r = await runEngine(
      [turn('ls /repos')],
      () => {
        throw refusal
      },
      20,
    )
    assert.ok(r.error instanceof SwarmRunFailedError, `typed run failure, got ${String(r.error)}`)
    assert.deepEqual(r.error.settlement, {
      kind: 'sandbox_unavailable',
      code: 'ROOTLESS_DOCKER_MOUNT_IDENTITY',
    })
    assert.equal(r.llmCalls(), 1, 'no second LLM turn on a dead sandbox')
    assert.equal(settlementFailsClosed(r.error.settlement), true)
    assert.equal(r.c('coding_swarm.run_failure.sandbox_unavailable'), 1)
  })

  test('mid-run: 2 healthy turns, then 3 consecutive failed retries trip sandbox_dead_shell_mid_run', async t => {
    const turns = [1, 2, 3, 4, 5].map(i => turn(`cat f${i}`))
    const r = await runEngine(turns, n => (n <= 2 ? exec(0, 'ok') : died()), 20)
    assert.ok(r.error instanceof SwarmRunFailedError, `typed run failure, got ${String(r.error)}`)
    const tally = { shellCallsAttempted: 5, shellCallsSucceeded: 2, sandboxInfraErrors: 3 }
    assert.deepEqual(r.error.settlement, { kind: 'sandbox_dead_shell_mid_run', tally })
    assert.equal(
      r.llmCalls(),
      5,
      'the run stopped on the trip, never burning the remaining turns blind',
    )
    assert.equal(r.c('coding_swarm_minimal.tool.sandbox_dead_shell'), 1)
    assert.equal(
      r.c('coding_swarm_minimal.tool.sandbox_error'),
      2,
      'the first two failures stay tool errors',
    )
    assert.equal(r.c('coding_swarm.run_failure.sandbox_dead_shell_mid_run'), 1)
    assert.match(
      r.error.message,
      /sandbox_dead_shell_mid_run:attempted=5,succeeded=2,sandboxInfraErrors=3: /,
    )
    assert.match(
      r.error.message,
      /container exited \(137\)/,
      'the cause chain names the sandbox failure',
    )
    // The settlement line is the `infra-error-counters` producer token: counted, and the babysitter refuses GREEN.
    assert.equal(scanInfraErrors(r.error.message).counts.sandboxDeadShell, 1)
    const b = await babysit(t, [
      '[cell-done] cell=1',
      `run failed: ${r.error.message.split('\n')[0]}`,
    ])
    assert.equal(b.code, 4)
    assert.equal(b.report.verdict, 'INFRA_DEAD_SHELL')
    assert.equal(b.report.infraErrorGate, 'fail')
    assert.equal(b.report.infraErrors.counts.sandboxDeadShell, 1)
    assert.match(b.stderr, /INFRA_DEAD_SHELL infraErrors=1\(classes=sandboxDeadShell\)/)
  })

  test('near-zero: 1 success + 20 sandbox failures (4.8%) fails closed at run end as infra_dead_shell', async t => {
    const wide = Array.from({ length: 10 }, (_, i) => `cat g${i}`)
    // Parallel batches: each failing batch is ONE observed failure, so the mid-run streak (2) never trips.
    const r = await runEngine(
      [turn('ls'), turn(...wide), turn(...wide)],
      n => (n === 1 ? exec(0) : died()),
      3,
    )
    assert.ok(r.error instanceof SwarmRunFailedError, `typed run failure, got ${String(r.error)}`)
    const tally = { shellCallsAttempted: 21, shellCallsSucceeded: 1, sandboxInfraErrors: 20 }
    assert.deepEqual(r.error.settlement, { kind: 'infra_dead_shell', tally })
    assert.equal(r.c('coding_swarm_minimal.tool.sandbox_dead_shell'), undefined, 'no mid-run trip')
    assert.equal(r.c('coding_swarm.run_failure.infra_dead_shell'), 1)
    assert.equal(settlementFailsClosed(r.error.settlement), true)
    const b = await babysit(t, [`[run] ${r.error.message.split('\n')[0]}`])
    assert.equal(b.code, 4)
    assert.equal(b.report.verdict, 'INFRA_DEAD_SHELL')
  })

  test('healthy control: non-zero command exits and one recovered transient failure never trip', async t => {
    const turns = [
      turn('rg -n absent src'),
      turn('cat a'),
      turn('cat b'),
      turn('cat c'),
      turn('rg -c x'),
    ]
    const r = await runEngine(turns, n => (n === 2 ? died() : exec(n === 1 ? 1 : 0)), 5)
    assert.equal(r.error, null, `a healthy run completes, got ${String(r.error)}`)
    assert.equal(r.c('coding_swarm_minimal.tool.sandbox_error'), 1)
    assert.equal(r.c('coding_swarm_minimal.tool.sandbox_dead_shell'), undefined)
    const ok = await babysit(t, ['[cell-done] cell=1 status=pass', 'rg exited 1 (no match)'])
    assert.equal(ok.code, 0)
    assert.equal(ok.report.verdict, 'GREEN')
  })
})

describe('shell-health primitive', () => {
  test('a parallel batch failing on one broken lease is one observation; success resets the streak', () => {
    const tally = emptyShellHealthTally()
    const w = new WorkerShellHealth(tally, 'w1')
    const cause = new Error('lease broken')
    const batch = [w.begin(), w.begin(), w.begin()]
    assert.deepEqual(
      batch.map(b => w.failed(b, cause)),
      [null, null, null],
    )
    assert.equal(w.failed(w.begin(), cause), null) // streak 2
    w.succeeded() // recovery
    assert.equal(w.failed(w.begin(), cause), null)
    assert.equal(w.failed(w.begin(), cause), null)
    const trip = w.failed(w.begin(), cause)
    assert.equal(trip?.reason, 'sandbox_dead_shell_mid_run')
    assert.equal(trip?.cause, cause)
    assert.deepEqual(tally, {
      shellCallsAttempted: 8,
      shellCallsSucceeded: 1,
      sandboxInfraErrors: 7,
    })
  })

  test('run-end gate: zero success, near-zero with infra errors; never a healthy or shell-less run', () => {
    const t = (a: number, s: number, e: number) => ({
      shellCallsAttempted: a,
      shellCallsSucceeded: s,
      sandboxInfraErrors: e,
    })
    assert.equal(deadShellAtRunEnd(t(0, 0, 0)), null)
    assert.equal(deadShellAtRunEnd(t(1, 0, 1))?.reason, 'infra_dead_shell')
    assert.equal(deadShellAtRunEnd(t(21, 1, 20))?.reason, 'infra_dead_shell')
    assert.equal(
      deadShellAtRunEnd(t(4, 1, 3)),
      null,
      'below the attempt floor only zero success trips',
    )
    assert.equal(deadShellAtRunEnd(t(10, 1, 9)), null, '10% is not under 10%')
    assert.equal(deadShellAtRunEnd(t(40, 40, 0)), null)
  })

  test('settlementFailsClosed: every dead-sandbox and pre-verdict outage kind fails closed, engine_failure does not', () => {
    const tally = emptyShellHealthTally()
    const cases: [SwarmRunFailureSettlement, boolean][] = [
      [{ kind: 'engine_failure' }, false],
      [{ kind: 'sandbox_unavailable', code: 'WORKER_IMAGE_MISSING' }, true],
      [{ kind: 'sandbox_dead_shell_mid_run', tally }, true],
      [{ kind: 'infra_dead_shell', tally }, true],
      [
        {
          kind: 'provider_outage_no_progress',
          providerFailureKind: 'quota',
          status: 402,
          failedSessions: 1,
        },
        true,
      ],
    ]
    for (const [s, expected] of cases) assert.equal(settlementFailsClosed(s), expected, s.kind)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// One-container smoke check (real process, PATH shims)
// ---------------------------------------------------------------------------------------------------------------

/**
 * One node shim for `podman` / `docker` (config in `shim.json` beside it: the worker CLI env is restricted, so no
 * test env var reaches it): answers `info` / `version` from `engine`, `image inspect` from `imageMissing`, and `run`
 * by writing the marker into the bound scratch (or hanging with `hang`). Every argv lands in `calls.jsonl`.
 */
const ENGINE_SHIM = `#!/usr/bin/env node
const fs = require('node:fs')
const path = require('node:path')
const argv = process.argv.slice(2)
const here = path.dirname(process.argv[1])
const cli = path.basename(process.argv[1])
fs.appendFileSync(path.join(here, 'calls.jsonl'), JSON.stringify({ cli, argv }) + '\\n')
const cfg = JSON.parse(fs.readFileSync(path.join(here, 'shim.json'), 'utf8'))
const kernel = cfg.kernel
const engine = cfg.engine
if (argv[0] === 'info') {
  if (engine === 'podman') console.log(JSON.stringify({ host: { kernel, security: { rootless: true, selinuxEnabled: false } } }))
  else console.log(JSON.stringify({ SecurityOptions: ['name=seccomp,profile=builtin', 'name=rootless'], KernelVersion: kernel }))
} else if (argv[0] === 'version') {
  console.log(JSON.stringify({ Server: { Components: [{ Name: engine === 'podman' ? 'Podman Engine' : 'Engine' }] } }))
} else if (argv[0] === 'image') {
  if (cfg.imageMissing) { console.error('Error: ' + argv[2] + ': image not known'); process.exit(125) }
  console.log('[]')
} else if (argv[0] === 'run') {
  if (cfg.hang) setTimeout(() => {}, 30000)
  else {
    const mount = argv[argv.indexOf('--mount') + 1]
    const src = /source=([^,]+)/.exec(mount)[1]
    fs.writeFileSync(path.join(src, 'kovo-smoke'), 'KOVO_SMOKE_OK\\n')
    console.log('KOVO_SMOKE_OK')
  }
} else if (argv[0] === 'rm') console.log(argv[2])
else { console.error('shim: unexpected ' + argv.join(' ')); process.exit(2) }
`
/** \`ssh [-o k=v]... <node> <command>\`: runs the command locally (the "node" is this machine). */
const SSH_SHIM = `#!/usr/bin/env bash
printf '{"cli":"ssh","argv":["%s"]}\\n' "\${@: -2:1}" >> "\$(dirname "\$0")/calls.jsonl"
exec bash -c "\${@: -1}"
`

interface ShimConfig {
  readonly engine: 'podman' | 'docker'
  readonly imageMissing?: boolean
  readonly hang?: boolean
}

function shimDir(cfg: ShimConfig): string {
  const bin = fresh('kovo-smoke-shims-')
  writeFileSync(join(bin, 'shim.json'), JSON.stringify({ ...cfg, kernel: release() }))
  for (const [name, body] of [
    ['podman', ENGINE_SHIM],
    ['docker', ENGINE_SHIM],
    ['ssh', SSH_SHIM],
  ] as const) {
    writeFileSync(join(bin, name), body)
    chmodSync(join(bin, name), 0o755)
  }
  return bin
}

function smoke(t: TestContext, args: string[], shim: ShimConfig) {
  const bin = shimDir(shim)
  const log = join(bin, 'calls.jsonl')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: [bin, dirname(process.execPath), process.env.PATH ?? ''].join(delimiter),
    DOCKER_HOST: 'unix:///run/kovo-smoke-test/docker.sock',
    KOVO_TMPDIR: fresh('kovo-smoke-tmp-'),
  }
  delete env.KOVO_WORKER_IMAGE
  const started = Date.now()
  return new Promise<{
    code: number | null
    json: Record<string, any>
    calls: { cli: string; argv: string[] }[]
    ms: number
  }>(res => {
    const { child: p } = spawnDisposable(
      t,
      process.execPath,
      [join(REPO_ROOT, 'scripts/kovo-runtime-smoke.mts'), '--json', ...args],
      {
        cwd: REPO_ROOT,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let stdout = ''
    p.stdout?.on('data', c => (stdout += c))
    p.stderr?.resume()
    p.on('close', code => {
      let calls: { cli: string; argv: string[] }[] = []
      try {
        calls = readFileSync(log, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l))
      } catch {
        calls = [] // no engine CLI was ever spawned
      }
      res({
        code,
        json: JSON.parse(stdout.trim().split('\n').pop()!),
        calls,
        ms: Date.now() - started,
      })
    })
  })
}

describe('kovo-runtime-smoke (real process)', () => {
  test('podman pass: one non-root --rm container, scratch round-trip, keep-id identity, exit 0', async t => {
    const r = await smoke(t, ['--runtime', 'podman'], { engine: 'podman' })
    assert.equal(r.code, 0, JSON.stringify(r.json))
    assert.deepEqual(Object.keys(r.json).sort(), ['elapsedMs', 'image', 'ok', 'runtime'])
    assert.equal(r.json.ok, true)
    assert.equal(r.json.runtime, 'podman')
    assert.equal(r.json.image, 'kovo-worker:v4')
    const run = r.calls.find(c => c.argv[0] === 'run')
    assert.ok(run, 'the container ran')
    assert.equal(run.cli, 'podman')
    const a = run.argv.join(' ')
    for (const flag of [
      '--rm',
      '--user 10001:10001',
      '--userns keep-id:uid=10001,gid=10001',
      '--cap-drop ALL',
      '--security-opt no-new-privileges',
      '--network none',
      '--pull never',
      '--read-only',
    ])
      assert.ok(a.includes(flag), `run argv carries ${flag}: ${a}`)
    assert.match(
      a,
      /--mount type=bind,source=[^ ]+,target=\/kovo-scratch .*kovo-worker:v4 -c echo KOVO_SMOKE_OK/,
    )
  })

  test('auto on a Podman Engine behind DOCKER_HOST: probed via docker, driven via podman', async t => {
    const r = await smoke(t, [], { engine: 'podman' })
    assert.equal(r.code, 0, JSON.stringify(r.json))
    assert.equal(r.json.runtime, 'podman')
    assert.equal(r.calls.find(c => c.argv[0] === 'info')?.cli, 'docker')
    assert.equal(r.calls.find(c => c.argv[0] === 'run')?.cli, 'podman')
  })

  test('rootless Docker fails closed ROOTLESS_DOCKER_MOUNT_IDENTITY before any container exists', async t => {
    const r = await smoke(t, ['--runtime', 'docker'], { engine: 'docker' })
    assert.equal(r.code, 1)
    assert.equal(r.json.ok, false)
    assert.equal(r.json.runtime, 'docker')
    assert.match(r.json.reason, /^ROOTLESS_DOCKER_MOUNT_IDENTITY: /)
    assert.equal(r.calls.filter(c => c.argv[0] === 'run').length, 0)
  })

  test('a missing worker image fails closed WORKER_IMAGE_MISSING (no run)', async t => {
    const r = await smoke(t, ['--runtime', 'podman', '--image', 'kovo-worker:absent'], {
      engine: 'podman',
      imageMissing: true,
    })
    assert.equal(r.code, 1)
    assert.equal(r.json.image, 'kovo-worker:absent')
    assert.match(
      r.json.reason,
      /^WORKER_IMAGE_MISSING: podman image inspect: exited 125 .*image not known/,
    )
    assert.equal(r.calls.filter(c => c.argv[0] === 'run').length, 0)
  })

  test('a hung container run hits the real 1 s deadline: killed, removed by name, fail closed', async t => {
    const r = await smoke(t, ['--runtime', 'podman', '--timeout-ms', '1000'], {
      engine: 'podman',
      hang: true,
    })
    assert.equal(r.code, 1)
    assert.match(r.json.reason, /^CONTAINER_RUN_FAILED: podman run --rm: timed out .*\(removed\)$/)
    const name = r.calls.find(c => c.argv[0] === 'run')!.argv[3]
    assert.deepEqual(r.calls.find(c => c.argv[0] === 'rm')?.argv, ['rm', '--force', name])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'podman-hang-deadline',
      ms: r.ms,
      budgetMs: 4_000,
    })
  })

  test('--host <node>: the same smoke runs over ssh in the node checkout and its JSON verdict is read back', async t => {
    const r = await smoke(
      t,
      ['--runtime', 'podman', '--host', 'pool-node-a', '--remote-repo', REPO_ROOT],
      {
        engine: 'podman',
      },
    )
    assert.equal(r.code, 0, JSON.stringify(r.json))
    assert.equal(r.json.ok, true)
    assert.equal(r.json.runtime, 'podman')
    assert.deepEqual(
      r.calls[0],
      { cli: 'ssh', argv: ['pool-node-a'] },
      'the smoke went through ssh',
    )
    assert.ok(
      r.calls.some(c => c.argv[0] === 'run'),
      'the remote CLI booted the container',
    )
  })

  test('usage errors exit 2', async t => {
    const { child: p } = spawnDisposable(t, process.execPath, [
      join(REPO_ROOT, 'scripts/kovo-runtime-smoke.mts'),
      '--runtime',
      'lxc',
    ])
    let stderr = ''
    p.stderr?.on('data', c => (stderr += c))
    const code = await new Promise(res => p.on('close', res))
    assert.equal(code, 2)
    assert.match(stderr, /--runtime must be auto\|podman\|docker/)
  })
})
