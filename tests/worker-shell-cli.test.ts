/**
 * Worker native shell (`shell_exec` session op) + `kovo-{http,prove}` CLI + canonical prove specs.
 *
 * Hermetic: local `node worker/bridge.ts --session` children, and the CLI driven end to end against the REAL host
 * `VerifyRpcServer` (per-session socket + token + nonce context) fronting a loopback target (no Docker / LLM).
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { after, describe, test } from 'node:test'
import type { SessionMessage, ShellExecResult } from '../worker/protocol.ts'
import { SHELL_EXEC_WORKER_LIMITS } from '../worker/shell-exec.ts'
import {
  DEFAULT_SHELL_INLINE_BYTES,
  DEFAULT_SHELL_TIMEOUT_MS,
  MAX_SHELL_INLINE_BYTES,
  MAX_SHELL_SPILL_BYTES,
  MAX_SHELL_TIMEOUT_MS,
  MIN_SHELL_INLINE_BYTES,
  SHELL_EXEC_BUDGETS,
} from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import {
  shellExecRequestSchema,
  shellExecResultSchema,
  type ShellExecRequest as HostShellExecRequest,
  type ShellExecResult as HostShellExecResult,
} from '../src/server/runtime/sandbox/worker-backend.ts'

const ROOT = join(import.meta.dirname, '..')
const BRIDGE = join(ROOT, 'worker', 'bridge.ts')
const CLI = join(ROOT, 'worker', 'bin', 'kovo-cli.ts')
const EXAMPLES = join(ROOT, 'worker', 'examples')
const PROVE_EXAMPLES = ['accessBoundary', 'persistedMutation']
const SECRET_SENTINEL = 'shell-host-secret-sentinel-value'

// ---------------------------------------------------------------------------
// shell_exec via a real bridge session
// ---------------------------------------------------------------------------

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== 'ESRCH'
  }
}

describe('worker shell_exec session op', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-shell-scratch-'))
  const child = spawn(process.execPath, [BRIDGE, '--session'], {
    env: {
      PATH: process.env.PATH,
      HOME: tmpdir(),
      KOVO_SCRATCH: scratch,
      KOVO_REPO: join(scratch, 'no-repo'),
      KOVO_IPC_DIR: join(scratch, 'ipc'),
      KOVO_SCRATCH_RESET_ROOT: scratch,
      OPENROUTER_API_KEY: SECRET_SENTINEL,
      KOVO_POSTHOG_KEY: SECRET_SENTINEL,
    },
    stdio: ['pipe', 'pipe', 'inherit'],
  })
  const pending = new Map<string, (value: Record<string, unknown>) => void>()
  createInterface({ input: child.stdout }).on('line', line => {
    const msg = JSON.parse(line) as Record<string, unknown>
    pending.get(String(msg.id))?.(msg)
  })
  let seq = 0
  const send = (
    msg: Omit<Extract<SessionMessage, { op: 'shell_exec' }>, 'id' | 'op'>,
  ): Promise<Record<string, unknown>> => {
    const id = `s${++seq}`
    return new Promise(resolve => {
      pending.set(id, resolve)
      child.stdin.write(
        JSON.stringify({ id, op: 'shell_exec', ...msg } satisfies SessionMessage) + '\n',
      )
    })
  }
  const run = async (msg: Parameters<typeof send>[0]): Promise<ShellExecResult> => {
    const res = await send(msg)
    assert.equal(res.ok, true, String(res.error))
    // Every real bridge reply must pass the host's strict envelope schema (no worker/host drift).
    return shellExecResultSchema.parse(res.result)
  }

  after(() => {
    child.stdin.end(JSON.stringify({ id: 'bye', op: 'shutdown' }) + '\n')
    rmSync(scratch, { recursive: true, force: true })
  })

  test('runs real /bin/bash, node and python3 with a sanitized env', async () => {
    const res = await run({
      command:
        'echo "$BASH_VERSION" | head -c 1; node -e "process.stdout.write(String(6*7))"; echo; python3 -c "print(3*5)"; echo err >&2',
    })
    assert.equal(res.exitCode, 0)
    assert.equal(res.truncated, false)
    assert.match(res.stdout, /^\d42\n15\n$/)
    assert.equal(res.stderr, 'err\n')

    const env = await run({ command: 'env', env: { KOVO_SHARED: '/kovo-shared' } })
    const keys = env.stdout
      .trim()
      .split('\n')
      .map(line => line.slice(0, line.indexOf('=')))
    const allowed = new Set([
      'PATH',
      'HOME',
      'TMPDIR',
      'KOVO_REPO',
      'KOVO_SHARED',
      'KOVO_EXAMPLES',
      'KOVO_SCRATCH',
      'KOVO_RPC_SOCKET',
      'KOVO_RPC_TOKEN_FILE',
      'KOVO_RPC_CONTEXT_FILE',
      'LANG',
    ])
    // bash itself exports PWD / SHLVL / `_`.
    for (const key of keys)
      assert.ok(
        allowed.has(key) || ['PWD', 'SHLVL', '_', 'OLDPWD'].includes(key),
        `unexpected env key ${key}`,
      )
    assert.ok(!env.stdout.includes(SECRET_SENTINEL), 'host secret leaked into shell env')
    assert.match(env.stdout, /^KOVO_SHARED=\/kovo-shared$/m)
    assert.match(env.stdout, new RegExp(`^KOVO_SCRATCH=${scratch}$`, 'm'))
    // Missing repo dir -> cwd falls back to scratch.
    assert.equal((await run({ command: 'pwd' })).stdout.trim(), scratch)
  })

  test('rejects non-allowlisted env overrides and bad cwd', async () => {
    const bad = await send({ command: 'true', env: { LD_PRELOAD: '/x.so' } })
    assert.equal(bad.ok, false)
    assert.match(String(bad.error), /allowlist/)
    const badCwd = await send({ command: 'true', cwd: 'relative/dir' })
    assert.equal(badCwd.ok, false)
  })

  test('spills >16 KiB combined output to outputs/turn-<seq>.txt at write time', async () => {
    const res = await run({
      command: 'for i in $(seq 1 3000); do echo "line-$i"; done; echo tail-marker >&2',
    })
    assert.equal(res.truncated, true)
    assert.ok(res.totalBytes > 16_384)
    assert.equal(res.stdout, '')
    assert.ok(res.outputPath && /\/outputs\/turn-\d+\.txt$/.test(res.outputPath))
    assert.ok(res.outputPath.startsWith(scratch))
    const full = readFileSync(res.outputPath, 'utf8')
    assert.equal(Buffer.byteLength(full), res.totalBytes)
    assert.ok(
      full.startsWith('line-1\n') && full.includes('line-3000\n') && full.endsWith('tail-marker\n'),
    )
    assert.ok(res.head?.startsWith('line-1\n'))
    assert.ok(res.tail?.endsWith('tail-marker\n'))
    assert.ok(Buffer.byteLength(res.head ?? '') + Buffer.byteLength(res.tail ?? '') <= 16_384)
    assert.equal(res.spillTruncated, false)
    // The live spilled envelope satisfies the host's strict discriminated schema verbatim.
    assert.deepEqual(shellExecResultSchema.parse(res), res)
  })

  test('reaps backgrounded grandchildren via the process group (exit and timeout)', async () => {
    const res = await run({ command: 'sleep 99 & echo $!' })
    const pid = Number(res.stdout.trim())
    assert.ok(pid > 0)
    assert.ok(res.durationMs < 5_000, 'bash return must not wait for the background child')
    await new Promise(resolve => setTimeout(resolve, 50))
    assert.equal(pidAlive(pid), false, 'backgrounded child survived turn return')

    const pidFile = join(scratch, 'timeout.pid')
    const timed = await run({
      command: `(sleep 98 & echo $! > ${pidFile}; wait) ; sleep 97`,
      timeoutMs: 1_000,
    })
    assert.equal(timed.timedOut, true)
    assert.equal(timed.exitCode, 124)
    await new Promise(resolve => setTimeout(resolve, 50))
    assert.equal(
      pidAlive(Number(readFileSync(pidFile, 'utf8').trim())),
      false,
      'grandchild survived timeout',
    )
  })
})

// ---------------------------------------------------------------------------
// kovo-cli against the real host verification RPC (`/kovo-rpc` transport)
// ---------------------------------------------------------------------------

// The loopback target is a local lab origin (same opt-in as the other VerifyRpcServer loopback suites).
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ---------------------------------------------------------------------------
// Canonical prove-spec examples contract
// ---------------------------------------------------------------------------

describe('canonical /opt/kovo-examples contract', () => {
  test('only prove.<method> JSON specs ship, using neutral identifiers only', () => {
    const files = readdirSync(EXAMPLES).sort()
    assert.deepEqual(
      files,
      PROVE_EXAMPLES.map(m => `${m}.json`),
    )
    for (const method of PROVE_EXAMPLES) {
      const spec = JSON.parse(readFileSync(join(EXAMPLES, `${method}.json`), 'utf8')) as unknown
      assert.ok(spec && typeof spec === 'object' && !Array.isArray(spec), method)
      const leaves: string[] = []
      const walk = (v: unknown): void => {
        if (typeof v === 'string') leaves.push(v)
        else if (v && typeof v === 'object') Object.values(v).forEach(walk)
      }
      walk(spec)
      for (const leaf of leaves)
        assert.match(leaf, /^(?:\/[A-Za-z0-9_]+)+$|^[A-Za-z0-9_]+$/, `${method} literal`)
    }
  })

  test('Dockerfile installs CLIs on the rootfs and examples read-only', () => {
    const df = readFileSync(join(ROOT, 'worker', 'Dockerfile'), 'utf8')
    assert.match(df, /ripgrep jq/)
    assert.match(df, /COPY bin\/kovo-cli\.ts \/opt\/kovo-worker\/bin\/kovo-cli\.ts/)
    assert.match(df, /for mode in http prove; do ln -sf \/usr\/local\/bin\/kovo-cli/)
    assert.match(df, /chmod 0444 \/opt\/kovo-examples\/\*\.json/)
    assert.match(df, /COPY bridge\.ts shell-exec\.ts/)
    assert.ok(
      !/\/tmp\/[^\s]*kovo-(?:http|prove|board|cli)/.test(df),
      'CLIs must never be staged into /tmp',
    )
    assert.ok(existsSync(CLI) && statSync(CLI).isFile())
    assert.equal(spawnSync(process.execPath, ['--check', CLI]).status, 0)
  })
})

// ---------------------------------------------------------------------------
// Host contract: registered budgets, envelope parity, KovoScanRuntime.sandbox.execBash -> WorkerSession.shellExec
// ---------------------------------------------------------------------------

// Compile-time envelope parity: the host zod types and `worker/protocol.ts` are mutually assignable.
type Assert<T extends true> = T
type Mutual<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
export type ShellResultParity = Assert<Mutual<HostShellExecResult, ShellExecResult>>
export type ShellRequestParity = Assert<
  Mutual<HostShellExecRequest, Omit<Extract<SessionMessage, { op: 'shell_exec' }>, 'id' | 'op'>>
>

describe('shell_exec registered budgets', () => {
  test('worker/shell-exec.ts mirrors the registered SHELL_EXEC_BUDGETS byte-for-byte', () => {
    assert.deepEqual({ ...SHELL_EXEC_WORKER_LIMITS }, { ...SHELL_EXEC_BUDGETS })
    assert.equal(SHELL_EXEC_BUDGETS.defaultInlineBytes, DEFAULT_SHELL_INLINE_BYTES)
    assert.equal(SHELL_EXEC_BUDGETS.maxSpillBytes, MAX_SHELL_SPILL_BYTES)
    assert.equal(SHELL_EXEC_BUDGETS.defaultTimeoutMs, DEFAULT_SHELL_TIMEOUT_MS)
    assert.ok(MIN_SHELL_INLINE_BYTES <= DEFAULT_SHELL_INLINE_BYTES)
    assert.ok(DEFAULT_SHELL_INLINE_BYTES <= MAX_SHELL_INLINE_BYTES)
    assert.ok(DEFAULT_SHELL_TIMEOUT_MS <= MAX_SHELL_TIMEOUT_MS)
  })

  test('worker/shell-exec.ts carries no unregistered numeric ceilings', () => {
    const src = readFileSync(join(ROOT, 'worker', 'shell-exec.ts'), 'utf8')
    assert.doesNotMatch(src, /^\s*(?:export\s+)?const\s+(?:MAX|MIN|DEFAULT)_[A-Z_]+\s*=\s*\d/m)
  })

  test('host request schema fails closed outside the registered bounds', () => {
    assert.throws(() =>
      shellExecRequestSchema.parse({ command: 'true', timeoutMs: MAX_SHELL_TIMEOUT_MS + 1 }),
    )
    assert.throws(() =>
      shellExecRequestSchema.parse({ command: 'true', maxInlineBytes: MAX_SHELL_INLINE_BYTES + 1 }),
    )
    assert.throws(() => shellExecRequestSchema.parse({ command: 'true', outputs: [] }))
    assert.throws(() => shellExecRequestSchema.parse({ command: '' }))
  })
})

describe('shell_exec result is a discriminated union on truncated', () => {
  const BASE = { exitCode: 0, signal: null, timedOut: false, durationMs: 1, totalBytes: 4 }
  const INLINE = { ...BASE, truncated: false, stdout: 'ok\n', stderr: '' } satisfies ShellExecResult
  const SPILLED = {
    ...BASE,
    truncated: true,
    stdout: '',
    stderr: '',
    head: 'h',
    tail: 't',
    outputPath: '/tmp/kovo-scratch/outputs/turn-2.txt',
    spillTruncated: false,
  } satisfies ShellExecResult

  test('legal inline / spilled envelopes parse unchanged', () => {
    assert.deepEqual(shellExecResultSchema.parse(INLINE), INLINE)
    assert.deepEqual(shellExecResultSchema.parse(SPILLED), SPILLED)
  })

  test('illegal envelope states fail closed on the host', () => {
    const { outputPath: _path, ...spillNoPath } = SPILLED
    const { spillTruncated: _flag, ...spillNoFlag } = SPILLED
    const illegal = [
      { ...INLINE, outputPath: '/tmp/x.txt' }, // inline results cannot point at a spill file
      { ...INLINE, head: 'h', tail: 't' },
      spillNoPath, // spilled results MUST carry the spill locator
      spillNoFlag,
      { ...SPILLED, stdout: 'leaked inline stream' },
      { ...BASE, stdout: '', stderr: '' }, // no discriminant
    ]
    assert.deepEqual(
      illegal.map(r => shellExecResultSchema.safeParse(r).success),
      illegal.map(() => false),
    )
  })

  test('compile-time: inline results cannot carry spill fields; spilled results must', () => {
    // @ts-expect-error inline results cannot carry outputPath
    const inlineWithPath: ShellExecResult = { ...INLINE, outputPath: '/tmp/x.txt' }
    // @ts-expect-error spilled results MUST carry head/tail/outputPath/spillTruncated
    const spillBare: ShellExecResult = { ...BASE, truncated: true, stdout: '', stderr: '' }
    assert.equal([inlineWithPath, spillBare].length, 2)
  })
})
