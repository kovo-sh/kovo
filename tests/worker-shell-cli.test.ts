/**
 * Worker native shell (`shell_exec` session op).
 *
 * Hermetic: local `node worker/bridge.ts --session` children (no Docker / LLM).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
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
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { SessionShell } from '../src/server/engine/coding-swarm/session-shell.ts'
import {
  emptyShellHealthTally,
  WorkerShellHealth,
} from '../src/server/engine/coding-swarm/shell-health.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = join(import.meta.dirname, '..')
const BRIDGE = join(ROOT, 'worker', 'bridge.ts')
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
      'KOVO_SCRATCH',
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

  test('a missing or non-directory cwd is a non-fatal tool error; the session keeps serving', async () => {
    for (const cwd of [join(scratch, 'gone', 'dir'), BRIDGE]) {
      const res = await run({ command: 'echo never-ran', cwd })
      assert.equal(res.truncated, false)
      assert.equal(res.exitCode, 1)
      assert.equal(res.timedOut, false)
      if (res.truncated) return assert.fail('inline result expected')
      assert.equal(res.stdout, '')
      assert.equal(res.stderr, `shell_exec: cwd ${cwd}: No such directory\n`)
      assert.equal(res.totalBytes, Buffer.byteLength(res.stderr))
    }
    const after = await run({ command: 'pwd', cwd: scratch })
    assert.equal(after.exitCode, 0)
    assert.equal(after.truncated ? '' : after.stdout.trim(), scratch)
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

  /** The production shell path (session shell -> seam sandbox -> lease) over this real bridge session. */
  const sessionShell = (toolOutputMaxBytes: number) => {
    const sandbox = createSeamSandbox({
      timeline: UNRECORDED_TURN0,
      leaseMode: 'sticky_workspace',
      pool: {
        acquire: async () => ({
          session: { shellExec: req => run(req), close: async () => {} },
          release: async () => {},
        }),
      },
      bump: () => undefined,
      seedSharedPlane: () => undefined,
    })
    const shell = new SessionShell({
      scratch: new WorkerScratch(scratch, undefined),
      outputsDir: join(scratch, 'outputs'),
      toolOutputMaxBytes,
      health: new WorkerShellHealth(emptyShellHealthTally(), 'w1'),
      signal: new AbortController().signal,
      deadlineMs: () => undefined,
      now: () => 0,
      counter: () => undefined,
    })
    return {
      shell,
      bash: async (command: string) => {
        const r = await shell.exec(sandbox.port, command, undefined, 'default')
        assert.equal(r.kind, 'answered')
        return shell.shape(r.output)
      },
      dispose: () => sandbox.dispose(),
    }
  }

  test('a session shell gets up to 32 KiB inline, whole', async () => {
    const s = sessionShell(96 * 1024)
    const text = await s.bash('for i in $(seq 1 2500); do echo "line-$i"; done')
    const want = Array.from({ length: 2500 }, (_, i) => `line-${i + 1}\n`).join('')
    assert.ok(want.length > 16_384 && want.length < 32_768)
    assert.equal(text, `exit=0\n${want}`)
    await s.dispose()
  })

  for (const toolOutputMaxBytes of [96 * 1024, 16_384]) {
    test(`a spill at a ${toolOutputMaxBytes}-byte session bound shows whole lines and the sed of the gap`, async () => {
      const s = sessionShell(toolOutputMaxBytes)
      const text = await s.bash('for i in $(seq 1 9000); do echo "línea-é-$i"; done')
      const shown =
        /^exit=0\n([^]*\n)… \[sandbox output spilled: (\d+) bytes total; full output: (\S+); omitted bytes (\d+)-(\d+), lines (\d+)-(\d+): (sed -n '\6,\7p' \3)\] …\n([^]*)$/.exec(
          text,
        )
      assert.ok(shown, text.slice(0, 200))
      const [, head = '', total, path = '', from, to, , , sed = '', tail = ''] = shown
      const full = readFileSync(path)
      assert.equal(full.byteLength, Number(total))
      for (const line of `${head}${tail}`.trimEnd().split('\n')) assert.match(line, /^línea-é-\d+$/)
      const inlineMax = Math.min(toolOutputMaxBytes, MAX_SHELL_INLINE_BYTES)
      const kept = Buffer.byteLength(head + tail)
      assert.ok(kept <= inlineMax && kept > inlineMax - 64, `kept ${kept} of ${inlineMax}`)
      // The printed command reads exactly the gap: head + gap + tail is the whole output, byte for byte.
      const gap = execFileSync('bash', ['-c', sed], { encoding: 'utf8' })
      assert.equal(head + gap + tail, full.toString('utf8'))
      assert.equal(full.subarray(Number(from), Number(to) + 1).toString('utf8'), gap)
      assert.equal(s.shell.spills, 0, 'the sandbox spill is never spilled again by the host')
      await s.dispose()
    })
  }

  test('one line longer than the budget is cut between code points, never inside one', async () => {
    // Offsets 0-3 put the raw cut at every position inside a 4-byte sequence.
    for (const pad of ['', 'a', 'ab', 'abc']) {
      const res = await run({
        command: `node -e "process.stdout.write('${pad}' + '\u{1F600}'.repeat(1000))"`,
        maxInlineBytes: 1_024,
      })
      if (!res.truncated) return assert.fail('spill expected')
      assert.match(res.head, new RegExp(`^${pad}\\u{1F600}+$`, 'u'))
      assert.match(res.tail, /^\u{1F600}+$/u)
      assert.deepEqual(res.omitted, {
        firstByte: Buffer.byteLength(res.head),
        lastByte: res.totalBytes - Buffer.byteLength(res.tail) - 1,
        firstLine: 1,
        lastLine: 1,
      })
    }
  })

  test('a slice that already starts a line is kept whole', async () => {
    // 8-byte lines divide the 512-byte slices evenly: 300 lines, 64 shown on each side.
    const res = await run({ command: 'seq 1000001 1000300', maxInlineBytes: 1_024 })
    if (!res.truncated) return assert.fail('spill expected')
    assert.equal(res.head.length, 512)
    assert.equal(res.tail.length, 512)
    assert.deepEqual(res.omitted, { firstByte: 512, lastByte: 1887, firstLine: 65, lastLine: 236 })
  })

  test('reaps backgrounded grandchildren via the process group (exit and timeout)', async () => {
    const res = await run({ command: 'sleep 99 & echo $!' })
    const pid = Number(res.stdout.trim())
    assert.ok(pid > 0)
    // bash return must not wait for the background child (`sleep 99`).
    checkPerfBudget({
      file: import.meta.filename,
      name: 'background-child-return',
      ms: res.durationMs,
      budgetMs: 5_000,
    })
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

  test('the timeout settles even when a setsid() descendant escapes the group holding the pipes', async () => {
    const pidFile = join(scratch, 'setsid.pid')
    const res = await run({
      command: `setsid sh -c 'echo $$ > ${pidFile}; exec sleep 96' & until [ -s ${pidFile} ]; do sleep 0.05; done; echo started`,
      timeoutMs: 1_000,
    })
    try {
      assert.equal(res.timedOut, true)
      assert.equal(res.exitCode, 124)
      assert.equal(res.truncated ? '' : res.stdout, 'started\n')
    } finally {
      const pid = Number(readFileSync(pidFile, 'utf8').trim())
      if (pid > 0 && pidAlive(pid)) process.kill(pid, 'SIGKILL')
    }
  })
})

// ---------------------------------------------------------------------------
// Worker image rootfs contract
// ---------------------------------------------------------------------------

describe('worker image rootfs', () => {
  test('Dockerfile ships the shell toolchain and bridge on the immutable rootfs, never /tmp', () => {
    const df = readFileSync(join(ROOT, 'worker', 'Dockerfile'), 'utf8')
    assert.match(df, /ripgrep jq/)
    assert.match(df, /COPY bridge\.ts shell-exec\.ts/)
    assert.ok(
      !/\/tmp\/[^\s]*kovo-(?:http|prove|board|cli)/.test(df),
      'CLIs must never be staged into /tmp',
    )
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
    omitted: { firstByte: 1, lastByte: 2, firstLine: 1, lastLine: 1 },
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
    const { omitted: _gap, ...spillNoGap } = SPILLED
    const illegal = [
      { ...INLINE, outputPath: '/tmp/x.txt' }, // inline results cannot point at a spill file
      { ...INLINE, head: 'h', tail: 't' },
      spillNoPath, // spilled results MUST carry the spill locator
      spillNoFlag,
      spillNoGap, // ... and the exact range its head / tail leave out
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
