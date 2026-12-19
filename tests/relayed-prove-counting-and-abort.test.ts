/**
 * Relayed `kovo-run --prove` calls after the c56 relay cutover (compound / heredoc / piped builtin commands run in the
 * sandbox bash and reach the host builtin through the relay):
 *   1. the trajectory digest counts a relay call's visible prove steps as `proveCalls` (`hasProveStep`), never as a
 *      verdict (its exit is the shell's);
 *   2. a relayed prove gets the registered shell ceiling (`MAX_SHELL_TIMEOUT_MS`, capped by the run's remaining wall
 *      time) instead of the plain default the shell would otherwise be killed at mid-prove;
 *   3. a relay frame still served host-side when its shell call settles is counted
 *      (`workspace.relay.dispatch_outlived_shell`), loopback only: real AF_UNIX frames from the generated shims.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  DEFAULT_SHELL_TIMEOUT_MS,
  MAX_SHELL_TIMEOUT_MS,
  MIN_SHELL_TIMEOUT_MS,
} from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import { RELAY_DIRNAME } from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import {
  type CodingSwarmToolHandlers,
  dispatchCodingSwarmToolCall,
  shellTimeoutMsOf,
  type ShellTimeoutClass,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import {
  classifyBashCall,
  tallyRelayedKovoRuns,
} from '../scripts/lib/bench-trajectory-dispatch.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const ORACLE = 'intra_tenant_rbac'
const HEREDOC_PIPE = `kovo-run --prove ${ORACLE} --op getX <<'EOF' | jq .reasonCode\nkovo.http.get('/x')\nEOF`
const SUBSTITUTED = `kovo-run --prove ${ORACLE} --op getX "$(cat <<'EOF'\nkovo.http.get('/x')\nEOF\n)"`
const PIPED = `kovo-run --prove ${ORACLE} --from r1 | jq .`

test('the digest counts relayed proves (heredoc, $(cat <<EOF) substitution, pipe) as prove calls', () => {
  const relayed = (command: string) => {
    const r = classifyBashCall(command, undefined, { exit: 0, isError: false, body: '"x"' })
    assert.equal(r.parsed.kind, 'relay', command)
    assert.equal(r.outcome, 'sandbox_shell')
    assert.equal(r.kovoRun, null, 'a relay call is never read as a kovo-run verdict')
    return r.relayed
  }
  assert.deepEqual(relayed(HEREDOC_PIPE), {
    kovoRun: 1,
    prove: 1,
    proveConfirmed: 0,
    proveNonSettling: 0,
  })
  assert.deepEqual(relayed(PIPED), { kovoRun: 1, prove: 1, proveConfirmed: 0, proveNonSettling: 0 })
  // The host grammar refuses a positional script (usage error): still a prove call, never a settling one.
  assert.deepEqual(relayed(SUBSTITUTED), {
    kovoRun: 1,
    prove: 1,
    proveConfirmed: 0,
    proveNonSettling: 1,
  })
  assert.deepEqual(relayed(`kovo-run --prove ${ORACLE} --from r1 --dry-run | jq .`), {
    kovoRun: 1,
    prove: 1,
    proveConfirmed: 0,
    proveNonSettling: 1,
  })
  assert.deepEqual(relayed('kovo-run --help | head -n 5'), {
    kovoRun: 1,
    prove: 0,
    proveConfirmed: 0,
    proveNonSettling: 0,
  })
  assert.deepEqual(relayed(`${PIPED} && kovo-run --prove ${ORACLE} --from r2 | jq .`), {
    kovoRun: 2,
    prove: 2,
    proveConfirmed: 0,
    proveNonSettling: 0,
  })
  assert.equal(classifyBashCall('rg -n x src | head', undefined, null).relayed, null)
  assert.equal(
    classifyBashCall(`kovo-run --prove ${ORACLE} --from r1`, undefined, null).relayed,
    null,
  )

  const c = { kovoRunCalls: 1, proveCalls: 1, proveConfirmed: 0, proveNonSettling: 0 }
  tallyRelayedKovoRuns(c, { kovoRun: 2, prove: 2, proveConfirmed: 1, proveNonSettling: 1 })
  assert.deepEqual(c, { kovoRunCalls: 3, proveCalls: 3, proveConfirmed: 1, proveNonSettling: 1 })
})

test('a relayed prove reaches the shell handler with the relayed_prove deadline class; others keep the default', async () => {
  const seen: [string, ShellTimeoutClass][] = []
  const h: CodingSwarmToolHandlers = {
    kovoRun: async () => ({ exitCode: 0, text: '' }),
    kovoBoard: () => ({ exitCode: 0, text: '' }),
    shell: async (command, _argv, _stdin, _hostBuiltins, timeout) => {
      seen.push([command, timeout])
      return { exitCode: 0, text: '' }
    },
    counter: () => {},
  }
  const bash = (command: string) =>
    dispatchCodingSwarmToolCall(
      {
        id: 'c',
        type: 'function',
        function: { name: 'bash', arguments: JSON.stringify({ command }) },
      },
      h,
    )
  for (const command of [
    HEREDOC_PIPE,
    PIPED,
    'kovo-run --help | head',
    'kovo-board list | head',
    'rg x | head',
  ])
    await bash(command)
  assert.deepEqual(seen, [
    [HEREDOC_PIPE, 'relayed_prove'],
    [PIPED, 'relayed_prove'],
    ['kovo-run --help | head', 'default'],
    ['kovo-board list | head', 'default'],
    ['rg x | head', 'default'],
  ])
})

test('relayed proves get MAX_SHELL_TIMEOUT_MS capped by the remaining run time; plain commands the default', () => {
  const now = 1_000_000
  assert.equal(shellTimeoutMsOf('default', undefined, now), DEFAULT_SHELL_TIMEOUT_MS)
  assert.equal(shellTimeoutMsOf('default', now + 5_000, now), DEFAULT_SHELL_TIMEOUT_MS)
  assert.equal(shellTimeoutMsOf('relayed_prove', undefined, now), MAX_SHELL_TIMEOUT_MS)
  assert.equal(
    shellTimeoutMsOf('relayed_prove', now + 10 * MAX_SHELL_TIMEOUT_MS, now),
    MAX_SHELL_TIMEOUT_MS,
  )
  assert.equal(shellTimeoutMsOf('relayed_prove', now + 90_000.7, now), 90_000)
  // Past (or at) the deadline: the worker's registered floor, never a non-positive timeout it would reject.
  assert.equal(shellTimeoutMsOf('relayed_prove', now - 1, now), MIN_SHELL_TIMEOUT_MS)
})

/** The workspace relay's shims copied to a host bin dir (container scratch paths rewritten), run by a real bash. */
function relayBash(t: TestContext, base: string, scratch: () => string) {
  return (command: string): Promise<number | null> => {
    const bin = join(base, 'bin')
    const mount = join(base, 'm') // short: the socket path must fit `sun_path`
    rmSync(bin, { recursive: true, force: true })
    mkdirSync(bin)
    rmSync(mount, { force: true })
    symlinkSync(scratch(), mount)
    const shims = join(scratch(), RELAY_DIRNAME, 'bin')
    for (const name of readdirSync(shims)) {
      const src = readFileSync(join(shims, name), 'utf8').replaceAll('/kovo-scratch', mount)
      writeFileSync(join(bin, name), src)
      chmodSync(join(bin, name), 0o755)
    }
    const PATH = `${bin}:${dirname(process.execPath)}:/usr/bin:/bin`
    const { child } = spawnDisposable(t, 'bash', ['-c', command], {
      env: { PATH },
      stdio: 'ignore',
      timeout: 4_000,
    })
    return new Promise(res => child.on('close', code => res(code)))
  }
}

test('a relay frame still served host-side when its shell call settles is counted (outlived shell)', async t => {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-relay-outlive-')))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const counts: Record<string, number> = {}
  let scratch = ''
  const bash = relayBash(t, base, () => scratch)
  let entered!: () => void
  const inFlight = new Promise<void>(res => (entered = res))
  let finishProve!: () => void
  const proveHeld = new Promise<void>(res => (finishProve = res))
  let shellRun: Promise<number | null> | null = null
  const session = {
    shellExec: async (req: { command: string; timeoutMs?: number }) => {
      if (req.command.includes('find /kovo-scratch'))
        return { exitCode: 0, stdout: '', stderr: '', truncated: false as const }
      // The worker shell's deadline fires while the relayed prove is still served host-side.
      shellRun = bash(req.command)
      await inFlight
      return { exitCode: 124, stdout: '', stderr: '', truncated: false as const, timedOut: true }
    },
  }
  const sandbox = createSeamSandbox({
    pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
    bump: (name, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta),
    seedSharedPlane: () => undefined,
    runScratchDir: resolveRunScratchRoot(join(base, 'data'), 'run_relay_outlive_0001', {}),
  })
  t.after(() => sandbox.dispose())
  const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
  scratch = ws.scratchDir
  const unbind = ws.bindBuiltinRelayDispatcher({
    kovoRun: async () => {
      entered()
      await proveHeld
      return { exitCode: 1, text: '{"confirmed":false}' }
    },
    kovoBoard: () => ({ exitCode: 0, text: '' }),
    shell: async () => ({ exitCode: 0, text: '' }),
    counter: () => {},
  })
  const out = await ws.sandbox.execBash({ command: PIPED.replace('| jq .', '| cat') })
  assert.equal(out.exitCode, 124)
  assert.equal(counts['workspace.relay.dispatch_outlived_shell'], 1)
  finishProve()
  assert.equal(await shellRun, 0, 'the relayed frame settles once the host builtin returns')
  assert.equal(counts['workspace.relay.dispatch.relay_builtin'], 1)
  // A shell call that settles after its frames did is never counted.
  await ws.sandbox.execBash({ command: 'true' })
  assert.equal(counts['workspace.relay.dispatch_outlived_shell'], 1)
  unbind()
  await ws.release()
})
