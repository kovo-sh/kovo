/**
 * Worker native shell (`shell_exec` session op) + `kovo-{http,prove,board}` CLI + canonical prove specs.
 *
 * Hermetic: local `node worker/bridge.ts --session` children, and the CLI driven end to end against the REAL host
 * `VerifyRpcServer` (per-session socket + token + nonce context) and the REAL `SwarmRpcServer` (bearer NDJSON socket
 * from `createKovoScanRuntime`), each fronting a loopback target (no Docker / LLM).
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { once } from 'node:events'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { after, before, describe, test } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_TOKEN_NAME } from '../src/server/verify-claims.ts'
import { VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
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
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'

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

    const env = await run({ command: 'env', env: { KOVO_SURFACE: '/surface' } })
    const keys = env.stdout
      .trim()
      .split('\n')
      .map(line => line.slice(0, line.indexOf('=')))
    const allowed = new Set([
      'PATH',
      'HOME',
      'TMPDIR',
      'KOVO_REPO',
      'KOVO_SURFACE',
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
    assert.match(env.stdout, /^KOVO_SURFACE=\/surface$/m)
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

const PERSONA_SECRETS: Record<string, string> = {
  principal_a: 'cli-persona-a-credential-sentinel',
  principal_b: 'cli-persona-b-credential-sentinel',
}

function grantFor(origin: string): Grant {
  const personas = new Map<string, ResolvedPersona>(
    Object.entries(PERSONA_SECRETS).map(([handle, secret]) => [
      handle,
      {
        id: `p-${handle}`,
        handle,
        roleLabel: 'member',
        privilege: 1,
        tenantRef: `org-${handle}`,
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: null,
        secret,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
  return {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas,
  }
}

interface TargetHit {
  method: string
  path: string
  persona: string | null
  body: string
}

describe('kovo-cli (http / prove) against the real host VerifyRpcServer', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shell-cli-'))
  const eofSocket = join(dir, 'eof.sock')
  const runId = `run-shell-cli-${process.pid}`
  const hits: TargetHit[] = []
  let target: Server
  let eofServer: Server
  let rpc: VerifyRpcServer
  let rpcEnv: Record<string, string>

  before(async () => {
    // Loopback target: one shared object readable by any authenticated persona.
    target = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const auth = String(req.headers.authorization ?? '')
        const persona =
          Object.entries(PERSONA_SECRETS).find(([, v]) => auth === `Bearer ${v}`)?.[0] ?? null
        hits.push({
          method: req.method ?? '',
          path: req.url ?? '',
          persona,
          body: Buffer.concat(chunks).toString('utf8'),
        })
        const status = persona ? 200 : 401
        const text = JSON.stringify(persona ? { id: 'obj-1', label: 'stable' } : { error: 'auth' })
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(text)
      })
    })
    target.listen(0, '127.0.0.1')
    await once(target, 'listening')
    const origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
    rpc = new VerifyRpcServer({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: grantFor(origin),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [origin],
    })
    await rpc.start()
    rpcEnv = {
      KOVO_RPC_SOCKET: rpc.socketPath,
      KOVO_RPC_TOKEN_FILE: join(rpc.hostDir, VERIFY_RPC_TOKEN_NAME),
      KOVO_RPC_CONTEXT_FILE: join(rpc.hostDir, VERIFY_RPC_CONTEXT_NAME),
    }
    eofServer = createServer(req => req.socket.destroy())
    await new Promise<void>(resolve => eofServer.listen(eofSocket, resolve))
  })
  after(async () => {
    await rpc.close()
    await new Promise(resolve => target.close(resolve))
    await new Promise(resolve => eofServer.close(resolve))
    await disposeRunScope(runId)
    rmSync(dir, { recursive: true, force: true })
  })

  const cli = (args: string[], env: Record<string, string> = {}) =>
    new Promise<{ code: number; stdout: string; stderr: string }>(resolve => {
      const child = spawn(process.execPath, [CLI, ...args], {
        env: { PATH: process.env.PATH, ...rpcEnv, KOVO_EXAMPLES: EXAMPLES, ...env },
      })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', c => (stdout += c))
      child.stderr.on('data', c => (stderr += c))
      child.on('close', code => {
        for (const secret of [rpc.token, ...Object.values(PERSONA_SECRETS)])
          assert.ok(
            !stdout.includes(secret) && !stderr.includes(secret),
            'RPC token or persona credential leaked to CLI output',
          )
        resolve({ code: code ?? -1, stdout, stderr })
      })
    })

  test('http mode runs a persona-scoped exchange through the host broker', async () => {
    const res = await cli([
      'kovo-http',
      '--persona',
      'principal_a',
      '--method',
      'post',
      '--path',
      '/objects',
      '--header',
      'X-A: 1',
      '--json',
      '{"k":2}',
    ])
    assert.equal(res.code, 0, res.stderr)
    const hit = hits.at(-1)!
    assert.deepEqual(
      { method: hit.method, path: hit.path, persona: hit.persona, body: JSON.parse(hit.body) },
      { method: 'POST', path: '/objects', persona: 'principal_a', body: { k: 2 } },
    )
    const out = JSON.parse(res.stdout) as { exchangeId?: unknown; status?: unknown }
    assert.equal(out.status, 200)
    assert.ok(typeof out.exchangeId === 'string' && rpc.transcript.get(out.exchangeId))

    const viaCli = await cli(['kovo-cli', 'http', '--persona', 'principal_b', '--path', '/y'])
    assert.equal(viaCli.code, 0, viaCli.stderr)
    assert.deepEqual(
      { method: hits.at(-1)!.method, persona: hits.at(-1)!.persona },
      { method: 'GET', persona: 'principal_b' },
    )

    assert.equal((await cli(['http', '--persona', 'p', '--path', '/z', '--json', '{bad'])).code, 1)
    assert.equal((await cli(['http', '--path', '/z'])).code, 1)
    const unknownPersona = await cli(['http', '--persona', 'nobody', '--path', '/z'])
    assert.equal(unknownPersona.code, 1)
    assert.match(unknownPersona.stderr, /verify RPC rejected "http"/)
  })

  test('prove --list / --example are served from the examples dir', async () => {
    const list = await cli(['prove', '--list'])
    assert.equal(list.code, 0)
    assert.deepEqual(list.stdout.trim().split('\n'), PROVE_EXAMPLES)
    const ex = await cli(['prove', '--example', 'accessBoundary'])
    assert.equal(ex.code, 0)
    assert.equal(ex.stdout, readFileSync(join(EXAMPLES, 'accessBoundary.json'), 'utf8'))
    assert.equal((await cli(['prove', '--example', 'nope'])).code, 1)
  })

  test('prove --op forwards the spec to the host prove.<method> kernel dispatch', async () => {
    const before = hits.length
    const spec = join(dir, 'access.json')
    writeFileSync(
      spec,
      readFileSync(join(EXAMPLES, 'accessBoundary.json'), 'utf8').replace('OBJECT_ID', 'obj-1'),
    )
    const res = await cli(['prove', '--op', 'accessBoundary', '--spec', spec])
    assert.equal(res.code, 0, res.stderr)
    const out = JSON.parse(res.stdout) as { claim?: { kind?: unknown }; confirmed?: unknown }
    assert.equal(out.claim?.kind, 'boundary')
    assert.equal(typeof out.confirmed, 'boolean')
    // The host ran both arms with the named personas (control then probe).
    assert.deepEqual(
      hits.slice(before).map(h => [h.method, h.path, h.persona]),
      [
        ['GET', '/api/objects/obj-1', 'principal_a'],
        ['GET', '/api/objects/obj-1', 'principal_b'],
      ],
    )

    const mutBefore = hits.length
    const mutation = await cli([
      'prove',
      '--op',
      'persistedMutation',
      '--json',
      readFileSync(join(EXAMPLES, 'persistedMutation.json'), 'utf8').replaceAll(
        'OBJECT_ID',
        'obj-1',
      ),
    ])
    assert.equal(mutation.code, 0, mutation.stderr)
    // Read (principal_a) -> mutate (principal_b) -> read-back (principal_a), all host-run.
    assert.deepEqual(
      hits.slice(mutBefore).map(h => [h.method, h.persona]),
      [
        ['GET', 'principal_a'],
        ['PATCH', 'principal_b'],
        ['GET', 'principal_a'],
      ],
    )

    const unknownOp = await cli(['prove', '--op', 'notAMethod', '--json', '{}'])
    assert.equal(unknownOp.code, 1)
    assert.match(unknownOp.stderr, /Unsupported verification RPC operation/)
    assert.equal((await cli(['prove', '--op', 'accessBoundary'])).code, 1)
    assert.equal((await cli(['prove', '--op', 'accessBoundary', '--json', '[1]'])).code, 1)
    assert.equal((await cli(['prove', '--op', 'prove.x', '--json', '{}'])).code, 1)
  })

  test('wrong token, stale nonce, socket EOF and missing mount files exit 1', async () => {
    const badToken = join(dir, 'bad-token')
    writeFileSync(badToken, 'nope')
    const args = ['http', '--persona', 'principal_a', '--path', '/x']
    const unauth = await cli(args, { KOVO_RPC_TOKEN_FILE: badToken })
    assert.equal(unauth.code, 1)
    assert.match(unauth.stderr, /Invalid verification RPC capability/)
    const staleCtx = join(dir, 'stale-context.json')
    writeFileSync(staleCtx, JSON.stringify({ nonce: 'f'.repeat(32) }))
    const stale = await cli(args, { KOVO_RPC_CONTEXT_FILE: staleCtx })
    assert.equal(stale.code, 1)
    assert.match(stale.stderr, /Stale verification nonce/)
    const eof = await cli([...args, '--socket', eofSocket])
    assert.equal(eof.code, 1)
    assert.match(eof.stderr, /verify RPC connection failed/)
    assert.equal((await cli([...args, '--socket', join(dir, 'missing.sock')])).code, 1)
    assert.equal((await cli(args, { KOVO_RPC_TOKEN_FILE: join(dir, 'absent') })).code, 1)
    assert.equal((await cli(args, { KOVO_RPC_CONTEXT_FILE: join(dir, 'absent') })).code, 1)
  })
})

// ---------------------------------------------------------------------------
// kovo-cli over the swarm NDJSON RPC (real SwarmRpcServer from createKovoScanRuntime)
// ---------------------------------------------------------------------------

describe('kovo-cli (http / prove / board) against the real host SwarmRpcServer', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-swarm-cli-'))
  const socketPath = join(dir, 'swarm.sock')
  const tokens = {
    'worker-a': 'swarm-worker-token-alpha-0001',
    'worker-b': 'swarm-worker-token-beta-0002',
  }
  const personaHeaders = { owner: 'swarm-owner-session-secret', peer: 'swarm-peer-session-secret' }
  const hits: TargetHit[] = []
  const records = new Map<string, { id: string; owner: string; note: string }>()
  let target: Server
  let origin = ''
  let rt: ReturnType<typeof createKovoScanRuntime>

  before(async () => {
    // Loopback target: owner-scoped records; a cross-persona read is denied (clean twin).
    target = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const session = String(req.headers['x-session'] ?? '')
        const persona = Object.entries(personaHeaders).find(([, v]) => session === v)?.[0] ?? null
        const body = Buffer.concat(chunks).toString('utf8')
        hits.push({ method: req.method ?? '', path: req.url ?? '', persona, body })
        const reply = (status: number, value: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(JSON.stringify(value))
        }
        if (!persona) return reply(401, { error: 'auth' })
        if (req.method === 'POST' && req.url === '/api/records') {
          const id = String(records.size + 1)
          const rec = {
            id,
            owner: persona,
            note: String((JSON.parse(body) as { note?: unknown }).note),
          }
          records.set(id, rec)
          return reply(201, rec)
        }
        const rec = records.get(/^\/api\/records\/(\d+)$/.exec(req.url ?? '')?.[1] ?? '')
        if (req.method === 'GET' && rec)
          return rec.owner === persona ? reply(200, rec) : reply(403, {})
        return reply(200, { ok: true })
      })
    })
    target.listen(0, '127.0.0.1')
    await once(target, 'listening')
    origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
    rt = createKovoScanRuntime({
      target: origin,
      personas: {
        owner: {
          headers: { 'x-session': personaHeaders.owner },
          tenant: 'tenant-a',
          role: 'member',
        },
        peer: { headers: { 'x-session': personaHeaders.peer }, tenant: 'tenant-b', role: 'member' },
      },
      rpcSocketPath: socketPath,
      rpcWorkerTokens: tokens,
    })
    assert.ok(rt.rpcServer)
    await rt.rpcServer.listen()
  })
  after(async () => {
    await rt.rpcServer?.close()
    rt.dispose()
    await new Promise(resolve => target.close(resolve))
    rmSync(dir, { recursive: true, force: true })
  })

  const swarmEnv = (token: string = tokens['worker-a']) => ({
    KOVO_SWARM_RPC_SOCK: socketPath,
    KOVO_SWARM_RPC_TOKEN: token,
  })
  const cli = (args: string[], env: Record<string, string> = swarmEnv(), input?: string) =>
    new Promise<{ code: number; stdout: string; stderr: string }>(resolve => {
      const child = spawn(process.execPath, [CLI, ...args], {
        env: { PATH: process.env.PATH, KOVO_EXAMPLES: EXAMPLES, ...env },
      })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', c => (stdout += c))
      child.stderr.on('data', c => (stderr += c))
      child.stdin.end(input ?? '')
      child.on('close', code => {
        for (const secret of [...Object.values(tokens), ...Object.values(personaHeaders)])
          assert.ok(
            !stdout.includes(secret) && !stderr.includes(secret),
            'swarm bearer token or persona credential leaked to CLI output',
          )
        resolve({ code: code ?? -1, stdout, stderr })
      })
    })

  test('kovo-http sends a persona-scoped exchange through the host broker', async () => {
    const res = await cli([
      'kovo-http',
      '--persona',
      'owner',
      '--method',
      'post',
      '--url',
      `${origin}/objects`,
      '--header',
      'X-A: 1',
      '--json',
      '{"k":2}',
    ])
    assert.equal(res.code, 0, res.stderr)
    const hit = hits.at(-1)!
    assert.deepEqual(
      { method: hit.method, path: hit.path, persona: hit.persona, body: JSON.parse(hit.body) },
      { method: 'POST', path: '/objects', persona: 'owner', body: { k: 2 } },
    )
    const out = JSON.parse(res.stdout) as { status?: unknown; body?: unknown }
    assert.equal(out.status, 200)
    assert.deepEqual(JSON.parse(String(out.body)), { ok: true })

    assert.equal((await cli(['http', '--persona', 'owner', '--path', '/x'])).code, 1)
    assert.equal((await cli(['http', '--persona', 'owner', '--url', '/relative'])).code, 1)
  })

  test('kovo-prove --list returns the live oracle registry and --oracle/--script runs prove.run', async () => {
    const list = await cli(['kovo-prove', '--list'])
    assert.equal(list.code, 0, list.stderr)
    assert.deepEqual(list.stdout.trim().split('\n'), [...rt.kernel.listOracles()])
    assert.ok(list.stdout.includes('cross_tenant_read'))

    const script = `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.http('owner', {
        method: 'POST', url: '/api/records', json: { note: canary }, role: 'victimSetup',
      });
      const rec = created.json();
      await kovo.http('owner', { method: 'GET', url: '/api/records/' + rec.id, role: 'control' });
      await kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id, role: 'probe' });
    `
    const scriptFile = join(dir, 'proof.js')
    writeFileSync(scriptFile, script)
    const before = hits.length
    const fromFile = await cli([
      'prove',
      '--oracle',
      'tenancy_canary',
      '--mode',
      'read',
      '--script',
      scriptFile,
    ])
    assert.equal(fromFile.code, 0, fromFile.stderr)
    const outcome = JSON.parse(fromFile.stdout) as Record<string, unknown>
    // Clean twin (cross-persona read denied) => the kernel never confirms; the full outcome is surfaced.
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.oracle, 'tenancy_canary')
    assert.equal(outcome.round, 1)
    assert.equal(typeof outcome.failedStage, 'string')
    assert.deepEqual(
      hits.slice(before).map(h => [h.method, h.persona]),
      [
        ['POST', 'owner'],
        ['GET', 'owner'],
        ['GET', 'peer'],
        ['GET', null], // host-run anonymous publicness control
      ],
    )

    const fromStdin = await cli(
      ['prove', '--oracle', 'tenancy_canary', '--script', '-'],
      swarmEnv(),
      script,
    )
    assert.equal(fromStdin.code, 0, fromStdin.stderr)
    assert.equal((JSON.parse(fromStdin.stdout) as { confirmed?: unknown }).confirmed, false)

    assert.equal((await cli(['prove', '--oracle', 'tenancy_canary'])).code, 1)
    assert.equal(
      (await cli(['prove', '--oracle', 'tenancy_canary', '--script', '-'], swarmEnv(), ' ')).code,
      1,
    )
    const legacyOp = await cli(['prove', '--op', 'accessBoundary', '--json', '{}'])
    assert.equal(legacyOp.code, 1)
    assert.match(legacyOp.stderr, /--oracle\/--script/)
    const missing = await cli(['prove', '--oracle', '', '--script', scriptFile])
    assert.equal(missing.code, 1)
  })

  test('kovo-board read / post / claim run against the host board with per-worker identity', async () => {
    const posted = await cli([
      'kovo-board',
      'post',
      '--kind',
      'lead',
      '--json',
      '{"route":"/api/records"}',
    ])
    assert.equal(posted.code, 0, posted.stderr)
    const entry = (JSON.parse(posted.stdout) as { entry: { id: string; author: string } }).entry
    assert.equal(entry.author, 'worker-a')

    const read = await cli(['kovo-board', 'read', '--kind', 'lead'], swarmEnv(tokens['worker-b']))
    assert.equal(read.code, 0, read.stderr)
    const entries = (JSON.parse(read.stdout) as { entries: Array<{ id: string; body: unknown }> })
      .entries
    assert.deepEqual(
      entries.map(e => [e.id, e.body]),
      [[entry.id, { route: '/api/records' }]],
    )
    const since = await cli(['kovo-board', 'read', '--since', entry.id])
    assert.deepEqual((JSON.parse(since.stdout) as { entries: unknown[] }).entries, [])

    const first = await cli(['kovo-board', 'claim', '--key', 'op:records'])
    assert.deepEqual(JSON.parse(first.stdout), {
      claimed: true,
      key: 'op:records',
      owner: 'worker-a',
    })
    const second = await cli(
      ['kovo-board', 'claim', '--key', 'op:records'],
      swarmEnv(tokens['worker-b']),
    )
    assert.equal(second.code, 0, second.stderr)
    assert.deepEqual(JSON.parse(second.stdout), {
      claimed: false,
      key: 'op:records',
      owner: 'worker-b',
      existingOwner: 'worker-a',
    })

    assert.equal((await cli(['kovo-board', 'post', '--kind', 'lead', '--json', '[1]'])).code, 1)
    assert.equal((await cli(['kovo-board', 'claim'])).code, 1)
    assert.equal((await cli(['kovo-board', 'erase'])).code, 1)
  })

  test('auth failures, env aliases and legacy fallbacks fail closed without leaking the token', async () => {
    const args = ['board', 'read']
    const wrong = await cli(args, swarmEnv('swarm-wrong-token-value-9999'))
    assert.equal(wrong.code, 1)
    assert.match(wrong.stderr, /swarm RPC rejected "board.read": unauthorized/)
    assert.ok(!wrong.stderr.includes('swarm-wrong-token-value-9999'))

    const noToken = await cli(args, { KOVO_SWARM_RPC_SOCK: socketPath })
    assert.equal(noToken.code, 1)
    assert.match(noToken.stderr, /swarm RPC token is missing/)

    // `KOVO_RPC_SOCK` + `KOVO_SWARM_RPC_TOKEN`, and the `KOVO_RPC_TOKEN` alias, select the swarm transport too.
    const viaRpcSock = await cli(args, {
      KOVO_RPC_SOCK: socketPath,
      KOVO_SWARM_RPC_TOKEN: tokens['worker-a'],
    })
    assert.equal(viaRpcSock.code, 0, viaRpcSock.stderr)
    const viaRpcToken = await cli(args, {
      KOVO_SWARM_RPC_SOCK: socketPath,
      KOVO_RPC_TOKEN: tokens['worker-b'],
    })
    assert.equal(viaRpcToken.code, 0, viaRpcToken.stderr)

    const missingSock = await cli(args, {
      ...swarmEnv(),
      KOVO_SWARM_RPC_SOCK: join(dir, 'absent.sock'),
    })
    assert.equal(missingSock.code, 1)
    assert.match(missingSock.stderr, /swarm RPC connection failed/)

    // Without the swarm socket: board / --oracle are swarm-only; legacy examples still list locally.
    assert.match((await cli(args, {})).stderr, /requires the swarm RPC/)
    assert.equal(
      (await cli(['prove', '--oracle', 'tenancy_canary', '--script', '-'], {}, 'x')).code,
      1,
    )
    const legacyList = await cli(['prove', '--list'], {})
    assert.deepEqual(legacyList.stdout.trim().split('\n'), PROVE_EXAMPLES)
  })
})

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
    assert.match(df, /for mode in http prove board; do ln -sf \/usr\/local\/bin\/kovo-cli/)
    assert.match(df, /chmod 0444 \/opt\/kovo-examples\/\*\.json/)
    assert.match(df, /COPY analyzers\.ts js-ast-api-explorer\.ts bridge\.ts shell-exec\.ts/)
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

describe('KovoScanRuntime.sandbox.execBash -> WorkerSession.shellExec', () => {
  const SPILL: HostShellExecResult = {
    exitCode: 3,
    signal: null,
    timedOut: false,
    durationMs: 12,
    stdout: '',
    stderr: '',
    totalBytes: MAX_SHELL_SPILL_BYTES + 7,
    truncated: true,
    head: 'line-1\n',
    tail: 'tail-marker\n',
    outputPath: '/tmp/kovo-scratch/outputs/turn-1.txt',
    spillTruncated: true,
  }

  test('invokes shellExec (never legacy exec) and preserves every result field', async () => {
    const calls: Array<{ req: HostShellExecRequest; signal: AbortSignal }> = []
    const shellSession = {
      async shellExec(req: HostShellExecRequest, signal: AbortSignal) {
        calls.push({ req, signal })
        return SPILL
      },
      async exec() {
        throw new Error('legacy exec must never back sandbox.execBash')
      },
    }
    const rt = createKovoScanRuntime({ target: 'http://127.0.0.1:9/', shellSession })
    try {
      assert.ok(rt.sandbox, 'sandbox port is bound when a shell session is supplied')
      const res = await rt.sandbox.execBash({
        command: 'printf x',
        cwd: '/repos',
        env: { LANG: 'C.UTF-8' },
        timeoutMs: 5_000,
      })
      assert.equal(calls.length, 1)
      assert.deepEqual(calls[0]?.req, {
        command: 'printf x',
        cwd: '/repos',
        env: { LANG: 'C.UTF-8' },
        timeoutMs: 5_000,
      })
      const { exitCode, head, tail, totalBytes, outputPath, truncated, spillTruncated } = res
      assert.deepEqual(
        { exitCode, head, tail, totalBytes, outputPath, truncated, spillTruncated },
        {
          exitCode: SPILL.exitCode,
          head: SPILL.head,
          tail: SPILL.tail,
          totalBytes: SPILL.totalBytes,
          outputPath: SPILL.outputPath,
          truncated: true,
          spillTruncated: true,
        },
      )
      assert.deepEqual(res, SPILL)
      const counters = rt.counters()
      assert.equal(counters['sandbox.shell_exec.calls'], 1)
      assert.equal(counters['sandbox.shell_exec.spilled'], 1)
      assert.equal(counters['sandbox.shell_exec.spill_truncated'], 1)

      assert.equal(calls[0]?.signal.aborted, false)
      rt.dispose()
      assert.equal(calls[0]?.signal.aborted, true, 'dispose aborts in-flight shell turns')
      await assert.rejects(rt.sandbox.execBash({ command: 'true' }), /disposed/)
      assert.equal(calls.length, 1)
    } finally {
      rt.dispose()
    }
  })

  test('no shell session => no sandbox port; a session without shellExec fails fast', () => {
    const rt = createKovoScanRuntime({ target: 'http://127.0.0.1:9/' })
    try {
      assert.equal(rt.sandbox, undefined)
    } finally {
      rt.dispose()
    }
    assert.throws(
      () => createKovoScanRuntime({ target: 'http://127.0.0.1:9/', shellSession: {} }),
      /shellExec/,
    )
  })
})
