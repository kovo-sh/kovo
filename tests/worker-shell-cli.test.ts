/**
 * Worker native shell (`shell_exec` session op) + `kovo-{http,prove,board}` CLI + canonical examples.
 *
 * Hermetic: local `node worker/bridge.ts --session` children and a temp Unix-socket mock broker only
 * (no Docker / network / LLM).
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
import { createServer, type IncomingMessage, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { after, before, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'

import type { SessionMessage, ShellExecResult } from '../worker/protocol.ts'

const ROOT = join(import.meta.dirname, '..')
const BRIDGE = join(ROOT, 'worker', 'bridge.ts')
const CLI = join(ROOT, 'worker', 'bin', 'kovo-cli.ts')
const EXAMPLES = join(ROOT, 'worker', 'examples')
const ORACLES = [
  'compute_expr',
  'cross_tenant_read',
  'cross_tenant_write',
  'intra_tenant_rbac',
  'oob_custody',
  'query_differential',
]
const SECRET_SENTINEL = 'shell-host-secret-sentinel-value'
const TOKEN = 'shell-broker-token-sentinel'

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
    return res.result as ShellExecResult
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
      'KOVO_BROKER_SOCK',
      'KOVO_BROKER_TOKEN_FILE',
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
    assert.equal(res.spillTruncated, undefined)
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
// kovo-cli against a mock broker on a temp Unix socket
// ---------------------------------------------------------------------------

interface Received {
  op: string
  args: Record<string, unknown>
  auth: string | undefined
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise(resolve => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
  })
}

describe('kovo-cli (http / prove / board)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shell-cli-'))
  const socket = join(dir, 'broker.sock')
  const eofSocket = join(dir, 'eof.sock')
  const tokenFile = join(dir, 'token')
  writeFileSync(tokenFile, `${TOKEN}\n`, { mode: 0o600 })
  const received: Received[] = []
  let server: Server
  let eofServer: Server

  before(async () => {
    server = createServer(async (req, res) => {
      const parsed = JSON.parse(await readBody(req)) as {
        op: string
        args: Record<string, unknown>
      }
      received.push({ ...parsed, auth: req.headers.authorization })
      const reply = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.headers.authorization !== `Bearer ${TOKEN}`)
        return reply(401, { ok: false, error: 'unauthorized' })
      if (parsed.op === 'prove' && parsed.args.oracle === 'cross_tenant_write')
        return reply(200, { ok: false, error: 'oracle rejected' })
      reply(200, { ok: true, result: { op: parsed.op, echo: parsed.args } })
    })
    eofServer = createServer(req => req.socket.destroy())
    await new Promise<void>(resolve => server.listen(socket, resolve))
    await new Promise<void>(resolve => eofServer.listen(eofSocket, resolve))
  })
  after(async () => {
    await new Promise(resolve => server.close(resolve))
    await new Promise(resolve => eofServer.close(resolve))
    rmSync(dir, { recursive: true, force: true })
  })

  const cli = (args: string[], env: Record<string, string> = {}) =>
    new Promise<{ code: number; stdout: string; stderr: string }>(resolve => {
      const child = spawn(process.execPath, [CLI, ...args], {
        env: {
          PATH: process.env.PATH,
          KOVO_BROKER_SOCK: socket,
          KOVO_BROKER_TOKEN_FILE: tokenFile,
          KOVO_EXAMPLES: EXAMPLES,
          ...env,
        },
      })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', c => (stdout += c))
      child.stderr.on('data', c => (stderr += c))
      child.on('close', code => {
        assert.ok(
          !stdout.includes(TOKEN) && !stderr.includes(TOKEN),
          'broker token leaked to CLI output',
        )
        resolve({ code: code ?? -1, stdout, stderr })
      })
    })

  test('http mode sends an authenticated request (argv0-style alias + subcommand)', async () => {
    const res = await cli([
      'kovo-http',
      '--persona',
      'principal_a',
      '--method',
      'post',
      '--path',
      '/x',
      '--header',
      'X-A: 1',
      '--json',
      '{"k":2}',
    ])
    assert.equal(res.code, 0, res.stderr)
    const last = received.at(-1)!
    assert.equal(last.op, 'http')
    assert.equal(last.auth, `Bearer ${TOKEN}`)
    assert.deepEqual(last.args, {
      persona: 'principal_a',
      method: 'POST',
      path: '/x',
      headers: { 'X-A': '1' },
      json: { k: 2 },
    })
    assert.equal(JSON.parse(res.stdout).op, 'http')

    const viaCli = await cli([
      'kovo-cli',
      'http',
      '--persona',
      'principal_b',
      '--path',
      '/y',
      '--body',
      'raw',
    ])
    assert.equal(viaCli.code, 0, viaCli.stderr)
    assert.deepEqual(received.at(-1)!.args, {
      persona: 'principal_b',
      method: 'GET',
      path: '/y',
      headers: {},
      body: 'raw',
    })

    assert.equal((await cli(['http', '--persona', 'p', '--path', '/z', '--json', '{bad'])).code, 1)
    assert.equal((await cli(['http', '--path', '/z'])).code, 1)
  })

  test('prove --list / --example are served from the examples dir', async () => {
    const list = await cli(['prove', '--list'])
    assert.equal(list.code, 0)
    assert.deepEqual(list.stdout.trim().split('\n'), ORACLES)
    const ex = await cli(['prove', '--example', 'oob_custody'])
    assert.equal(ex.code, 0)
    assert.equal(ex.stdout, readFileSync(join(EXAMPLES, 'oob_custody.js'), 'utf8'))
    assert.equal((await cli(['prove', '--example', 'nope'])).code, 1)
  })

  test('prove --script submits the script; broker rejection exits 1', async () => {
    const ok = await cli([
      'prove',
      '--oracle',
      'cross_tenant_read',
      '--script',
      join(EXAMPLES, 'cross_tenant_read.js'),
    ])
    assert.equal(ok.code, 0, ok.stderr)
    const last = received.at(-1)!
    assert.equal(last.op, 'prove')
    assert.equal(last.args.oracle, 'cross_tenant_read')
    assert.equal(last.args.script, readFileSync(join(EXAMPLES, 'cross_tenant_read.js'), 'utf8'))

    const rejected = await cli([
      'prove',
      '--oracle',
      'cross_tenant_write',
      '--script',
      join(EXAMPLES, 'cross_tenant_write.js'),
    ])
    assert.equal(rejected.code, 1)
    assert.match(rejected.stderr, /oracle rejected/)
  })

  test('board read / post / claim', async () => {
    assert.equal((await cli(['board', 'read', '--since', '4'])).code, 0)
    assert.deepEqual(received.at(-1), {
      op: 'board.read',
      args: { since: 4 },
      auth: `Bearer ${TOKEN}`,
    })
    const post = await cli([
      'board',
      'post',
      '--kind',
      'lead',
      '--area',
      'a1',
      '--summary',
      'note',
      '--links',
      'x,y',
      '--links',
      'z',
    ])
    assert.equal(post.code, 0, post.stderr)
    assert.deepEqual(received.at(-1)!.args, {
      kind: 'lead',
      area: 'a1',
      summary: 'note',
      links: ['x', 'y', 'z'],
    })
    assert.equal((await cli(['board', 'claim', '--area', 'a1'])).code, 0)
    assert.deepEqual(received.at(-1)!.args, { area: 'a1' })
    assert.equal((await cli(['board', 'bogus'])).code, 1)
  })

  test('wrong token, socket EOF, and missing socket exit 1 (and --socket overrides env)', async () => {
    const badToken = join(dir, 'bad-token')
    writeFileSync(badToken, 'nope')
    const unauth = await cli(['board', 'read'], { KOVO_BROKER_TOKEN_FILE: badToken })
    assert.equal(unauth.code, 1)
    assert.match(unauth.stderr, /unauthorized/)
    const eof = await cli(['board', 'read', '--socket', eofSocket])
    assert.equal(eof.code, 1)
    assert.match(eof.stderr, /broker connection failed/)
    assert.equal((await cli(['board', 'read', '--socket', join(dir, 'missing.sock')])).code, 1)
    assert.equal(
      (await cli(['board', 'read'], { KOVO_BROKER_TOKEN_FILE: join(dir, 'absent') })).code,
      1,
    )
  })
})

// ---------------------------------------------------------------------------
// Canonical examples contract
// ---------------------------------------------------------------------------

describe('canonical /opt/kovo-examples contract', () => {
  test('exactly the six oracles ship, each concise and using neutral nouns only', async () => {
    const files = readdirSync(EXAMPLES).sort()
    assert.deepEqual(
      files,
      ORACLES.map(o => `${o}.js`),
    )
    for (const oracle of ORACLES) {
      const file = join(EXAMPLES, `${oracle}.js`)
      const src = readFileSync(file, 'utf8')
      assert.ok(src.split('\n').length <= 20, `${oracle} example is too long`)
      // Probe material stays host-rendered behind opaque `kovo.mint(...)` handles: only identifier literals.
      const code = src.replace(/\/\/.*$/gm, '')
      assert.ok(!/[`"]/.test(code), `${oracle} must only use plain identifier string literals`)
      for (const lit of code.matchAll(/'([^']*)'/g))
        assert.match(lit[1]!, /^[A-Za-z0-9_]+$/, `${oracle} literal`)

      const calls: Array<Record<string, unknown>> = []
      let n = 0
      const kovo = {
        mint: async (label: string) => `cap:${label}:${++n}`,
        route: (name: string, params: Record<string, string> = {}) =>
          `/${name}${Object.values(params)
            .map(v => `/${v}`)
            .join('')}`,
        http: async (req: Record<string, unknown>) => (
          calls.push(req),
          { exchangeId: `ex-${calls.length}` }
        ),
        oob: { wait: async () => ({ id: 'oob-1', hit: true }) },
      }
      const mod = (await import(pathToFileURL(file).href)) as {
        default: (k: typeof kovo) => Promise<Record<string, unknown>>
      }
      const out = await mod.default(kovo)
      assert.equal(out.oracle, oracle)
      assert.match(String(out.control_arm), /^ex-\d+$/)
      assert.match(String(out.variant_arm), /^ex-\d+$/)
      assert.notEqual(out.control_arm, out.variant_arm)
      assert.ok(calls.every(c => typeof c.path === 'string' && c.path.startsWith('/')))
      for (const call of calls)
        assert.ok(
          ['principal_a', 'principal_b'].includes(String(call.persona)),
          String(call.persona),
        )
    }
  })

  test('Dockerfile installs CLIs on the rootfs and examples read-only', () => {
    const df = readFileSync(join(ROOT, 'worker', 'Dockerfile'), 'utf8')
    assert.match(df, /ripgrep jq/)
    assert.match(df, /COPY bin\/kovo-cli\.ts \/opt\/kovo-worker\/bin\/kovo-cli\.ts/)
    assert.match(df, /for mode in http prove board; do ln -sf \/usr\/local\/bin\/kovo-cli/)
    assert.match(df, /chmod 0444 \/opt\/kovo-examples\/\*\.js/)
    assert.match(df, /COPY analyzers\.ts js-ast-api-explorer\.ts bridge\.ts shell-exec\.ts/)
    assert.ok(
      !/\/tmp\/[^\s]*kovo-(?:http|prove|board|cli)/.test(df),
      'CLIs must never be staged into /tmp',
    )
    assert.ok(existsSync(CLI) && statSync(CLI).isFile())
    assert.equal(spawnSync(process.execPath, ['--check', CLI]).status, 0)
  })
})
