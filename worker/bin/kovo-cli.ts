/**
 * `kovo-cli` — zero-dependency (Node 24, `node:*` only) worker-side CLI for the host verification RPCs.
 *
 * Installed on the immutable rootfs as `/usr/local/bin/kovo-cli` with `kovo-http` / `kovo-prove` / `kovo-board`
 * symlinks (`/tmp` is `noexec`). The mode comes from the invoked name or the first positional (`http|prove|board`).
 *
 * Swarm transport (`SwarmRpcServer`, `src/server/verify/coding-prove/swarm-rpc-server.ts`) — selected when
 * `$KOVO_SWARM_RPC_SOCK` (or `$KOVO_RPC_SOCK` together with `$KOVO_SWARM_RPC_TOKEN`) is set: one bearer-authenticated
 * NDJSON line `{ id, token, method, params }` per call over the Unix socket, one `{ id, ok, result?, error? }` line
 * back. Token from `$KOVO_SWARM_RPC_TOKEN` (or `$KOVO_RPC_TOKEN`); fail closed when absent. Methods: `http`,
 * `prove.list`, `prove.run`, `board.read|post|claim` (`kovo-board` is swarm-only).
 *
 * Legacy transport (`VerifyRpcServer`, `src/server/verify/rpc/verify-rpc.ts`), the same per-session channel the
 * `kovo_verify` SDK uses: *
 * Wire: `POST /rpc` `{ op, args }` over the host-mounted socket `$KOVO_RPC_SOCKET` (default `/kovo-rpc/verify.sock`,
 * `--socket` overrides) with `x-kovo-rpc-token` (`$KOVO_RPC_TOKEN_FILE`), `x-kovo-verify-nonce` and
 * `x-kovo-sdk-version` (both from the host-written `$KOVO_RPC_CONTEXT_FILE`). Ops: `http` (persona-scoped broker
 * exchange) and `prove.<method>` (host-run arms settled by the confirmation kernel). Replies are
 * `{ ok, result?, error? }`. Exit `0` on success, `1` on host rejection or any error. The token is never printed.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { createConnection } from 'node:net'
import { basename, join } from 'node:path'
import { parseArgs, type ParseArgsOptionsConfig } from 'node:util'

type CliMode = 'http' | 'prove' | 'board'

const DEFAULT_SOCKET = '/kovo-rpc/verify.sock'
const DEFAULT_TOKEN_FILE = '/kovo-rpc/token'
const DEFAULT_CONTEXT_FILE = '/kovo-rpc/context.json'
const RPC_TOKEN_HEADER = 'x-kovo-rpc-token'
const RPC_NONCE_HEADER = 'x-kovo-verify-nonce'
const RPC_SDK_HEADER = 'x-kovo-sdk-version'
const DEFAULT_EXAMPLES_DIR = '/opt/kovo-examples'
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024
const MAX_SPEC_BYTES = 256 * 1024
const DEFAULT_TIMEOUT_MS = 120_000
/** `prove.<method>` selector shape; the host dispatcher is the single authority on which methods exist. */
const PROVE_METHOD_RE = /^[a-z][A-Za-z0-9]{0,63}$/
const MODES: readonly CliMode[] = ['http', 'prove', 'board']

const USAGE: Record<CliMode, string> = {
  http:
    'usage: kovo-http --persona <name> [--method GET] (--path </x> | --url <abs url, swarm RPC>) ' +
    "[--header \"K: V\" ...] [--json '{...}'] [--body '...']",
  prove:
    "usage: kovo-prove --op <method> (--spec <file.json> | --json '{...}') | kovo-prove --list | kovo-prove --example <method>\n" +
    '       kovo-prove --oracle <name> --script <file|-> [--mode m] [--target-path /p] [--op-id id] ' +
    "[--hypothesis h] [--args '{...}']  (swarm RPC)",
  board:
    "usage: kovo-board read [--since <id>] [--kind <k>] | kovo-board post --kind <k> --json '{...}' | " +
    'kovo-board claim --key <k>  (swarm RPC)',
}

class CliError extends Error {}

interface Io {
  stdout: (text: string) => void
  stderr: (text: string) => void
  env: NodeJS.ProcessEnv
  stdin: AsyncIterable<Buffer | string>
}

interface RpcTarget {
  socket: string
  tokenFile: string
  contextFile: string
  timeoutMs: number
}

interface SwarmTarget {
  socket: string
  token: string
  timeoutMs: number
}

interface RpcCredentials {
  token: string
  nonce: string
  sdkVersion: string | null
}

function modeFromName(name: string): CliMode | null {
  const stem = basename(name).replace(/\.(?:ts|js|mjs)$/, '')
  const bare = stem.startsWith('kovo-') ? stem.slice(5) : stem
  return (MODES as readonly string[]).includes(bare) ? (bare as CliMode) : null
}

/** Resolve the mode from argv0 or the leading positional(s); returns the remaining args. */
function resolveMode(argv1: string, args: readonly string[]): { mode: CliMode; rest: string[] } {
  const fromArgv0 = modeFromName(argv1)
  if (fromArgv0) return { mode: fromArgv0, rest: [...args] }
  const rest = [...args]
  if (rest[0] === 'kovo-cli') rest.shift()
  const mode = rest[0] ? modeFromName(rest[0]) : null
  if (!mode)
    throw new CliError(`usage: kovo-cli <http|prove|board> ...\n${Object.values(USAGE).join('\n')}`)
  return { mode, rest: rest.slice(1) }
}

/** Token + per-session nonce from the host-written verify RPC mount (fail closed when either is missing). */
function readCredentials(target: RpcTarget): RpcCredentials {
  let token: string
  try {
    token = readFileSync(target.tokenFile, 'utf8').trim()
  } catch {
    throw new CliError('verify RPC token file is unreadable (set KOVO_RPC_TOKEN_FILE).')
  }
  if (!token) throw new CliError('verify RPC token file is empty.')
  let context: { nonce?: unknown; sdkVersion?: unknown }
  try {
    context = JSON.parse(readFileSync(target.contextFile, 'utf8')) as typeof context
  } catch {
    throw new CliError('verify RPC context file is unreadable (set KOVO_RPC_CONTEXT_FILE).')
  }
  if (typeof context.nonce !== 'string' || !context.nonce)
    throw new CliError('verify RPC context has no session nonce.')
  const sdkVersion =
    typeof context.sdkVersion === 'string' && context.sdkVersion ? context.sdkVersion : null
  return { token, nonce: context.nonce, sdkVersion }
}

function callRpc(target: RpcTarget, op: string, args: Record<string, unknown>): Promise<unknown> {
  const creds = readCredentials(target)
  const payload = JSON.stringify({ op, args })
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        socketPath: target.socket,
        path: '/rpc',
        method: 'POST',
        timeout: target.timeoutMs,
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [RPC_TOKEN_HEADER]: creds.token,
          [RPC_NONCE_HEADER]: creds.nonce,
          ...(creds.sdkVersion ? { [RPC_SDK_HEADER]: creds.sdkVersion } : {}),
        },
      },
      res => {
        const chunks: Buffer[] = []
        let size = 0
        res.on('data', (chunk: Buffer) => {
          size += chunk.length
          if (size > MAX_RESPONSE_BYTES) {
            res.destroy(new CliError('verify RPC response exceeded the 8 MiB CLI limit.'))
            return
          }
          chunks.push(chunk)
        })
        res.on('error', reject)
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8')
          let envelope: { ok?: unknown; result?: unknown; error?: unknown }
          try {
            envelope = JSON.parse(raw) as typeof envelope
          } catch {
            reject(
              new CliError(`verify RPC returned malformed JSON (HTTP ${res.statusCode ?? 0}).`),
            )
            return
          }
          if ((res.statusCode ?? 500) >= 400 || envelope.ok !== true) {
            const detail =
              typeof envelope.error === 'string' && envelope.error
                ? envelope.error
                : `HTTP ${res.statusCode ?? 0}`
            reject(new CliError(`verify RPC rejected "${op}": ${detail}`))
            return
          }
          resolve(envelope.result)
        })
      },
    )
    req.on('timeout', () => req.destroy(new CliError(`verify RPC call "${op}" timed out.`)))
    req.on('error', error =>
      reject(
        error instanceof CliError
          ? error
          : new CliError(`verify RPC connection failed: ${error.message}`),
      ),
    )
    req.end(payload)
  })
}

/** Replace every occurrence of the bearer token so no CLI error path can echo it. */
function redactToken(text: string, token: string): string {
  return token ? text.split(token).join('[REDACTED]') : text
}

/** One authenticated NDJSON request/reply over the `SwarmRpcServer` Unix socket. */
function callSwarm(
  target: SwarmTarget,
  method: string,
  params: Record<string, unknown>,
): Promise<unknown> {
  const frame = `${JSON.stringify({ id: 1, token: target.token, method, params })}\n`
  const fail = (message: string): CliError => new CliError(redactToken(message, target.token))
  return new Promise((resolve, reject) => {
    const socket = createConnection(target.socket)
    const chunks: Buffer[] = []
    let size = 0
    let settled = false
    const finish = (error: CliError | null, value?: unknown): void => {
      if (settled) return
      settled = true
      socket.destroy()
      if (error) reject(error)
      else resolve(value)
    }
    socket.setTimeout(target.timeoutMs, () => finish(fail(`swarm RPC call "${method}" timed out.`)))
    socket.on('connect', () => socket.write(frame))
    socket.on('data', (chunk: Buffer) => {
      size += chunk.length
      if (size > MAX_RESPONSE_BYTES) {
        finish(fail('swarm RPC response exceeded the 8 MiB CLI limit.'))
        return
      }
      chunks.push(chunk)
      const raw = Buffer.concat(chunks)
      const nl = raw.indexOf(0x0a)
      if (nl === -1) return
      let envelope: {
        ok?: unknown
        result?: unknown
        error?: { code?: unknown; message?: unknown }
      }
      try {
        envelope = JSON.parse(raw.subarray(0, nl).toString('utf8')) as typeof envelope
      } catch {
        finish(fail('swarm RPC returned a malformed JSON line.'))
        return
      }
      if (envelope.ok !== true) {
        const code = typeof envelope.error?.code === 'string' ? envelope.error.code : 'error'
        const message = typeof envelope.error?.message === 'string' ? envelope.error.message : ''
        finish(fail(`swarm RPC rejected "${method}": ${code}${message ? `: ${message}` : ''}`))
        return
      }
      finish(null, envelope.result)
    })
    socket.on('end', () =>
      finish(fail(`swarm RPC closed the connection before replying to "${method}".`)),
    )
    socket.on('error', error => finish(fail(`swarm RPC connection failed: ${error.message}`)))
  })
}

type ParsedValues = Record<string, string | boolean | Array<string | boolean> | undefined>

function parse(
  rest: string[],
  options: ParseArgsOptionsConfig,
  mode: CliMode,
): { values: ParsedValues; positionals: string[] } {
  try {
    return parseArgs({
      args: rest,
      options: {
        ...options,
        socket: { type: 'string' },
        'timeout-ms': { type: 'string' },
        help: { type: 'boolean' },
      },
      allowPositionals: true,
      strict: true,
    })
  } catch (error) {
    throw new CliError(`${(error as Error).message}\n${USAGE[mode]}`)
  }
}

function rpcTarget(values: Record<string, unknown>, env: NodeJS.ProcessEnv): RpcTarget {
  const timeoutMs = timeoutFrom(values)
  return {
    socket: (values.socket as string | undefined) || env.KOVO_RPC_SOCKET || DEFAULT_SOCKET,
    tokenFile: env.KOVO_RPC_TOKEN_FILE || DEFAULT_TOKEN_FILE,
    contextFile: env.KOVO_RPC_CONTEXT_FILE || DEFAULT_CONTEXT_FILE,
    timeoutMs,
  }
}

function timeoutFrom(values: Record<string, unknown>): number {
  const rawTimeout = values['timeout-ms']
  const timeoutMs =
    typeof rawTimeout === 'string' ? Number.parseInt(rawTimeout, 10) : DEFAULT_TIMEOUT_MS
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0)
    throw new CliError('--timeout-ms must be a positive integer.')
  return timeoutMs
}

/** The swarm transport when its socket is configured (token required, fail closed); `null` => legacy RPC. */
function swarmTarget(values: Record<string, unknown>, env: NodeJS.ProcessEnv): SwarmTarget | null {
  const socket =
    env.KOVO_SWARM_RPC_SOCK || (env.KOVO_SWARM_RPC_TOKEN ? env.KOVO_RPC_SOCK : undefined)
  if (!socket) return null
  const token = (env.KOVO_SWARM_RPC_TOKEN || env.KOVO_RPC_TOKEN || '').trim()
  if (!token) throw new CliError('swarm RPC token is missing (set KOVO_SWARM_RPC_TOKEN).')
  return {
    socket: (values.socket as string | undefined) || socket,
    token,
    timeoutMs: timeoutFrom(values),
  }
}

function requireSwarm(
  values: Record<string, unknown>,
  env: NodeJS.ProcessEnv,
  what: string,
): SwarmTarget {
  const target = swarmTarget(values, env)
  if (!target) throw new CliError(`${what} requires the swarm RPC (set KOVO_SWARM_RPC_SOCK).`)
  return target
}

function parseJsonObject(raw: string, label: string): Record<string, unknown> {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new CliError(`${label} must be valid JSON.`)
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    throw new CliError(`${label} must be a JSON object.`)
  return parsed as Record<string, unknown>
}

function requireString(values: Record<string, unknown>, key: string, mode: CliMode): string {
  const value = values[key]
  if (typeof value !== 'string' || !value.trim())
    throw new CliError(`--${key} is required.\n${USAGE[mode]}`)
  return value
}

function parseHeaders(raw: unknown): Record<string, string> {
  const headers: Record<string, string> = {}
  for (const line of (raw as string[] | undefined) ?? []) {
    const idx = line.indexOf(':')
    if (idx <= 0)
      throw new CliError(`--header must look like "Name: value" (got "${line.slice(0, 64)}").`)
    headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim()
  }
  return headers
}

async function runHttp(rest: string[], io: Io): Promise<unknown> {
  const { values } = parse(
    rest,
    {
      persona: { type: 'string' },
      method: { type: 'string' },
      path: { type: 'string' },
      url: { type: 'string' },
      header: { type: 'string', multiple: true },
      json: { type: 'string' },
      body: { type: 'string' },
    },
    'http',
  )
  if (values.help) return usage('http', io)
  const persona = requireString(values, 'persona', 'http')
  const swarm = swarmTarget(values, io.env)
  if (swarm) return runSwarmHttp(swarm, persona, values)
  if (values.url !== undefined) throw new CliError('--url requires the swarm RPC; use --path.')
  const path = requireString(values, 'path', 'http')
  if (!path.startsWith('/')) throw new CliError('--path must start with "/".')
  if (values.json !== undefined && values.body !== undefined)
    throw new CliError('--json and --body are mutually exclusive.')
  const args: Record<string, unknown> = {
    persona,
    method: typeof values.method === 'string' ? values.method.toUpperCase() : 'GET',
    path,
    headers: parseHeaders(values.header),
  }
  if (typeof values.json === 'string') {
    try {
      args.json = JSON.parse(values.json)
    } catch {
      throw new CliError('--json must be valid JSON.')
    }
  }
  if (typeof values.body === 'string') args.body = values.body
  return callRpc(rpcTarget(values, io.env), 'http', args)
}

/** `http` over the swarm RPC: absolute in-scope `--url`; `--json` is serialized with a JSON content type. */
function runSwarmHttp(swarm: SwarmTarget, persona: string, values: ParsedValues): Promise<unknown> {
  if (values.path !== undefined)
    throw new CliError('the swarm RPC needs an absolute --url (not --path).')
  const url = requireString(values, 'url', 'http')
  if (!/^https?:\/\//i.test(url)) throw new CliError('--url must be an absolute http(s) URL.')
  if (values.json !== undefined && values.body !== undefined)
    throw new CliError('--json and --body are mutually exclusive.')
  const headers = parseHeaders(values.header)
  const params: Record<string, unknown> = {
    persona,
    method: typeof values.method === 'string' ? values.method.toUpperCase() : 'GET',
    url,
    headers,
  }
  if (typeof values.json === 'string') {
    try {
      params.body = JSON.stringify(JSON.parse(values.json))
    } catch {
      throw new CliError('--json must be valid JSON.')
    }
    if (!Object.keys(headers).some(k => k.toLowerCase() === 'content-type'))
      headers['content-type'] = 'application/json'
  }
  if (typeof values.body === 'string') params.body = values.body
  return callSwarm(swarm, 'http', params)
}

function examplesDir(env: NodeJS.ProcessEnv): string {
  return env.KOVO_EXAMPLES || DEFAULT_EXAMPLES_DIR
}

/** Example `prove.<method>` arg specs shipped read-only on the rootfs (`<method>.json`). */
function listExamples(env: NodeJS.ProcessEnv): string[] {
  const dir = examplesDir(env)
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch {
    throw new CliError(`examples directory is unreadable: ${dir}`)
  }
  return names
    .filter(name => name.endsWith('.json'))
    .map(name => name.slice(0, -5))
    .filter(name => PROVE_METHOD_RE.test(name))
    .sort()
}

function readBoundedFile(file: string, label: string): string {
  let size: number
  try {
    size = statSync(file).size
  } catch {
    throw new CliError(`${label} not found: ${file}`)
  }
  if (size > MAX_SPEC_BYTES) throw new CliError(`${label} exceeds ${MAX_SPEC_BYTES} bytes.`)
  return readFileSync(file, 'utf8')
}

async function runProve(rest: string[], io: Io): Promise<unknown> {
  const { values } = parse(
    rest,
    {
      op: { type: 'string' },
      spec: { type: 'string' },
      json: { type: 'string' },
      list: { type: 'boolean' },
      example: { type: 'string' },
      oracle: { type: 'string' },
      script: { type: 'string' },
      mode: { type: 'string' },
      'target-path': { type: 'string' },
      'op-id': { type: 'string' },
      hypothesis: { type: 'string' },
      args: { type: 'string' },
    },
    'prove',
  )
  if (values.help) return usage('prove', io)
  const swarm = swarmTarget(values, io.env)
  if (swarm && values.list) {
    const listed = (await callSwarm(swarm, 'prove.list', {})) as { oracles?: unknown }
    if (!Array.isArray(listed?.oracles))
      throw new CliError('swarm RPC prove.list returned no oracle list.')
    io.stdout(listed.oracles.map(String).join('\n') + '\n')
    return undefined
  }
  if (values.oracle !== undefined || values.script !== undefined) {
    return runSwarmProve(requireSwarm(values, io.env, '--oracle/--script'), values, io)
  }
  if (values.list) {
    io.stdout(listExamples(io.env).join('\n') + '\n')
    return undefined
  }
  if (typeof values.example === 'string') {
    if (!PROVE_METHOD_RE.test(values.example) || !listExamples(io.env).includes(values.example)) {
      throw new CliError(
        `unknown example "${values.example.slice(0, 64)}" (see kovo-prove --list).`,
      )
    }
    io.stdout(readBoundedFile(join(examplesDir(io.env), `${values.example}.json`), 'example'))
    return undefined
  }
  if (swarm)
    throw new CliError(`the swarm RPC proves with --oracle/--script (prove.run).\n${USAGE.prove}`)
  const method = requireString(values, 'op', 'prove')
  if (!PROVE_METHOD_RE.test(method))
    throw new CliError('--op must be a camelCase prove method (e.g. accessBoundary).')
  if ((values.spec === undefined) === (values.json === undefined))
    throw new CliError(`pass exactly one of --spec or --json.\n${USAGE.prove}`)
  const args =
    typeof values.spec === 'string'
      ? parseJsonObject(readBoundedFile(values.spec, 'spec'), '--spec')
      : parseJsonObject(String(values.json), '--json')
  return callRpc(rpcTarget(values, io.env), `prove.${method}`, args)
}

async function readBoundedStdin(io: Io, label: string): Promise<string> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of io.stdin) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk
    size += buf.length
    if (size > MAX_SPEC_BYTES) throw new CliError(`${label} exceeds ${MAX_SPEC_BYTES} bytes.`)
    chunks.push(buf)
  }
  return Buffer.concat(chunks).toString('utf8')
}

/** `prove.run`: the host runs the script twice and the confirmation kernel settles the full outcome. */
async function runSwarmProve(swarm: SwarmTarget, values: ParsedValues, io: Io): Promise<unknown> {
  const oracle = requireString(values, 'oracle', 'prove')
  const scriptArg = requireString(values, 'script', 'prove')
  const script =
    scriptArg === '-' ? await readBoundedStdin(io, 'script') : readBoundedFile(scriptArg, 'script')
  if (!script.trim()) throw new CliError('script is empty.')
  const params: Record<string, unknown> = { oracle, script }
  for (const [flag, key] of [
    ['mode', 'mode'],
    ['target-path', 'targetPath'],
    ['op-id', 'opId'],
    ['hypothesis', 'hypothesis'],
  ] as const) {
    if (typeof values[flag] === 'string') params[key] = values[flag]
  }
  if (typeof values.args === 'string') params.args = parseJsonObject(values.args, '--args')
  return callSwarm(swarm, 'prove.run', params)
}

const BOARD_ACTIONS = ['read', 'post', 'claim'] as const

/** `kovo-board read|post|claim` -> `board.<action>`; the host stamps the authenticated worker as author/owner. */
async function runBoard(rest: string[], io: Io): Promise<unknown> {
  const { values, positionals } = parse(
    rest,
    {
      since: { type: 'string' },
      kind: { type: 'string' },
      json: { type: 'string' },
      key: { type: 'string' },
    },
    'board',
  )
  if (values.help) return usage('board', io)
  const action = positionals[0]
  if (positionals.length !== 1 || !(BOARD_ACTIONS as readonly string[]).includes(action ?? ''))
    throw new CliError(`expected exactly one of read|post|claim.\n${USAGE.board}`)
  const swarm = requireSwarm(values, io.env, 'kovo-board')
  if (action === 'read') {
    const params: Record<string, unknown> = {}
    if (typeof values.since === 'string') params.sinceId = values.since
    if (typeof values.kind === 'string') params.kind = values.kind
    return callSwarm(swarm, 'board.read', params)
  }
  if (action === 'post') {
    const kind = requireString(values, 'kind', 'board')
    const body = parseJsonObject(requireString(values, 'json', 'board'), '--json')
    return callSwarm(swarm, 'board.post', { kind, body })
  }
  return callSwarm(swarm, 'board.claim', { key: requireString(values, 'key', 'board') })
}

function usage(mode: CliMode, io: Io): undefined {
  io.stdout(USAGE[mode] + '\n')
  return undefined
}

const RUNNERS: Record<CliMode, (rest: string[], io: Io) => Promise<unknown>> = {
  http: runHttp,
  prove: runProve,
  board: runBoard,
}

/** CLI entry: returns the process exit code (0 success, 1 rejection/error). */
async function main(argv: readonly string[], io: Io): Promise<number> {
  let label = 'kovo-cli'
  try {
    const { mode, rest } = resolveMode(argv[1] ?? '', argv.slice(2))
    label = `kovo-${mode}`
    const result = await RUNNERS[mode](rest, io)
    if (result !== undefined) io.stdout(JSON.stringify(result, null, 2) + '\n')
    return 0
  } catch (error) {
    let message = error instanceof Error ? error.message : 'failed.'
    for (const secret of [io.env.KOVO_SWARM_RPC_TOKEN, io.env.KOVO_RPC_TOKEN])
      if (secret?.trim()) message = redactToken(message, secret.trim())
    io.stderr(`${label}: ${message}\n`)
    return 1
  }
}

if (import.meta.main) {
  main(process.argv, {
    stdout: text => process.stdout.write(text),
    stderr: text => process.stderr.write(text),
    env: process.env,
    stdin: process.stdin,
  }).then(code => {
    process.exitCode = code
  })
}
