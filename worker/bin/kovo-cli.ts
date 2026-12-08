/**
 * `kovo-cli` — zero-dependency (Node 24, `node:*` only) worker-side CLI for the host verification RPC
 * (`VerifyRpcServer`, `src/server/verify/rpc/verify-rpc.ts`), the same per-session channel the `kovo_verify` SDK uses.
 *
 * Installed on the immutable rootfs as `/usr/local/bin/kovo-cli` with `kovo-http` / `kovo-prove` symlinks
 * (`/tmp` is `noexec`). The mode comes from the invoked name or the first positional (`http | prove`).
 *
 * Wire: `POST /rpc` `{ op, args }` over the host-mounted socket `$KOVO_RPC_SOCKET` (default `/kovo-rpc/verify.sock`,
 * `--socket` overrides) with `x-kovo-rpc-token` (`$KOVO_RPC_TOKEN_FILE`), `x-kovo-verify-nonce` and
 * `x-kovo-sdk-version` (both from the host-written `$KOVO_RPC_CONTEXT_FILE`). Ops: `http` (persona-scoped broker
 * exchange) and `prove.<method>` (host-run arms settled by the confirmation kernel). Replies are
 * `{ ok, result?, error? }`. Exit `0` on success, `1` on host rejection or any error. The token is never printed.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { basename, join } from 'node:path'
import { parseArgs, type ParseArgsOptionsConfig } from 'node:util'

type CliMode = 'http' | 'prove'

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
/** `/opt/kovo-examples/<name>.js` proof-script template stem (`kovo.args`-parameterised, oracle-tagged). */
const SCRIPT_TEMPLATE_RE = /^[a-z][a-z0-9_]{0,63}$/
/** Required `// kovo:<key>=<value>` header lines of every proof-script template. */
const SCRIPT_HEADER_KEYS = ['oracle', 'mode', 'args'] as const
const SCRIPT_HEADER_RE = /^\/\/ kovo:([a-z]+)=(\S.*)$/
const MODES: readonly CliMode[] = ['http', 'prove']

const USAGE: Record<CliMode, string> = {
  http: "usage: kovo-http --persona <name> [--method GET] --path </x> [--header \"K: V\" ...] [--json '{...}'] [--body '...']",
  prove:
    "usage: kovo-prove --op <method> (--spec <file.json> | --json '{...}') | kovo-prove --list | kovo-prove --scripts" +
    ' | kovo-prove --example <method|script>',
}

class CliError extends Error {}

interface Io {
  stdout: (text: string) => void
  stderr: (text: string) => void
  env: NodeJS.ProcessEnv
}

interface RpcTarget {
  socket: string
  tokenFile: string
  contextFile: string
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
    throw new CliError(`usage: kovo-cli <http|prove> ...\n${Object.values(USAGE).join('\n')}`)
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
  const rawTimeout = values['timeout-ms']
  const timeoutMs =
    typeof rawTimeout === 'string' ? Number.parseInt(rawTimeout, 10) : DEFAULT_TIMEOUT_MS
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0)
    throw new CliError('--timeout-ms must be a positive integer.')
  return {
    socket: (values.socket as string | undefined) || env.KOVO_RPC_SOCKET || DEFAULT_SOCKET,
    tokenFile: env.KOVO_RPC_TOKEN_FILE || DEFAULT_TOKEN_FILE,
    contextFile: env.KOVO_RPC_CONTEXT_FILE || DEFAULT_CONTEXT_FILE,
    timeoutMs,
  }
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
      header: { type: 'string', multiple: true },
      json: { type: 'string' },
      body: { type: 'string' },
    },
    'http',
  )
  if (values.help) return usage('http', io)
  const persona = requireString(values, 'persona', 'http')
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

interface ScriptTemplate {
  name: string
  oracle: string
  mode: string
  args: string[]
}

/** Parse a template's `// kovo:oracle|mode|args` header; fail closed when any key is missing or malformed. */
function parseScriptHeader(name: string, source: string): ScriptTemplate {
  const header = new Map<string, string>()
  for (const line of source.split('\n')) {
    const m = SCRIPT_HEADER_RE.exec(line.trimEnd())
    if (m) header.set(m[1]!, m[2]!.trim())
  }
  const missing = SCRIPT_HEADER_KEYS.filter(key => !header.get(key))
  if (missing.length > 0)
    throw new CliError(`script template "${name}" lacks // kovo:${missing.join(', kovo:')} header.`)
  const args = header
    .get('args')!
    .split(',')
    .map(a => a.trim())
  if (args.some(a => !/^[A-Za-z_][A-Za-z0-9_]*$/.test(a)))
    throw new CliError(`script template "${name}" declares a malformed kovo:args list.`)
  return { name, oracle: header.get('oracle')!, mode: header.get('mode')!, args }
}

/** Proof-script templates (`<name>.js`) shipped read-only on the rootfs, with their validated headers. */
function listScriptTemplates(env: NodeJS.ProcessEnv): ScriptTemplate[] {
  const dir = examplesDir(env)
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch {
    throw new CliError(`examples directory is unreadable: ${dir}`)
  }
  return names
    .filter(name => name.endsWith('.js'))
    .map(name => name.slice(0, -3))
    .filter(name => SCRIPT_TEMPLATE_RE.test(name))
    .sort()
    .map(name =>
      parseScriptHeader(name, readBoundedFile(join(dir, `${name}.js`), 'script template')),
    )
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

function parseSpec(raw: string, label: string): Record<string, unknown> {
  let spec: unknown
  try {
    spec = JSON.parse(raw)
  } catch {
    throw new CliError(`${label} must be valid JSON.`)
  }
  if (!spec || typeof spec !== 'object' || Array.isArray(spec))
    throw new CliError(`${label} must be a JSON object of prove arguments.`)
  return spec as Record<string, unknown>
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
      scripts: { type: 'boolean' },
    },
    'prove',
  )
  if (values.help) return usage('prove', io)
  if (values.list) {
    io.stdout(listExamples(io.env).join('\n') + '\n')
    return undefined
  }
  if (values.scripts) {
    const rows = listScriptTemplates(io.env).map(
      t => `${t.name}\toracle=${t.oracle}\tmode=${t.mode}\targs=${t.args.join(',')}`,
    )
    io.stdout(rows.join('\n') + '\n')
    return undefined
  }
  if (typeof values.example === 'string') {
    const name = values.example
    if (PROVE_METHOD_RE.test(name) && listExamples(io.env).includes(name)) {
      io.stdout(readBoundedFile(join(examplesDir(io.env), `${name}.json`), 'example'))
      return undefined
    }
    if (SCRIPT_TEMPLATE_RE.test(name) && listScriptTemplates(io.env).some(t => t.name === name)) {
      io.stdout(readBoundedFile(join(examplesDir(io.env), `${name}.js`), 'script template'))
      return undefined
    }
    throw new CliError(
      `unknown example "${name.slice(0, 64)}" (see kovo-prove --list / --scripts).`,
    )
  }
  const method = requireString(values, 'op', 'prove')
  if (!PROVE_METHOD_RE.test(method))
    throw new CliError('--op must be a camelCase prove method (e.g. accessBoundary).')
  if ((values.spec === undefined) === (values.json === undefined))
    throw new CliError(`pass exactly one of --spec or --json.\n${USAGE.prove}`)
  const args =
    typeof values.spec === 'string'
      ? parseSpec(readBoundedFile(values.spec, 'spec'), '--spec')
      : parseSpec(String(values.json), '--json')
  return callRpc(rpcTarget(values, io.env), `prove.${method}`, args)
}

function usage(mode: CliMode, io: Io): undefined {
  io.stdout(USAGE[mode] + '\n')
  return undefined
}

const RUNNERS: Record<CliMode, (rest: string[], io: Io) => Promise<unknown>> = {
  http: runHttp,
  prove: runProve,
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
    io.stderr(`${label}: ${error instanceof Error ? error.message : 'failed.'}\n`)
    return 1
  }
}

if (import.meta.main) {
  main(process.argv, {
    stdout: text => process.stdout.write(text),
    stderr: text => process.stderr.write(text),
    env: process.env,
  }).then(code => {
    process.exitCode = code
  })
}
