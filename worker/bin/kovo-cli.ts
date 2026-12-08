/**
 * `kovo-cli` — zero-dependency (Node 24, `node:*` only) worker-side CLI for the host broker.
 *
 * Installed on the immutable rootfs as `/usr/local/bin/kovo-cli` with `kovo-http`, `kovo-prove`, `kovo-board`
 * symlinks (`/tmp` is `noexec`). The mode comes from the invoked name or the first positional
 * (`http | prove | board`, `kovo-*` aliases accepted).
 *
 * Wire: JSON-over-HTTP across the Unix socket `$KOVO_BROKER_SOCK` (`--socket` overrides): `POST /rpc` with
 * `{ op, args }` and `authorization: Bearer <token from $KOVO_BROKER_TOKEN_FILE>`; replies are
 * `{ ok, result?, error? }`. Exit `0` on success, `1` on broker rejection or any error. The token is never printed.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { basename, join } from 'node:path'
import { parseArgs, type ParseArgsOptionsConfig } from 'node:util'

type CliMode = 'http' | 'prove' | 'board'

const DEFAULT_SOCKET = '/kovo-broker/broker.sock'
const DEFAULT_TOKEN_FILE = '/kovo-broker/token'
const DEFAULT_EXAMPLES_DIR = '/opt/kovo-examples'
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024
const MAX_SCRIPT_BYTES = 256 * 1024
const DEFAULT_TIMEOUT_MS = 120_000
const ORACLE_RE = /^[a-z][a-z0-9_]{0,63}$/
const MODES: readonly CliMode[] = ['http', 'prove', 'board']

const USAGE: Record<CliMode, string> = {
  http: "usage: kovo-http --persona <name> [--method GET] --path </x> [--header \"K: V\" ...] [--json '{...}'] [--body '...']",
  prove:
    'usage: kovo-prove --oracle <oracle> --script <file.js> | kovo-prove --list | kovo-prove --example <oracle>',
  board:
    'usage: kovo-board read [--since <seq>] | kovo-board post --kind <k> --area <a> --summary "..." [--links ...] | kovo-board claim --area <a>',
}

class CliError extends Error {}

interface Io {
  stdout: (text: string) => void
  stderr: (text: string) => void
  env: NodeJS.ProcessEnv
}

interface BrokerTarget {
  socket: string
  tokenFile: string
  timeoutMs: number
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

function readToken(tokenFile: string): string {
  let token: string
  try {
    token = readFileSync(tokenFile, 'utf8').trim()
  } catch {
    throw new CliError('broker token file is unreadable (set KOVO_BROKER_TOKEN_FILE).')
  }
  if (!token) throw new CliError('broker token file is empty.')
  return token
}

function callBroker(
  target: BrokerTarget,
  op: string,
  args: Record<string, unknown>,
): Promise<unknown> {
  const token = readToken(target.tokenFile)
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
          authorization: `Bearer ${token}`,
        },
      },
      res => {
        const chunks: Buffer[] = []
        let size = 0
        res.on('data', (chunk: Buffer) => {
          size += chunk.length
          if (size > MAX_RESPONSE_BYTES) {
            res.destroy(new CliError('broker response exceeded the 8 MiB CLI limit.'))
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
            reject(new CliError(`broker returned malformed JSON (HTTP ${res.statusCode ?? 0}).`))
            return
          }
          if ((res.statusCode ?? 500) >= 400 || envelope.ok !== true) {
            const detail =
              typeof envelope.error === 'string' && envelope.error
                ? envelope.error
                : `HTTP ${res.statusCode ?? 0}`
            reject(new CliError(`broker rejected "${op}": ${detail}`))
            return
          }
          resolve(envelope.result)
        })
      },
    )
    req.on('timeout', () => req.destroy(new CliError(`broker call "${op}" timed out.`)))
    req.on('error', error =>
      reject(
        error instanceof CliError
          ? error
          : new CliError(`broker connection failed: ${error.message}`),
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

function brokerTarget(values: Record<string, unknown>, env: NodeJS.ProcessEnv): BrokerTarget {
  const rawTimeout = values['timeout-ms']
  const timeoutMs =
    typeof rawTimeout === 'string' ? Number.parseInt(rawTimeout, 10) : DEFAULT_TIMEOUT_MS
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0)
    throw new CliError('--timeout-ms must be a positive integer.')
  return {
    socket: (values.socket as string | undefined) || env.KOVO_BROKER_SOCK || DEFAULT_SOCKET,
    tokenFile: env.KOVO_BROKER_TOKEN_FILE || DEFAULT_TOKEN_FILE,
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
  return callBroker(brokerTarget(values, io.env), 'http', args)
}

function examplesDir(env: NodeJS.ProcessEnv): string {
  return env.KOVO_EXAMPLES || DEFAULT_EXAMPLES_DIR
}

function listExamples(env: NodeJS.ProcessEnv): string[] {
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
    .filter(name => ORACLE_RE.test(name))
    .sort()
}

function readBoundedFile(file: string, label: string): string {
  let size: number
  try {
    size = statSync(file).size
  } catch {
    throw new CliError(`${label} not found: ${file}`)
  }
  if (size > MAX_SCRIPT_BYTES) throw new CliError(`${label} exceeds ${MAX_SCRIPT_BYTES} bytes.`)
  return readFileSync(file, 'utf8')
}

async function runProve(rest: string[], io: Io): Promise<unknown> {
  const { values } = parse(
    rest,
    {
      oracle: { type: 'string' },
      script: { type: 'string' },
      list: { type: 'boolean' },
      example: { type: 'string' },
    },
    'prove',
  )
  if (values.help) return usage('prove', io)
  if (values.list) {
    io.stdout(listExamples(io.env).join('\n') + '\n')
    return undefined
  }
  if (typeof values.example === 'string') {
    if (!ORACLE_RE.test(values.example) || !listExamples(io.env).includes(values.example)) {
      throw new CliError(
        `unknown example oracle "${values.example.slice(0, 64)}" (see kovo-prove --list).`,
      )
    }
    io.stdout(readBoundedFile(join(examplesDir(io.env), `${values.example}.js`), 'example'))
    return undefined
  }
  const oracle = requireString(values, 'oracle', 'prove')
  if (!ORACLE_RE.test(oracle)) throw new CliError('--oracle must be a snake_case oracle id.')
  const scriptPath = requireString(values, 'script', 'prove')
  const script = readBoundedFile(scriptPath, 'script')
  return callBroker(brokerTarget(values, io.env), 'prove', {
    oracle,
    script,
    scriptName: basename(scriptPath),
  })
}

async function runBoard(rest: string[], io: Io): Promise<unknown> {
  const { values, positionals } = parse(
    rest,
    {
      since: { type: 'string' },
      kind: { type: 'string' },
      area: { type: 'string' },
      summary: { type: 'string' },
      links: { type: 'string', multiple: true },
    },
    'board',
  )
  if (values.help) return usage('board', io)
  const action = positionals[0]
  const target = () => brokerTarget(values, io.env)
  if (action === 'read') {
    const args: Record<string, unknown> = {}
    if (typeof values.since === 'string') {
      const since = Number.parseInt(values.since, 10)
      if (!Number.isInteger(since) || since < 0)
        throw new CliError('--since must be a non-negative integer.')
      args.since = since
    }
    return callBroker(target(), 'board.read', args)
  }
  if (action === 'post') {
    const links = ((values.links as string[] | undefined) ?? [])
      .flatMap(v => v.split(','))
      .map(v => v.trim())
      .filter(Boolean)
    return callBroker(target(), 'board.post', {
      kind: requireString(values, 'kind', 'board'),
      area: requireString(values, 'area', 'board'),
      summary: requireString(values, 'summary', 'board'),
      ...(links.length ? { links } : {}),
    })
  }
  if (action === 'claim')
    return callBroker(target(), 'board.claim', { area: requireString(values, 'area', 'board') })
  throw new CliError(USAGE.board)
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
