/**
 * The real `spawnSync` of this process, performed by a small helper process. Starting a child copies the parent's page
 * tables: ~5 CPU-ms from a test process that loaded the merge or dispatch scripts (~200 MB) against ~1 ms from a bare
 * Node, and one dispatcher case starts over 100 git children. The same command runs with the same cwd, environment,
 * input and limits, and its status, signal, output and error come back unchanged; a call with an option this helper does
 * not carry (inherited or extra descriptors, a shell, `detached`, ...) stays with the original `spawnSync`.
 *
 * The two processes talk over FIFOs whose far ends each of them alone holds: when either dies the other reads EOF, so a
 * dead helper fails the call and a dead test process ends the helper.
 */
import childProcess, { type SpawnSyncReturns } from 'node:child_process'
import { closeSync, mkdtempSync, openSync, readSync, rmSync, writeSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

interface Request {
  readonly file: string
  readonly args: readonly string[]
  readonly options: Record<string, unknown>
  /** base64 */
  readonly input: string | null
}
interface Reply {
  readonly pid: number
  readonly status: number | null
  readonly signal: NodeJS.Signals | null
  /** base64; null when the child never started. */
  readonly stdout: string | null
  readonly stderr: string | null
  readonly error: (Record<string, unknown> & { readonly message: string }) | null
}

function writeLine(fd: number, value: unknown): void {
  const bytes = Buffer.from(`${JSON.stringify(value)}\n`)
  for (let at = 0; at < bytes.length;) at += writeSync(fd, bytes, at)
}

/** The next JSON line of `fd`; null at EOF. One line is in flight at a time, so nothing follows its newline. */
function readLine(fd: number, chunk: Buffer): unknown {
  const parts: Buffer[] = []
  for (;;) {
    const n = readSync(fd, chunk)
    if (n === 0) return null
    parts.push(Buffer.from(chunk.subarray(0, n)))
    if (chunk[n - 1] === 0x0a) return JSON.parse(Buffer.concat(parts).toString('utf8'))
  }
}
const CHUNK_BYTES = 64 * 1024

const CARRIED = new Set([
  'cwd',
  'env',
  'timeout',
  'killSignal',
  'maxBuffer',
  'encoding',
  'input',
  'stdio',
])
const PIPED = [undefined, 'pipe', 'ignore,pipe,pipe', 'pipe,pipe,pipe']

function carried(options: Record<string, unknown>): boolean {
  const { cwd, input, stdio } = options
  return (
    Object.entries(options).every(([k, v]) => v === undefined || CARRIED.has(k)) &&
    (cwd === undefined || typeof cwd === 'string') &&
    (input === undefined || typeof input === 'string' || Buffer.isBuffer(input)) &&
    PIPED.includes(stdio === undefined ? undefined : String(stdio))
  )
}

/** Routes this process's `spawnSync` calls through the helper until the returned function is called. */
export function spawnFromSmallParent(): () => void {
  const original = childProcess.spawnSync
  const dir = mkdtempSync(join(tmpdir(), 'spawn-small-'))
  const [requests, replies] = [join(dir, 'requests'), join(dir, 'replies')]
  const made = original('mkfifo', [requests, replies], { encoding: 'utf8' })
  if (made.status !== 0) throw new Error(`mkfifo: ${made.stderr}${made.error ?? ''}`)
  // Read-write opens never wait for a peer; the one-way ends opened beside them are the ones kept.
  const both = [openSync(requests, 'r+'), openSync(replies, 'r+')]
  const far = [openSync(requests, 'r'), openSync(replies, 'w')]
  const [to, from] = [openSync(requests, 'w'), openSync(replies, 'r')]
  // Started by a shell that ends at once, so no handle of the helper keeps this event loop alive; EOF is what ends it.
  const start = 'exec 3<&0; "$@" <&3 3<&- &'
  const started = original(
    '/bin/sh',
    ['-c', start, 'sh', process.execPath, fileURLToPath(import.meta.url)],
    {
      stdio: [far[0]!, far[1]!, 'inherit'],
      env: { ...process.env, NODE_OPTIONS: '', NODE_TEST_CONTEXT: '' },
    },
  )
  if (started.status !== 0)
    throw new Error(`the spawn helper did not start: ${started.error ?? ''}`)
  for (const fd of [...both, ...far]) closeSync(fd)
  rmSync(dir, { recursive: true, force: true })
  const chunk = Buffer.alloc(CHUNK_BYTES)

  const routed = (file: string, ...rest: unknown[]): SpawnSyncReturns<string | Buffer> => {
    const args = Array.isArray(rest[0]) ? (rest[0] as string[]) : []
    const options = ((Array.isArray(rest[0]) ? rest[1] : rest[0]) ?? {}) as Record<string, unknown>
    if (!carried(options)) return Reflect.apply(original, childProcess, [file, ...rest])
    const { input, encoding, env, cwd, ...limits } = options
    const request: Request = {
      file,
      args,
      options: { ...limits, cwd: cwd ?? process.cwd(), env: env ?? { ...process.env } },
      input: input === undefined ? null : Buffer.from(input as string | Buffer).toString('base64'),
    }
    writeLine(to, request)
    const reply = readLine(from, chunk) as Reply | null
    if (!reply) throw new Error(`the spawn helper died during: ${file} ${args.join(' ')}`)
    const text = encoding !== undefined && encoding !== null && encoding !== 'buffer'
    const output = (bytes: string | null) => {
      if (bytes === null) return null
      const buffer = Buffer.from(bytes, 'base64')
      return text ? buffer.toString(encoding as BufferEncoding) : buffer
    }
    const [stdout, stderr] = [output(reply.stdout), output(reply.stderr)]
    const { pid, status, signal, error } = reply
    const started = stdout !== null || stderr !== null
    return {
      // A direct call that never started leaves both undefined.
      ...{ pid, status, signal, output: started ? [null, stdout, stderr] : null },
      ...(started ? { stdout, stderr } : { stdout: undefined, stderr: undefined }),
      ...(error ? { error: Object.assign(new Error(error.message), error) } : {}),
    } as SpawnSyncReturns<string | Buffer>
  }
  childProcess.spawnSync = routed as typeof childProcess.spawnSync
  syncBuiltinESMExports()
  let routing = true
  return () => {
    if (!routing) return
    routing = false
    childProcess.spawnSync = original
    syncBuiltinESMExports()
    closeSync(to)
    while (readSync(from, chunk) > 0); // EOF: the helper has exited
    closeSync(from)
  }
}

function serve(): void {
  const chunk = Buffer.alloc(CHUNK_BYTES)
  for (;;) {
    const request = readLine(0, chunk) as Request | null
    if (!request) return
    const { file, args, options, input } = request
    const r = childProcess.spawnSync(file, args, {
      ...options,
      ...(input === null ? {} : { input: Buffer.from(input, 'base64') }),
    })
    const base64 = (bytes: Buffer | null) => bytes?.toString('base64') ?? null
    const error = r.error ? { ...r.error, message: r.error.message } : null
    const { pid, status, signal } = r
    writeLine(1, {
      ...{ pid, status, signal, error },
      ...{ stdout: base64(r.stdout), stderr: base64(r.stderr) },
    } satisfies Reply)
  }
}

if (import.meta.main) serve()
