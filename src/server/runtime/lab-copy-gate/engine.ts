/**
 * The container engine's HTTP API over its socket (`layer: runtime`). The gate runs no `docker` program and no shell, so
 * nothing it was told can become part of a command line: every value travels as JSON or as one escaped path segment.
 *
 * Calls that make, pause or remove something take no signal. The engine finishes such a call whether or not anyone still
 * listens, so giving up on it would leave something behind that nobody removes; callers look at their signal in between.
 * The one exception is `commit`, which can take minutes: a gate that is told to stop hangs up on it. The engine then ends
 * it too, and the image of one that does not carries the gate's labels, so the next clean-up finds it.
 */
import { createHash } from 'node:crypto'
import http from 'node:http'
import type { IncomingMessage } from 'node:http'
import { PassThrough, Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { assertNever } from '../../../shared/run-status.ts'
import { err, isErr, mapResult, ok } from '../../core/fx/result.ts'
import type { Err, Result } from '../../core/fx/result.ts'

/** Docker Engine 26, the oldest one Kovo accepts: the first that mounts a folder of a volume. */
const API = '/v1.45'

/** Why the engine did not do what it was asked. `said` may hold text of the lab: for the gate's own log only. */
export type EngineFault =
  | { readonly kind: 'said_no'; readonly said: string }
  /** It has no such thing. */
  | { readonly kind: 'missing'; readonly said: string }
  /** No whole answer came: what it was asked may be done or not. */
  | { readonly kind: 'unanswered'; readonly said: string }

/** A fault for a caller whose own contract is to reject. */
export const engineError = ({ said }: EngineFault): Error => new Error(said)

/** What the engine gave, null when it has no such thing. */
export function ifThere<T>(given: Result<T, EngineFault>): Result<T | null, EngineFault> {
  if (!isErr(given)) return given
  switch (given.error.kind) {
    case 'missing':
      return ok(null)
    case 'said_no':
    case 'unanswered':
      return given
    default:
      return assertNever(given.error)
  }
}

/** The fault of a call that `cause` cut off. Throws when it was the caller who hung up. */
function unanswered(
  asked: string,
  cause: unknown,
  signal: AbortSignal | undefined,
): Err<EngineFault> {
  signal?.throwIfAborted()
  return err({ kind: 'unanswered', said: `${asked}: ${String(cause)}` })
}

type Query = Readonly<Record<string, string>>
interface Call {
  readonly method: 'GET' | 'POST' | 'PUT' | 'DELETE'
  readonly path: readonly string[]
  readonly query?: Query
  readonly json?: unknown
  readonly tar?: Readable
  readonly signal?: AbortSignal
}

/** A command in a container: its words, and what it finds in its environment besides. */
export interface Command {
  readonly cmd: readonly string[]
  readonly env: readonly string[]
}

export interface ExecResult {
  readonly exitCode: number
  readonly stdout: string
  readonly stderr: string
}

export interface TreeCopy {
  /** Of the whole archive: names, owners, modes, times, links and contents. */
  readonly sha256: string
  readonly bytes: number
}

async function bodyOf(stream: Readable): Promise<Buffer> {
  const chunks: Buffer[] = []
  for await (const chunk of stream) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks)
}

/** Takes a piece of a command's output. The next one is read once what it returns has settled. */
export type TakePiece = (piece: Buffer) => void | Promise<void>

/**
 * Splits an exec's one stream into its output and its errors, piece by piece as they come: 8-byte frame headers (stream, 3
 * zero bytes, length), which the stream may cut anywhere. Answers whether the last frame was whole.
 */
async function demultiplexed(
  stream: Readable,
  take: Readonly<Record<'stdout' | 'stderr', TakePiece>>,
): Promise<boolean> {
  let header = Buffer.alloc(0)
  let left = 0
  for await (const chunk of stream)
    for (let rest = chunk as Buffer; rest.length > 0;) {
      const part = rest.subarray(0, left > 0 ? left : 8 - header.length)
      rest = rest.subarray(part.length)
      if (left > 0) {
        left -= part.length
        const taken = take[header[0] === 2 ? 'stderr' : 'stdout'](part)
        if (taken !== undefined) await taken
      } else {
        header = Buffer.concat([header, part])
        if (header.length === 8) left = header.readUInt32BE(4)
      }
      if (header.length === 8 && left === 0) header = Buffer.alloc(0)
    }
  return header.length === 0
}

export class Engine {
  readonly #socketPath: string

  constructor(socketPath: string) {
    this.#socketPath = socketPath
  }

  async #open(call: Call): Promise<Result<IncomingMessage, EngineFault>> {
    const { method, query, json, tar, signal } = call
    const path = `${API}/${call.path.map(encodeURIComponent).join('/')}`
    const search = query === undefined ? '' : `?${new URLSearchParams(query)}`
    const payload = json === undefined ? null : Buffer.from(JSON.stringify(json))
    const headers: http.OutgoingHttpHeaders = {}
    if (payload !== null) {
      headers['content-type'] = 'application/json'
      headers['content-length'] = payload.length
    } else if (tar !== undefined) headers['content-type'] = 'application/x-tar'
    const { promise, resolve, reject } = Promise.withResolvers<IncomingMessage>()
    const request = http.request(
      { socketPath: this.#socketPath, method, path: path + search, headers, signal, agent: false },
      resolve,
    )
    request.on('error', reject)
    if (tar === undefined) request.end(payload ?? undefined)
    else pipeline(tar, request).catch(reject)
    try {
      const response = await promise
      const status = response.statusCode ?? 0
      if (status >= 200 && status < 400) return ok(response)
      const detail = (await bodyOf(response)).toString('utf8').trim()
      const said = `${method} ${path}: ${status} ${detail}`
      return err({ kind: status === 404 ? 'missing' : 'said_no', said })
    } catch (cause) {
      return unanswered(`${method} ${path}`, cause, signal)
    }
  }

  async #call(call: Call): Promise<Result<unknown, EngineFault>> {
    const response = await this.#open(call)
    if (isErr(response)) return response
    try {
      const text = (await bodyOf(response.value)).toString('utf8')
      return ok(text.trim() === '' ? null : (JSON.parse(text) as unknown))
    } catch (cause) {
      return unanswered(`${call.method} ${call.path.join('/')}`, cause, call.signal)
    }
  }

  get(path: readonly string[], query?: Query): Promise<Result<unknown, EngineFault>> {
    return this.#call({ method: 'GET', path, query })
  }

  post(
    path: readonly string[],
    json?: unknown,
    query?: Query,
  ): Promise<Result<unknown, EngineFault>> {
    return this.#call({ method: 'POST', path, query, json })
  }

  /** The files of a container, without its mounts and without pausing it, as the image `repo`. */
  commit(
    container: string,
    repo: string,
    labels: Readonly<Record<string, string>>,
    signal: AbortSignal,
  ): Promise<Result<unknown, EngineFault>> {
    const query = { container, repo, tag: 'latest', pause: '0' }
    return this.#call({ method: 'POST', path: ['commit'], query, json: { Labels: labels }, signal })
  }

  /** Settles once a container does not run, however long that takes. */
  stopped(container: string, signal: AbortSignal): Promise<Result<unknown, EngineFault>> {
    const query = { condition: 'not-running' }
    return this.#call({ method: 'POST', path: ['containers', container, 'wait'], query, signal })
  }

  /** Removes one thing; one that is not there is removed already. */
  async remove(path: readonly string[], query?: Query): Promise<Result<unknown, EngineFault>> {
    return ifThere(await this.#call({ method: 'DELETE', path, query }))
  }

  /** The tar of `path` in a container, running, paused or never started. Its first entry is named after `path`'s end. */
  archive(
    container: string,
    path: string,
    signal: AbortSignal,
  ): Promise<Result<Readable, EngineFault>> {
    const at = ['containers', container, 'archive']
    return this.#open({ method: 'GET', path: at, query: { path }, signal })
  }

  /** A container's own files, without its mounts. */
  rootfs(container: string, signal: AbortSignal): Promise<Result<Readable, EngineFault>> {
    return this.#open({ method: 'GET', path: ['containers', container, 'export'], signal })
  }

  /** Unpacks `tar` into `dir`; `owner` decides who owns what it holds. */
  unpack(
    container: string,
    dir: string,
    tar: Readable,
    owner: 'as_packed' | 'container_user',
    signal: AbortSignal,
  ): Promise<Result<unknown, EngineFault>> {
    const query = { path: dir, ...(owner === 'container_user' ? { copyUIDGID: '1' } : {}) }
    const path = ['containers', container, 'archive']
    return this.#call({ method: 'PUT', path, query, tar, signal })
  }

  /** Copies the file or folder `from.path` into the folder `into.dir`, and says exactly what it read. */
  async copyTree(
    from: { readonly container: string; readonly path: string },
    into: { readonly container: string; readonly dir: string },
    signal: AbortSignal,
  ): Promise<Result<TreeCopy, EngineFault>> {
    const tar = await this.archive(from.container, from.path, signal)
    if (isErr(tar)) return tar
    const { stream, result } = measuring(tar.value)
    return mapResult(
      await this.unpack(into.container, into.dir, stream, 'as_packed', signal),
      result,
    )
  }

  /** Runs `cmd` in a running container and waits for its end. Each piece of its output goes to `take` and is not kept. */
  async run(
    container: string,
    command: Command,
    take: TakePiece,
    signal: AbortSignal,
  ): Promise<Result<Omit<ExecResult, 'stdout'>, EngineFault>> {
    const made = await this.post(['containers', container, 'exec'], {
      ...{ AttachStdout: true, AttachStderr: true, Cmd: command.cmd, Env: command.env },
    })
    if (isErr(made)) return made
    const { Id } = made.value as { readonly Id: string }
    const start = { Detach: false, Tty: false }
    const path = ['exec', Id, 'start']
    const errors: Buffer[] = []
    const stream = await this.#open({ method: 'POST', path, json: start, signal })
    if (isErr(stream)) return stream
    const cut = (cause: unknown) =>
      unanswered(`the output of a command in ${container}`, cause, signal)
    try {
      const keep: TakePiece = piece => void errors.push(piece)
      if (!(await demultiplexed(stream.value, { stdout: take, stderr: keep })))
        return cut('the engine cut the output of a command')
    } catch (cause) {
      // What `take` throws is no fault of the engine, and leaves the stream without an error.
      if (stream.value.errored === null) throw cause
      return cut(cause)
    }
    // This answer names no length, so one that the caller cut off ends like a whole one.
    signal.throwIfAborted()
    const ended = await this.get(['exec', Id, 'json'])
    if (isErr(ended)) return ended
    const { ExitCode } = ended.value as { readonly ExitCode: unknown }
    if (typeof ExitCode !== 'number') throw new Error('the engine names no exit code of a command')
    return ok({ exitCode: ExitCode, stderr: Buffer.concat(errors).toString('utf8') })
  }

  /** {@link run}, with the whole output as text. */
  async exec(
    container: string,
    command: Command,
    signal: AbortSignal,
  ): Promise<Result<ExecResult, EngineFault>> {
    const output: Buffer[] = []
    const ended = await this.run(container, command, piece => void output.push(piece), signal)
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
    return mapResult(ended, end => ({ ...end, stdout: text.decode(Buffer.concat(output)) }))
  }
}

/** `source` passed on unchanged, with the hash and size of all of it once it was read to its end. */
export function measuring(source: Readable): {
  readonly stream: Readable
  readonly result: () => TreeCopy
} {
  const hash = createHash('sha256')
  let bytes = 0
  const stream = new PassThrough()
  let whole = false
  pipeline(
    source,
    async function* (chunks: AsyncIterable<Buffer>) {
      for await (const chunk of chunks) {
        hash.update(chunk)
        bytes += chunk.length
        yield chunk
      }
      whole = true
    },
    stream,
  ).catch((err: unknown) => stream.destroy(err as Error))
  const result = (): TreeCopy => {
    if (!whole) throw new Error('an archive was not read to its end')
    return { sha256: hash.digest('hex'), bytes }
  }
  return { stream, result }
}
