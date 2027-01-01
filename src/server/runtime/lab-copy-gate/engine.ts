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
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

/** Docker Engine 26, the oldest one Kovo accepts: the first that mounts a folder of a volume. */
const API = '/v1.45'

/** The engine said no. `message` may hold text of the lab: for the gate's own log only. */
export class EngineError extends Error {
  static {
    brandAcrossModuleCopies(this, 'EngineError')
  }

  readonly status: number

  constructor(status: number, call: string, detail: string) {
    super(`${call}: ${status} ${detail}`)
    this.name = 'EngineError'
    this.status = status
  }
}

export const isMissing = (err: unknown): boolean => err instanceof EngineError && err.status === 404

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
 * zero bytes, length), which the stream may cut anywhere.
 */
async function demultiplexed(
  stream: Readable,
  take: Readonly<Record<'stdout' | 'stderr', TakePiece>>,
): Promise<void> {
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
  if (header.length > 0) throw new Error('the engine cut the output of a command')
}

export class Engine {
  readonly #socketPath: string

  constructor(socketPath: string) {
    this.#socketPath = socketPath
  }

  async #open(call: Call): Promise<IncomingMessage> {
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
    const response = await promise
    const status = response.statusCode ?? 0
    if (status >= 200 && status < 400) return response
    const detail = (await bodyOf(response)).toString('utf8').trim()
    throw new EngineError(status, `${method} ${path}`, detail)
  }

  async #call(call: Call): Promise<unknown> {
    const text = (await bodyOf(await this.#open(call))).toString('utf8')
    return text.trim() === '' ? null : (JSON.parse(text) as unknown)
  }

  get(path: readonly string[], query?: Query): Promise<unknown> {
    return this.#call({ method: 'GET', path, query })
  }

  post(path: readonly string[], json?: unknown, query?: Query): Promise<unknown> {
    return this.#call({ method: 'POST', path, query, json })
  }

  /** The files of a container, without its mounts and without pausing it, as the image `repo`. */
  async commit(
    container: string,
    repo: string,
    labels: Readonly<Record<string, string>>,
    signal: AbortSignal,
  ): Promise<void> {
    const query = { container, repo, tag: 'latest', pause: '0' }
    await this.#call({ method: 'POST', path: ['commit'], query, json: { Labels: labels }, signal })
  }

  /**
   * Whether `container` ran out of its memory since the time `since`, in seconds. The engine forgets the mark `OOMKilled` as soon as
   * it starts the container again; the event it sets the mark by stays.
   */
  async ranOutOfMemory(container: string, since: number): Promise<boolean> {
    const filters = JSON.stringify({ type: ['container'], container: [container], event: ['oom'] })
    const query = { since: String(since), until: String(Date.now() / 1000), filters }
    const events = await bodyOf(await this.#open({ method: 'GET', path: ['events'], query }))
    return events.toString('utf8').trim() !== ''
  }

  /** Settles once a container does not run, however long that takes. */
  async stopped(container: string, signal: AbortSignal): Promise<void> {
    const query = { condition: 'not-running' }
    await this.#call({ method: 'POST', path: ['containers', container, 'wait'], query, signal })
  }

  /** Removes one thing; one that is not there is removed already. */
  async remove(path: readonly string[], query?: Query): Promise<void> {
    try {
      await this.#call({ method: 'DELETE', path, query })
    } catch (err) {
      if (!isMissing(err)) throw err
    }
  }

  /** The tar of `path` in a container, running, paused or never started. Its first entry is named after `path`'s end. */
  archive(container: string, path: string, signal: AbortSignal): Promise<Readable> {
    const at = ['containers', container, 'archive']
    return this.#open({ method: 'GET', path: at, query: { path }, signal })
  }

  /** A container's own files, without its mounts. */
  rootfs(container: string, signal: AbortSignal): Promise<Readable> {
    return this.#open({ method: 'GET', path: ['containers', container, 'export'], signal })
  }

  /** Unpacks `tar` into `dir`; `owner` decides who owns what it holds. */
  async unpack(
    container: string,
    dir: string,
    tar: Readable,
    owner: 'as_packed' | 'container_user',
    signal: AbortSignal,
  ): Promise<void> {
    const query = { path: dir, ...(owner === 'container_user' ? { copyUIDGID: '1' } : {}) }
    const path = ['containers', container, 'archive']
    await this.#call({ method: 'PUT', path, query, tar, signal })
  }

  /** Copies the file or folder `from.path` into the folder `into.dir`, and says exactly what it read. */
  async copyTree(
    from: { readonly container: string; readonly path: string },
    into: { readonly container: string; readonly dir: string },
    signal: AbortSignal,
  ): Promise<TreeCopy> {
    const measured = measuring(await this.archive(from.container, from.path, signal))
    await this.unpack(into.container, into.dir, measured.stream, 'as_packed', signal)
    return measured.result()
  }

  /** Runs `cmd` in a running container and waits for its end. Each piece of its output goes to `take` and is not kept. */
  async run(
    container: string,
    command: Command,
    take: TakePiece,
    signal: AbortSignal,
  ): Promise<Omit<ExecResult, 'stdout'>> {
    const { Id } = (await this.post(['containers', container, 'exec'], {
      ...{ AttachStdout: true, AttachStderr: true, Cmd: command.cmd, Env: command.env },
    })) as { readonly Id: string }
    const start = { Detach: false, Tty: false }
    const path = ['exec', Id, 'start']
    const errors: Buffer[] = []
    const stream = await this.#open({ method: 'POST', path, json: start, signal })
    await demultiplexed(stream, { stdout: take, stderr: piece => void errors.push(piece) })
    // This answer names no length, so one that the caller cut off ends like a whole one.
    signal.throwIfAborted()
    const { ExitCode } = (await this.get(['exec', Id, 'json'])) as { readonly ExitCode: unknown }
    if (typeof ExitCode !== 'number') throw new Error('the engine names no exit code of a command')
    return { exitCode: ExitCode, stderr: Buffer.concat(errors).toString('utf8') }
  }

  /** {@link run}, with the whole output as text. */
  async exec(container: string, command: Command, signal: AbortSignal): Promise<ExecResult> {
    const output: Buffer[] = []
    const ended = await this.run(container, command, piece => void output.push(piece), signal)
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
    return { ...ended, stdout: text.decode(Buffer.concat(output)) }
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
