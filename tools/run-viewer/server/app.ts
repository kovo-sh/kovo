/**
 * The run viewer's web server: the runs list, one run's timeline, chats, steps and working files, and the built pages.
 * Everything but the sign-in form needs a signed-in request, by shared token or by Tailscale account, never both; or, with no
 * sign-in, one for a listed host name; other sites may link to a page, no more. It only reads: no route changes a run or its
 * folder.
 */
import { createHash } from 'node:crypto'
import { lstatSync, readdirSync, readFileSync, unlinkSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { connect } from 'node:net'
import { homedir, hostname } from 'node:os'
import { extname, join, relative, sep } from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { promisify } from 'node:util'
import { brotliCompress, brotliCompressSync, constants, gzip, gzipSync } from 'node:zlib'
import { runTimelineResponse } from '../../../src/server/api/routes/run-timeline.ts'
import { TEXT_WITHHELD } from '../../../src/server/observability/step-record.ts'
import { redact, redactExactValues } from '../../../src/server/redact.ts'
import { assertNever } from '../../../src/shared/run-status.ts'
import type { AgentChat } from '../../../src/actions/run-timeline.ts'
import { findLongText, foldChat, foldStep } from './long-text.ts'
import { runDbOf } from '../collect/run-copy.ts'
import {
  argumentsPreview,
  type RunPage,
  type RunsList,
  type TextState,
  type WholeText,
} from '../shared.ts'
import { builtCommit } from './build-stamp.ts'
import { databaseStamp } from './open-untouched.ts'
import { COMMIT_HEADER, readRelease } from './release.ts'
import { type Caller, callerOf } from './known-vulns-guard.ts'
import {
  KNOWN_VULNS_SECTION,
  KnownVulnsPages,
  type KnownVulnsOptions,
} from './known-vulns-pages.ts'
import { listPage } from './list-page.ts'
import { listRunFiles, readRunFile } from './run-files.ts'
import { type FoundRun, readRecordedFacts, RunIndex } from './run-index.ts'
import { lookAtRun, RunRecords, type TextRule } from './run-records.ts'
import {
  OpenAccessGuard,
  refusalPage,
  signInPage,
  TailscaleSignIn,
  TokenSignIn,
  type ViewerAuth,
  wrongHostPage,
} from './sign-in.ts'

export interface ViewerOptions {
  readonly roots: readonly string[]
  readonly auth: ViewerAuth
  /** The built pages. */
  readonly pagesDir: string
  /** Where private copies may go; never inside a run folder. */
  readonly workRoot: string
  /** Left out: there is no "Known vulnerabilities" page, whatever the folders hold. */
  readonly knownVulns?: KnownVulnsOptions
}

/** How often a live run's folder is looked at for new records. */
const LIVE_POLL_MS = 1_000

/** Read once: the files of a release never change. */
const RELEASE = readRelease(join(import.meta.dirname, '..'))
const OWN_HEADERS = {
  ...(RELEASE && { [COMMIT_HEADER]: RELEASE.commit }),
  'cache-control': 'no-store',
  'content-security-policy':
    "default-src 'self'; img-src 'self' data:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'referrer-policy': 'same-origin',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
}
const CONTENT_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
}

/** Vite names every file in this folder by a hash of its content, so a browser may keep it for good. Nothing else may be kept. */
const HASHED_FILES = '/assets/'
const KEEP_FOREVER = 'public, max-age=31536000, immutable'

type Encoding = 'br' | 'gzip'

const brotliAsync = promisify(brotliCompress)
const gzipAsync = promisify(gzip)
/** For answers made per request: zlib's default, the slowest level, is for the built files, compressed once. */
const FAST_BROTLI = { params: { [constants.BROTLI_PARAM_QUALITY]: 5 } }

/** Text, except the live event stream, which must reach the browser as it is written. */
const isCompressible = (type: string): boolean =>
  /^(text\/(?!event-stream)|application\/json|image\/svg\+xml)/.test(type)

/** Brotli if the browser takes it, else gzip, else null: the bytes as they are. */
function encodingFor(accepted: string): Encoding | null {
  const weights = new Map(
    accepted.split(',').map(item => {
      const [name = '', ...params] = item.split(';').map(part => part.trim().toLowerCase())
      const weight = params.find(param => param.startsWith('q='))
      return [name, weight === undefined ? 1 : Number(weight.slice(2))]
    }),
  )
  const takes = (name: Encoding) => (weights.get(name) ?? weights.get('*') ?? 0) > 0
  return takes('br') ? 'br' : takes('gzip') ? 'gzip' : null
}

const VARY = { vary: 'Accept-Encoding' }

function bodyHeaders(bytes: Uint8Array, encoding: Encoding | null): Record<string, string> {
  return {
    ...(encoding && { 'content-encoding': encoding }),
    'content-length': String(bytes.length),
  }
}

/** Compresses an answer made for this request. A built file already has its length, and passes through. */
async function compressed(answer: Response, encoding: Encoding | null): Promise<Response> {
  const { body, headers, status } = answer
  if (!body || headers.has('content-length')) return answer
  if (!isCompressible(headers.get('content-type') ?? '')) return answer
  const plain = new Uint8Array(await answer.arrayBuffer())
  const used = plain.length === 0 ? null : encoding
  const bytes =
    used === null
      ? plain
      : new Uint8Array(await (used === 'br' ? brotliAsync(plain, FAST_BROTLI) : gzipAsync(plain)))
  const sent = new Headers(headers)
  for (const [name, value] of Object.entries({ ...VARY, ...bodyHeaders(bytes, used) }))
    sent.set(name, value)
  return new Response(bytes, { status, headers: sent })
}

const problem = (status: number, error: string): Response => Response.json({ error }, { status })
const NOT_FOUND = 'Not found.'

/**
 * `value`, or a short "not modified" to a page that names the one it is showing. The page keeps that itself, in memory: the
 * browser may store neither answer.
 */
function unlessKnown(value: unknown, known = ''): Response {
  const body = JSON.stringify(value)
  // Weak, as the same answer may be sent in several encodings.
  const etag = `W/"${createHash('sha256').update(body).digest('base64url')}"`
  if (known.split(',').some(tag => tag.trim() === etag))
    return new Response(null, { status: 304, headers: { etag, ...VARY } })
  return new Response(body, { headers: { 'content-type': 'application/json', etag } })
}

/** `~` for the home folder, as a reader on that machine would type it. */
function folderText(path: string): string {
  const home = homedir()
  return path === home || path.startsWith(home + sep) ? `~${path.slice(home.length)}` : path
}

const textStateOf = (rule: TextRule): TextState =>
  rule.kind === 'withheld' ? rule : { kind: 'shown' }

/** Names Kovo gives its own rows and their kinds; a short login must not break them. */
const OWN_KEYS: ReadonlySet<string> = new Set(['kind', 'id', 'stepId', 'runId'])

/** The saved texts a timeline row carries. */
const ROW_TEXT_KEYS: ReadonlySet<string> = new Set(['message', 'why', 'detail'])

function mapStrings(
  value: unknown,
  change: (text: string, key: string) => string,
  key = '',
): unknown {
  if (typeof value === 'string') return OWN_KEYS.has(key) ? value : change(value, key)
  if (Array.isArray(value)) return value.map(item => mapStrings(item, change, key))
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(
    Object.entries(value).map(([name, item]) => [name, mapStrings(item, change, name)]),
  )
}

/** The timeline reader trusts what Kovo recorded; the viewer takes the run's logins out of that as well. */
function cleanBody(body: unknown, rule: TextRule): unknown {
  switch (rule.kind) {
    case 'cleaned_copy':
      return body
    case 'in_place':
      return mapStrings(body, text => redactExactValues(text, rule.secrets))
    case 'withheld':
      // Names and times stay; a row's saved texts are an error's message, and why a post-loop step or review ended so.
      return mapStrings(body, (text, key) => (ROW_TEXT_KEYS.has(key) ? TEXT_WITHHELD : text))
  }
}

/** The one long text `digest` names, whole, from a clean answer that holds it. */
function wholeText(clean: unknown, digest: string): Response {
  const text = findLongText(clean, digest)
  return text === null
    ? problem(404, 'This text is no longer in the run’s records.')
    : Response.json({ text } satisfies WholeText)
}

interface BuiltFile {
  readonly headers: Readonly<Record<string, string>>
  readonly plain: Buffer
  /** Null: a format that is compressed already. */
  readonly encoded: Readonly<Record<Encoding, Buffer>> | null
}

/** Every built file by its URL path, read and compressed once, so no request path ever names a file on disk. */
function loadPages(dir: string): ReadonlyMap<string, BuiltFile> {
  const files = readdirSync(dir, { recursive: true, withFileTypes: true }).filter(e => e.isFile())
  return new Map(
    files.map(({ parentPath, name }) => {
      const path = join(parentPath, name)
      const urlPath = `/${relative(dir, path).split(sep).join('/')}`
      const type = CONTENT_TYPES[extname(name)] ?? 'application/octet-stream'
      const plain = readFileSync(path)
      const headers = {
        'content-type': type,
        ...(urlPath.startsWith(HASHED_FILES) && { 'cache-control': KEEP_FOREVER }),
      }
      const encoded =
        plain.length > 0 && isCompressible(type)
          ? { br: brotliCompressSync(plain), gzip: gzipSync(plain) }
          : null
      return [urlPath, { headers, plain, encoded }]
    }),
  )
}

function builtFileAnswer({ headers, plain, encoded }: BuiltFile, wanted: Encoding | null) {
  const encoding = encoded && wanted
  const bytes = encoded && wanted ? encoded[wanted] : plain
  return new Response(new Uint8Array(bytes), {
    headers: { ...headers, ...(encoded && VARY), ...bodyHeaders(bytes, encoding) },
  })
}

type SignIn = TokenSignIn | TailscaleSignIn | OpenAccessGuard

function signInFor(auth: ViewerAuth): SignIn {
  switch (auth.kind) {
    case 'token':
      return new TokenSignIn(auth.token)
    case 'tailscale':
      return new TailscaleSignIn(auth)
    case 'none':
      return new OpenAccessGuard(auth.allowedHosts)
    default:
      return assertNever(auth)
  }
}

/** Remove a socket a stopped server left behind. Anything else at that path stays, and the viewer does not start. */
async function clearStaleSocket(path: string): Promise<void> {
  const found = lstatSync(path, { throwIfNoEntry: false })
  if (!found) return
  if (!found.isSocket()) throw new Error(`${path} exists and is not a socket.`)
  const isLive = await new Promise<boolean>(resolve => {
    const probe = connect(path, () => {
      probe.destroy()
      resolve(true)
    }).once('error', () => resolve(false))
  })
  if (isLive) throw new Error(`Another server is listening on ${path}.`)
  unlinkSync(path)
}

/** The parts of a run whose opening is logged; `run` is its own page. */
const LOGGED_SECTIONS: ReadonlySet<string> = new Set([
  'run',
  'timeline',
  'files',
  KNOWN_VULNS_SECTION,
])

export class RunViewer {
  private readonly index: RunIndex
  private readonly signIn: SignIn
  private readonly pages: ReturnType<typeof loadPages>
  private readonly workRoot: string
  private readonly viewerCommit: string | null
  private readonly knownVulns: KnownVulnsPages

  constructor({ roots, auth, pagesDir, workRoot, knownVulns }: ViewerOptions) {
    this.index = new RunIndex(roots, workRoot)
    this.signIn = signInFor(auth)
    this.pages = loadPages(pagesDir)
    this.workRoot = workRoot
    this.viewerCommit = builtCommit(pagesDir)
    this.knownVulns = new KnownVulnsPages(knownVulns, roots)
  }

  /** Token sign-in only: anyone who reaches a network address can write the Tailscale header, or any host name. */
  async listen(port: number, host: string): Promise<Server> {
    if (this.signIn.kind !== 'token')
      throw new Error('A viewer without a token needs a Unix socket.')
    return this.start((server, done) => server.listen(port, host, done))
  }

  /**
   * Tailscale sign-in, or none. The socket is its owner's alone (0600), so no other user of the machine can connect, or claim
   * an account; `tailscale serve` still can, as tailscaled runs as root.
   */
  async listenSocket(socketPath: string): Promise<Server> {
    if (this.signIn.kind === 'token') throw new Error('Token sign-in needs a network address.')
    await clearStaleSocket(socketPath)
    return this.start((server, done) => {
      // Node binds before `listen` returns, so the socket never exists with a wider mode.
      const before = process.umask(0o177)
      try {
        server.listen(socketPath, done)
      } finally {
        process.umask(before)
      }
    })
  }

  private start(listen: (server: Server, done: () => void) => void): Promise<Server> {
    // Without a sign-in the guard refuses a missing Host itself, with a reason, where Node would send a bare 400.
    const requireHostHeader = this.signIn.kind !== 'none'
    const server = createServer(
      { requireHostHeader },
      (request, response) => void this.serve(request, response),
    )
    return new Promise((resolve, reject) => {
      server.once('error', reject)
      listen(server, () => resolve(server))
    })
  }

  private async serve(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const encoding = encodingFor(String(request.headers['accept-encoding'] ?? ''))
    let answer: Response
    try {
      answer = await compressed(await this.answer(request, encoding), encoding)
    } catch (error) {
      // The message may name a folder, so it goes to the person running the viewer only.
      console.error('run viewer:', error)
      answer = problem(500, 'The viewer could not read this.')
    }
    response.writeHead(answer.status, {
      ...OWN_HEADERS,
      ...Object.fromEntries(answer.headers),
    })
    if (!answer.body || request.method === 'HEAD') {
      response.end()
      return
    }
    try {
      await pipeline(Readable.fromWeb(answer.body as never), response)
    } catch {
      response.destroy() // the browser went away
    }
  }

  private async answer(request: IncomingMessage, encoding: Encoding | null): Promise<Response> {
    const { signIn } = this
    const isRead = request.method === 'GET' || request.method === 'HEAD'
    if (signIn.kind === 'none' && !isRead) return problem(405, 'Read only.')
    const url = URL.parse(request.url ?? '/', 'http://viewer.invalid')
    if (url === null) return problem(400, 'Bad request.')
    const { pathname, searchParams } = url
    if (pathname === '/sign-in' && signIn.kind === 'tailscale') return problem(404, NOT_FOUND)
    if (pathname === '/sign-in' && signIn.kind === 'token' && request.method === 'POST') {
      const chunks: Buffer[] = []
      let size = 0
      for await (const chunk of request as AsyncIterable<Buffer>) {
        size += chunk.length
        if (size > signIn.formBytes)
          return signInPage(searchParams.get('next'), 'That token is not right.')
        chunks.push(chunk)
      }
      return signIn.submit(Buffer.concat(chunks).toString('utf8'), searchParams.get('next'))
    }
    if (!isRead) return problem(405, 'Read only.')
    const headers = new Headers()
    for (const name of ['authorization', 'cookie', 'last-event-id']) {
      const value = request.headers[name]
      if (typeof value === 'string') headers.set(name, value)
    }
    const isApi = pathname.startsWith('/api/')
    let user: string | null = null
    if (signIn.kind === 'token') {
      if (!signIn.accepts(headers))
        return isApi ? problem(401, 'Sign in first.') : signInPage(`${pathname}${url.search}`)
    } else {
      const isPage = !isApi && pathname !== '/events' && ['', '.html'].includes(extname(pathname))
      const access = signIn.check(request.rawHeaders, isPage)
      if (access.kind === 'wrong_host') {
        const { reason, address } = access
        return isApi
          ? problem(403, `${reason} Open ${address} instead.`)
          : wrongHostPage(reason, address)
      }
      if (access.kind === 'refused')
        return isApi ? problem(403, access.reason) : refusalPage(access.reason, signIn.hint)
      user = access.user
    }
    if (pathname === '/sign-in' && signIn.kind === 'none') return problem(404, NOT_FOUND)
    if (pathname === '/api/runs') {
      const { viewerCommit } = this
      const list = { ...listPage(this.index.refresh(), searchParams), viewerCommit }
      return unlessKnown(list satisfies RunsList, request.headers['if-none-match'])
    }
    const caller = callerOf(request)
    if (isApi) return this.runAnswer(pathname, searchParams, headers, user, caller)
    const page =
      this.pages.get(pathname) ?? (extname(pathname) ? null : this.pages.get('/index.html'))
    if (!page) return problem(404, NOT_FOUND)
    return builtFileAnswer(page, encoding)
  }

  private async runAnswer(
    path: string,
    query: URLSearchParams,
    headers: Headers,
    /** Null: signed in with the shared token, or not at all, which names nobody. */
    user: string | null,
    caller: Caller,
  ): Promise<Response> {
    let parts: string[]
    try {
      parts = path.split('/').slice(3).map(decodeURIComponent)
    } catch {
      return problem(400, 'Bad request.')
    }
    const [runId = '', section, ...rest] = parts
    if (section === KNOWN_VULNS_SECTION) {
      const refusal = this.knownVulns.refusal(caller)
      if (refusal !== null) return refusal === 'off' ? problem(404, NOT_FOUND) : refusal
    }
    const found = path.startsWith('/api/runs/') ? this.index.find(runId) : null
    if (!found) return problem(404, 'Run not found.')
    const opened = section ?? 'run'
    if (user !== null && LOGGED_SECTIONS.has(opened))
      console.log(JSON.stringify({ event: 'run_open', user, runId, section: opened }))
    if (section === undefined) return Response.json(this.runPage(found, runId, caller))
    if (found.row.state.kind !== 'open' || found.dataDir === null)
      return problem(404, 'This run cannot be opened.')
    if (section === 'events') {
      const since = Number(headers.get('last-event-id') ?? query.get('since') ?? 0)
      return this.eventStream(found.dataDir, runId, Number.isSafeInteger(since) ? since : 0)
    }
    using run = new RunRecords(found.dataDir, runId, this.workRoot)
    if (section === 'files') {
      const file = query.get('path')
      if (file === null) return Response.json(listRunFiles(run, found))
      const content = readRunFile(run, found, file)
      return content ? Response.json(content) : problem(404, 'This run has no such file.')
    }
    if (section === KNOWN_VULNS_SECTION) {
      if (rest.includes('requests') && run.text.kind === 'withheld')
        return problem(403, `Text withheld: ${run.text.reason}.`)
      const answer = this.knownVulns.answer(run, found.row, rest)
      return answer ? Response.json(cleanBody(answer, run.text)) : problem(404, NOT_FOUND)
    }
    const [first, agentId] = rest
    if (section !== 'timeline' || rest.length > (first === 'agents' ? 2 : 1))
      return problem(404, NOT_FOUND)
    if (first !== undefined && run.text.kind === 'withheld')
      return problem(403, `Text withheld: ${run.text.reason}.`)
    const store = () => run.asStore()
    const isChat = first === 'agents' && agentId !== undefined
    const answer =
      first === undefined
        ? runTimelineResponse(store, { kind: 'timeline', runId })
        : isChat
          ? runTimelineResponse(store, {
              ...{ kind: 'agent', runId, agentId },
              ...{ start: query.get('start'), end: query.get('end') },
            })
          : runTimelineResponse(store, { kind: 'step', runId, stepId: first })
    if (!answer.ok) return problem(answer.status, await answer.text())
    // Long texts are cut from here on, so every login must be out of them by now.
    const clean = cleanBody(await answer.json(), run.text)
    if (first === undefined) return Response.json(clean)
    const digest = query.get('text')
    if (digest !== null) return wholeText(clean, digest)
    if (!isChat)
      return Response.json(
        foldStep(clean as object, text => `${path}?${new URLSearchParams({ text })}`),
      )
    /** The one turn that holds the text; a chat's other texts come with any range, so with an empty one too. */
    const hrefOf = (text: string, turn: number | null) => {
      const [start, end] = turn === null ? ['0', '0'] : [String(turn - 1), String(turn)]
      return `${path}?${new URLSearchParams({ start, end, text })}`
    }
    return Response.json(foldChat(clean as AgentChat, hrefOf, argumentsPreview))
  }

  private runPage({ row, dataDir }: FoundRun, runId: string, caller: Caller): RunPage {
    const { state } = row
    if (state.kind === 'older_format')
      return { kind: 'unavailable', reason: 'This run is in an older format.' }
    if (state.kind !== 'open' || dataDir === null) {
      const label = state.kind === 'not_copied' ? 'not copied' : 'damaged'
      return {
        kind: 'unavailable',
        reason: `This run is ${label}${'reason' in state ? `: ${state.reason}` : ''}.`,
      }
    }
    let run: RunRecords
    try {
      run = new RunRecords(dataDir, runId, this.workRoot)
    } catch {
      return { kind: 'unavailable', reason: 'This run is damaged: its database could not be read.' }
    }
    using open = run
    const { text, status } = open
    const secrets = text.kind === 'in_place' ? text.secrets : []
    const goal = text.kind === 'withheld' ? null : open.goal
    return {
      ...{ kind: 'open', runId, app: row.app, status, running: status === 'running' },
      name: goal === null ? `Run ${runId.slice(0, 8)}` : redact(goal, [...secrets]),
      startedAt: row.startedAt,
      // The list never looks into a copy, so a version missing there may still be recorded in it.
      kovoVersion:
        row.kovoVersion ?? readRecordedFacts(dataDir, runId, this.workRoot).kovoVersion,
      folder: { machine: hostname(), path: folderText(dataDir) },
      cursor: open.cursor(),
      text: textStateOf(text),
      hasKnownVulnerabilities: this.knownVulns.hasPageFor(row, caller),
    }
  }

  /**
   * Says when a run recorded something, by event ID. A run that is not going gets at most one message: browsers open only a
   * few connections to one server, so finished runs must not hold any. The page asks again now and then.
   */
  private eventStream(dataDir: string, runId: string, since: number): Response {
    const path = runDbOf(dataDir)
    const look = () => lookAtRun(dataDir, runId, this.workRoot)
    const first = look()
    if (!first.running && first.newest <= since) return new Response(null, { status: 204 })
    const encoder = new TextEncoder()
    let timer: NodeJS.Timeout | undefined
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        let sent = since
        let stamp = ''
        /** Whether to keep watching. */
        const tell = ({ newest, running }: ReturnType<typeof look>): boolean => {
          if (newest > sent) controller.enqueue(encoder.encode(`id: ${newest}\ndata: {}\n\n`))
          sent = Math.max(sent, newest)
          if (!running) controller.close()
          return running
        }
        const watch = () => {
          timer = setTimeout(() => {
            try {
              const now = databaseStamp(path)
              if (now === stamp || tell(look())) {
                stamp = now
                watch()
              }
            } catch (error) {
              controller.error(error) // the browser reconnects, and the page says what is wrong
            }
          }, LIVE_POLL_MS)
        }
        controller.enqueue(encoder.encode(': watching\n\n'))
        if (tell(first)) watch()
      },
      cancel: () => clearTimeout(timer),
    })
    return new Response(body, { headers: { 'content-type': 'text/event-stream' } })
  }
}
