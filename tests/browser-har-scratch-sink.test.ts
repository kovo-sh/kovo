/**
 * Lossless WireTap HAR -> `/kovo-scratch/browser/<visitId>.jsonl` (`har-scratch-sink.ts`), wired end to end:
 * a script's captured live page, or an isolated visit / session -> grant binder (`scoped-browser-grant.ts`) -> the real WireTap
 * (`interceptBrowserRequest`) -> JSONL on disk. Pins the 1:1 frame/line contract (4xx/5xx + request bodies
 * included), strict credential scrubbing, DOM snapshots on scratch, and the Operation IR read-only browser policy.
 * Every WireTap hop rides a real `RequestBroker` over a stub outer-edge wire transport serving the `WIRE` table.
 */
import assert from 'node:assert/strict'
import {
  closeSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  statSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { describe, test } from 'node:test'
import {
  HAR_SCRATCH_FRAMES_COUNTER,
  harScratchRecord,
  openBrowserScratchVisit,
  wireRequestTemplate,
  WIRE_INDEX_FILE,
  type HarScratchRecord,
} from '../src/server/boundary/browser/har-scratch-sink.ts'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  classifyBrowserHttpRequest,
  isFrameworkRpcPost,
  isReadOnlyProtocolPost,
  wireTapDeps,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { wireFrameOperationOf } from '../src/server/boundary/browser/wire-frame-operation.ts'
import {
  interceptBrowserRequest,
  type WireTapCapturedFrame,
  type WireTapContext,
  type WireTapRoute,
  type WireTapSite,
  HOP_LEASE_ONLY,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../src/server/boundary/transport/request-admission.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { redact, redactExactValues } from '../src/server/redact.ts'
import { scopedBrowserHref } from '../src/server/verify/coding-prove/prove-browser.ts'
import { openPageBundleArchive } from '../src/server/verify/coding-prove/prove-shared-plane.ts'
import { drivenLivePage, visitLivePage } from './helpers/captured-live-page.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

const APP = 'https://app.example'
/** Persona credential needle: echoed by the app in bodies, headers and the DOM; must never reach disk. */
const NEEDLE = 'kovo-persona-needle-7f3a9c'
const secrets = [{ value: NEEDLE, placeholder: '[redacted:persona]' }]

interface WireCase {
  readonly method: string
  readonly path: string
  readonly body?: string
  readonly status: number
  readonly mediaType: string
  readonly respBody: string
}

const WIRE: readonly WireCase[] = [
  {
    method: 'GET',
    path: '/api/me',
    status: 200,
    mediaType: 'application/json',
    respBody: `{"token":"${NEEDLE}"}`,
  },
  {
    method: 'POST',
    path: '/api/items',
    body: `{"name":"draft","secret":"${NEEDLE}"}`,
    status: 403,
    mediaType: 'application/json',
    respBody: '{"error":"forbidden"}',
  },
  {
    method: 'GET',
    path: '/api/boom',
    status: 500,
    mediaType: 'text/plain',
    respBody: 'internal error',
  },
  {
    method: 'POST',
    path: '/rpc',
    body: '{"jsonrpc":"2.0","id":1,"method":"users.list","params":{}}',
    status: 200,
    mediaType: 'application/json',
    respBody: '{"jsonrpc":"2.0","id":1,"result":[]}',
  },
]

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/** Real `RequestBroker` over a stub outer-edge wire transport serving `WIRE`; every reply echoes the needle. */
function wireBroker(cases = WIRE): RequestBroker {
  const transport = async (
    url: URL,
    _addr: PublicAddress,
    _signal: AbortSignal,
    options?: { method?: string },
  ): Promise<RawHttpResponse> => {
    const method = options?.method ?? 'GET'
    const hit = cases.find(w => w.method === method && w.path === `${url.pathname}${url.search}`)
    assert.ok(hit, `unexpected ${method} ${url.pathname}${url.search}`)
    return {
      status: hit.status,
      headers: {
        'content-type': hit.mediaType,
        'set-cookie': [`sid=${NEEDLE}; HttpOnly`],
        'x-request-id': `rid-${NEEDLE}`,
      },
      body: hit.respBody,
      bodyBytes: Buffer.byteLength(hit.respBody),
    }
  }
  return new RequestBroker({ resolve: async () => [publicAddr], transport })
}

const OWNER: ResolvedPersona = {
  id: 'p-owner',
  handle: 'owner',
  roleLabel: 'owner',
  tenantRef: null,
  originAllowlist: [APP],
  authKind: 'bearer',
  headerName: null,
  secret: 'tok_owner_har_scratch_persona_secret',
  canaryMarkers: [],
}

/** Operator-approved Tier-3 grant: the page's POSTs are the approved state changes the HAR must record. */
const grant: Grant = {
  origin: APP,
  tier: 3,
  maxRpsPerOrigin: 1000,
  canRead: (origin: string) => origin === APP,
  isStateChangeApproved: () => STATE_CHANGE_APPROVED,
  audit: () => undefined,
  personas: new Map([[OWNER.handle, OWNER]]),
  secrets,
}

const noopContext: WireTapContext = {
  route: async () => undefined,
}

function route(w: Pick<WireCase, 'method' | 'path' | 'body'>): WireTapRoute {
  return {
    request: () => ({
      url: () => `${APP}${w.path}`,
      method: () => w.method,
      headers: () => ({ 'content-type': 'application/json', authorization: `Bearer ${NEEDLE}` }),
      postData: () => w.body ?? null,
      resourceType: () => 'fetch',
      isNavigationRequest: () => false,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => undefined,
    fulfill: async () => undefined,
  }
}

/** Drive every wire case through the REAL WireTap; `wireSecrets` empty simulates a WireTap-layer scrub miss. */
async function driveWire(
  onCapturedFrame: (f: WireTapCapturedFrame) => void,
  wireSecrets = secrets,
  cases = WIRE,
) {
  const site: WireTapSite = {
    broker: wireBroker(cases),
    grant,
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: 'owner',
    brokerScope: {},
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [...wireSecrets],
    timeoutMs: 2_000,
    signal: AbortSignal.timeout(2_000),
    xhrBodyBudget: { chars: 0 },
    frameBudget: { chars: 0 },
    onCapturedFrame,
    onDenied: () => undefined,
    onRecord: () => undefined,
  }
  for (const w of cases) await interceptBrowserRequest(route(w), noopContext, wireTapDeps, site)
}

function readJsonl(path: string): HarScratchRecord[] {
  const text = readFileSync(path, 'utf8')
  assert.ok(text.endsWith('\n'))
  return text
    .trimEnd()
    .split('\n')
    .map(line => JSON.parse(line) as HarScratchRecord)
}

describe('har-scratch-sink: lossless redacted JSONL', () => {
  test('one JSONL record per captured frame (4xx/5xx + request bodies), credential needles scrubbed', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-har-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const counters: string[] = []
    const sink = openBrowserScratchVisit(
      {
        dir: join(root, 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
      },
      { scrub: text => redactExactValues(text, secrets), onCounter: name => counters.push(name) },
    )
    const captured: WireTapCapturedFrame[] = []
    // Empty WireTap secrets: the sink's own scrub + header-name redaction must still hold.
    await driveWire(frame => {
      captured.push(frame)
      sink.onFrame(frame)
    }, [])
    const summary = sink.close([])
    assert.equal(summary.path, `/kovo-scratch/browser/${sink.visitId}.jsonl`)
    assert.equal(summary.frames, WIRE.length)
    assert.equal(captured.length, WIRE.length)
    assert.equal(counters.filter(c => c === HAR_SCRATCH_FRAMES_COUNTER).length, WIRE.length)

    const file = join(root, 'browser', basename(summary.path))
    const raw = readFileSync(file, 'utf8')
    assert.equal(raw.includes(NEEDLE), false, 'persona needle never reaches disk')
    const records = readJsonl(file)
    assert.equal(records.length, captured.length, '1:1 frames -> lines')
    assert.deepEqual(
      records.map(r => [r.method, new URL(r.url).pathname, r.status]),
      WIRE.map(w => [w.method, w.path, w.status]),
    )
    const denied = records.find(r => r.status === 403)!
    assert.match(denied.requestBody ?? '', /^\{"name":"draft","secret":"\[redacted[^"]*\]"\}$/)
    assert.equal(denied.responseBody, '{"error":"forbidden"}')
    assert.equal(records.find(r => r.status === 500)!.responseBody, 'internal error')
    for (const r of records) {
      assert.equal(r.responseHeaders['set-cookie'], '[redacted]')
      assert.equal(r.responseHeaders['x-request-id'], 'rid-[redacted:persona]')
      assert.equal(
        r.requestHeaders.authorization,
        undefined,
        'credential request headers never forwarded',
      )
      assert.ok(!Number.isNaN(Date.parse(r.ts)))
    }
    assert.equal(records.find(r => r.status === 200 && r.method === 'POST')!.frameworkRpc, true)
  })
})

describe('har-scratch-sink: one header redaction loop', () => {
  test('template headers equal redact() over the HAR record headers; credential names stay [redacted]', () => {
    const scrub = (text: string) => redactExactValues(text, secrets)
    const frame: WireTapCapturedFrame = {
      ...wireFrameOperationOf({
        origin: APP,
        method: 'POST',
        url: `${APP}/api/items`,
        headers: new Map([['content-type', 'application/json']]),
        body: '{"name":"draft"}',
      }),
      method: 'POST',
      url: `${APP}/api/items`,
      origin: APP,
      resourceType: 'fetch',
      persona: 'owner',
      requestHeaders: new Map([
        ['Content-Type', 'application/json'],
        ['Authorization', `Bearer ${NEEDLE}`],
        ['Cookie', `sid=${NEEDLE}`],
        ['X-Team-Id', '42'],
        ['X-Trace', `t-${NEEDLE}`],
        ['X-Smuggled', 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXZhbHVl'],
      ]),
      requestBody: '{"name":"draft"}',
      requestBodyTruncated: false,
      status: 200,
      mediaType: 'application/json',
      responseHeaders: new Map(),
      responseBody: null,
      responseBodyTruncated: false,
      frameworkRpc: false,
      capturedAt: new Date(0).toISOString(),
    }
    const record = harScratchRecord(frame, scrub).requestHeaders
    const template = wireRequestTemplate(frame, scrub).requestHeaders
    assert.deepEqual(Object.keys(template), Object.keys(record), 'same lower-cased header names')
    for (const [name, value] of Object.entries(record)) {
      if (value === '[redacted]') assert.equal(template[name], '[redacted]', name)
      else assert.equal(template[name], redact(value), name)
    }
    assert.equal(record.authorization, '[redacted]')
    assert.equal(record.cookie, '[redacted]')
    assert.equal(template['x-team-id'], '42', 'tenant selectors survive')
    assert.equal(template['x-trace'], 't-[redacted:persona]')
    assert.equal(JSON.stringify(template).includes(NEEDLE), false)
  })
})

describe('har-scratch-sink: the operation is decoded before the body clip', () => {
  const gqlCase = (body: unknown): WireCase => ({
    ...{ method: 'POST', path: '/graphql', status: 200, mediaType: 'application/json' },
    ...{ body: JSON.stringify(body), respBody: '{"data":{"renameItem":null}}' },
  })
  const templateOf = async (wire: WireCase) => {
    const frames: WireTapCapturedFrame[] = []
    await driveWire(f => frames.push(f), secrets, [wire])
    assert.equal(frames.length, 1)
    return wireRequestTemplate(frames[0]!, text => redactExactValues(text, secrets))
  }
  const pad = (chars: number) => 'x'.repeat(chars)
  const KEY = 'POST /graphql#gql:mutation:archiveItem,renameItem'
  /** Comments pad the document itself; the second root field sits behind every clip. */
  const mutation = (chars: number) => `mutation Edit($id: ID!) {
    first: renameItem(id: $id, note: "} ) {") { item { id } }
    # ${pad(chars)}
    ...Rest
  }
  fragment Rest on Mutation { ... on Mutation { archiveItem(id: $id) { item { id } } } }`

  for (const [name, body] of [
    ['past the frame clip', { query: mutation(20_000), variables: { id: '1' } }],
    ["past the parser's bound", { query: mutation(70_000), variables: { id: '1' } }],
    [
      "past the codec's body bound",
      { variables: { id: '1', file: pad(300_000) }, query: mutation(10) },
    ],
  ] as const)
    test(`TP: a mutation ${name} keeps its operation`, async () => {
      const template = await templateOf(gqlCase(body))
      assert.deepEqual([template.operationKey, template.transport], [KEY, 'graphql'])
      assert.equal(template.requestBody?.truncated, true)
      assert.match(template.requestBody?.shape ?? '', /"id":string/)
    })

  test('clean twin: a long REST body, a filter object or a broken document names no operation', async () => {
    const rest = await templateOf({ ...gqlCase({ query: pad(300_000) }), path: '/search' })
    assert.equal(rest.operationKey, 'POST /search#oversized_body')
    const keyOf = async (query: string) => (await templateOf(gqlCase({ query }))).operationKey
    assert.equal(await keyOf(`{status:{eq:"${pad(70_000)}"}}`), 'POST /graphql#gql:truncated')
    assert.equal(
      await keyOf(`mutation { renameItem(note: "${pad(70_000)}`),
      'POST /graphql#gql:truncated',
    )
  })

  test("clean twin: the kernel's codec stays opaque on the very bodies the frame names", () => {
    const decode = (body: unknown) =>
      decodeProtocolRequest({
        ...{ origin: APP, method: 'POST', path: '/graphql', body: JSON.stringify(body) },
        headers: { 'content-type': 'application/json' },
      })
    const long = decode({ query: mutation(70_000) })
    assert.deepEqual(long.fidelity, { kind: 'opaque', reason: 'graphql_truncated' })
    assert.equal(long.isReadOperation, false)
    const oversized = decode({ query: mutation(300_000) })
    assert.deepEqual(oversized.fidelity, { kind: 'opaque', reason: 'oversized_body' })
  })
})

/** Open fds of this process whose target path is `path` (Linux `/proc/self/fd`). */
function fdsOf(path: string): number[] {
  const out: number[] = []
  for (const entry of readdirSync('/proc/self/fd')) {
    try {
      if (readlinkSync(`/proc/self/fd/${entry}`) === path) out.push(Number(entry))
    } catch (err) {
      // The readdir handle itself (and any fd closed mid-scan) vanishes before readlink.
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    }
  }
  return out
}

describe('har-scratch-sink: exception-safe descriptor close', () => {
  const procFd = existsSync('/proc/self/fd')
  function openVisit(root: string) {
    const visit = openBrowserScratchVisit(
      {
        dir: join(root, 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
      },
      { scrub: text => text },
    )
    const visitFile = join(root, 'browser', `${visit.visitId}.jsonl`)
    const indexFile = join(root, 'shared', WIRE_INDEX_FILE)
    return { visit, visitFile, indexFile }
  }

  test(
    'a throwing visit-fd close never leaks the wire-index fd; the write failure wins with the close error as cause',
    {
      skip: !procFd,
    },
    async t => {
      const root = mkdtempSync(join(tmpdir(), 'kovo-har-fd-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const frames: WireTapCapturedFrame[] = []
      await driveWire(frame => frames.push(frame))
      const { visit, visitFile, indexFile } = openVisit(root)
      // Synchronous from here: no other open can recycle the fd number between the injected close and the sink's.
      const [visitFd] = fdsOf(visitFile)
      assert.ok(visitFd !== undefined)
      assert.equal(fdsOf(indexFile).length, 1)
      closeSync(visitFd) // inject: the sink's write AND its own closeSync(fd) now fail with EBADF
      visit.onFrame(frames[0]!)
      let thrown: unknown
      try {
        visit.close([])
      } catch (err) {
        thrown = err
      }
      assert.ok(thrown instanceof Error)
      assert.equal(
        (thrown as NodeJS.ErrnoException).syscall,
        'write',
        'original write failure wins',
      )
      const cause = (thrown as Error).cause as NodeJS.ErrnoException
      assert.equal(cause.syscall, 'close', 'secondary close error attached via cause')
      assert.equal(cause.code, 'EBADF')
      assert.deepEqual(
        fdsOf(indexFile),
        [],
        'wire-index fd released despite the visit-fd close throwing',
      )
      visit.release() // no-op after close
    },
  )

  test(
    'without a write failure the close error surfaces and release() still frees the index fd',
    {
      skip: !procFd,
    },
    t => {
      const root = mkdtempSync(join(tmpdir(), 'kovo-har-fd-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const { visit, visitFile, indexFile } = openVisit(root)
      const [visitFd] = fdsOf(visitFile)
      assert.ok(visitFd !== undefined)
      closeSync(visitFd)
      assert.throws(() => visit.release(), { code: 'EBADF', syscall: 'close' })
      assert.deepEqual(fdsOf(indexFile), [])
      visit.release()
    },
  )
})

describe('har-scratch-sink: container-readable modes', () => {
  test('a host umask 077 never leaves the browser scratch dir or visit files unreadable to uid 10001', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-har-umask-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const prior = process.umask(0o077)
    try {
      const dir = join(root, 'scratch', 'browser')
      const visit = openBrowserScratchVisit(
        {
          dir,
          containerDir: '/kovo-scratch/browser',
          shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
        },
        { scrub: text => text },
      )
      const snapshot = visit.writeDomSnapshot(0, '<html></html>')
      const summary = visit.close([])
      assert.equal(statSync(dir).mode & 0o777, 0o755)
      assert.equal(
        statSync(join(root, 'scratch')).mode & 0o777,
        0o755,
        'created ancestors widened too',
      )
      assert.equal(statSync(join(dir, basename(summary.path))).mode & 0o777, 0o644)
      assert.equal(statSync(join(dir, basename(snapshot))).mode & 0o777, 0o644)
    } finally {
      process.umask(prior)
    }
  })
})

describe('live page / visit -> grant binder -> WireTap -> scratch', () => {
  test('visit/session persist per-visit HAR + DOM snapshot and return scratch paths and frame counts', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-har-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const seen: BrowserVisitRequest[] = []
    const port = createBrowserPort({
      openBrowser: async () => ({
        browser: {
          openLivePage: drivenLivePage(async ({ capture }) => {
            assert.equal(capture.kind, 'scratch')
            await driveWire(f => {
              if (capture.kind === 'scratch') capture.onCapturedFrame(f)
            })
          }),
          visitPage: async (req: BrowserVisitRequest) => {
            seen.push(req)
            await driveWire(f => req.onCapturedFrame?.(f))
            const actionResults = (req.actions ?? []).map(a =>
              a.type === 'dom_snapshot'
                ? { type: a.type, ok: true, data: { html: `<html><body>${NEEDLE}</body></html>` } }
                : { type: a.type, ok: true },
            )
            return {
              ...QUIESCED_VISIT_OUTCOME,
              status: 200,
              finalUrl: `${APP}/`,
              title: 't',
              domSnippet: 'd',
              xhrRequests: [],
              consoleMessages: [],
              exchangeIds: [],
              actionResults,
            } as unknown as BrowserVisitResult
          },
        },
        close: async () => undefined,
      }),
    })
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
    const counters: string[] = []
    const scratch = {
      dir: join(root, 'browser'),
      containerDir: '/kovo-scratch/browser',
      shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
      bundles: openPageBundleArchive({
        shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
        scrub: t => t,
        onCounter: undefined,
      }),
      onCounter: (name: string) => void counters.push(name),
    }
    const options = { signal: undefined, requestGuard: UNGUARDED_REQUESTS, scratch }

    const visited = await runtime.visitPage('owner', `${APP}/`, options)
    assert.equal(visited.har?.frames, WIRE.length)
    assert.match(visited.har?.path ?? '', /^\/kovo-scratch\/browser\/v[0-9a-z]+\.jsonl$/)
    assert.equal(readJsonl(join(root, 'browser', basename(visited.har!.path))).length, WIRE.length)

    const session = await runtime.runSession(
      'owner',
      `${APP}/`,
      [
        { kind: 'navigate', url: `${APP}/settings` },
        { kind: 'selectOption', selector: '#plan', value: 'pro' },
        { kind: 'waitForXhr', urlPattern: '/api/me' },
        { kind: 'domSnapshot' },
      ],
      options,
    )
    assert.deepEqual(seen[1]!.actions, [
      { type: 'navigate', url: `${APP}/settings` },
      { type: 'select_option', selector: '#plan', value: 'pro' },
      { type: 'wait_for_xhr', urlPattern: '/api/me' },
      { type: 'dom_snapshot' },
    ])
    const snapPath = session.steps[3]!.path!
    assert.match(snapPath, /^\/kovo-scratch\/browser\/v[0-9a-z]+\.dom-3\.html$/)
    const html = readFileSync(join(root, 'browser', basename(snapPath)), 'utf8')
    assert.equal(html, '<html><body>[redacted:persona]</body></html>')
    assert.equal(session.har?.frames, WIRE.length)
    assert.equal(counters.filter(c => c === HAR_SCRATCH_FRAMES_COUNTER).length, 2 * WIRE.length)
    await visitLivePage(runtime, 'owner', `${APP}/`, { kind: 'scratch', scratch })
    assert.equal(counters.filter(c => c === HAR_SCRATCH_FRAMES_COUNTER).length, 3 * WIRE.length)
    const files = readdirSync(join(root, 'browser')).filter(f => f.endsWith('.jsonl'))
    const known = [visited, session].map(r => basename(r.har!.path))
    const [livePage, ...rest] = files.filter(f => !known.includes(f))
    assert.deepEqual(rest, [])
    assert.equal(readJsonl(join(root, 'browser', livePage!)).length, WIRE.length)
    const onDisk = readdirSync(join(root, 'browser')).join('\n')
    assert.equal(
      onDisk.split('\n').length,
      7,
      'visit, session and live-page JSONL files + their three meta.json sidecars + one DOM snapshot',
    )
    for (const name of onDisk.split('\n')) {
      assert.equal(readFileSync(join(root, 'browser', name), 'utf8').includes(NEEDLE), false, name)
    }

    // The one origin gate of a script navigation (`page.goto`), and the grant's own refusal behind it.
    const offScope = 'https://evil.example/x'
    const uncovered = new Set<string>()
    const gate = { base: APP, allowed: new Set([APP]), uncovered, emitCounter: () => undefined }
    assert.throws(
      () => scopedBrowserHref(offScope, gate, 'page.goto(url)'),
      (err: Error & { reasonCode?: string }) =>
        err.reasonCode === 'browser_origin_denied' && !err.message.includes('of this project'),
    )
    const ofProject = { ...gate, uncovered: new Set(['https://evil.example']) }
    assert.throws(
      () => scopedBrowserHref(offScope, ofProject, 'page.goto(url)'),
      /outside the approved scope\. https:\/\/evil\.example is an address of this project, but this run does not cover it/,
    )
    const visits = seen.length
    await assert.rejects(runtime.visitPage('owner', offScope, options), /refused off-scope origin/)
    assert.equal(seen.length, visits, 'the refused origin never opened a page')
  })

  test('a DOM snapshot without a bound scratch dir fails closed: its markup is never returned', async () => {
    const port = createBrowserPort({
      openBrowser: async () => ({
        browser: {
          openLivePage: drivenLivePage(async () => undefined),
          visitPage: async () =>
            ({
              ...QUIESCED_VISIT_OUTCOME,
              ...{ status: 200, finalUrl: `${APP}/`, title: 't', domSnippet: 'd' },
              ...{ xhrRequests: [], consoleMessages: [], exchangeIds: [] },
              actionResults: [{ type: 'dom_snapshot', ok: true, data: { html: '<p>x</p>' } }],
            }) as unknown as BrowserVisitResult,
        },
        close: async () => undefined,
      }),
    })
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
    await assert.rejects(
      runtime.runSession('owner', `${APP}/`, [{ kind: 'domSnapshot' }], {
        signal: undefined,
        requestGuard: UNGUARDED_REQUESTS,
      }),
      /domSnapshot requires a scratch dir/,
    )
  })
})

describe('browser request policy: Operation IR read-only check', () => {
  const classify = (body: string, tier = 1, path = '/rpc') =>
    classifyBrowserHttpRequest({
      method: 'POST',
      url: `${APP}${path}`,
      body,
      tier,
      canRead: origin => origin === APP,
      allowLocalLab: false,
      scopePolicy: undefined,
      headers: { 'content-type': 'application/json' },
    })

  test('read-only GraphQL POSTs pass below Tier 2; JSON-RPC POSTs, writes and non-protocol shapes fail closed', () => {
    // JSON-RPC read-ness is the HTTP method's alone: an accessor-named POST call is never a Tier-1 read.
    assert.equal(
      classify('{"jsonrpc":"2.0","id":1,"method":"users.list","params":{}}').reason,
      'tier_too_low',
    )
    assert.equal(
      classify('{"jsonrpc":"2.0","id":1,"method":"users.delete","params":{}}').reason,
      'tier_too_low',
    )
    // No JSON-RPC envelope: the codec stack sees plain REST, never a method-name wordlist read.
    assert.equal(classify('{"method":"users.list"}').reason, 'tier_too_low')
    assert.equal(classify('{"query":"query Q { viewer { id } }"}', 1, '/graphql').allowed, true)
    assert.equal(
      classify('{"query":"mutation M { del { id } }"}', 1, '/graphql').reason,
      'tier_too_low',
    )
    assert.equal(
      classify('{"query":"query Q { viewer { id } }"}', 1, '/graphql').readOnlyGraphql,
      true,
    )
    // GraphQL stays on the strict shared token parser: ambiguous / unbalanced documents are never Tier-1 reads.
    assert.equal(
      classify('{"query":"query Q { viewer { id }"}', 1, '/graphql').reason,
      'tier_too_low',
    )
    const mixed = JSON.stringify({ query: 'query A { a }\nmutation B { b }', operationName: 'A' })
    assert.equal(classify(mixed, 1, '/graphql').reason, 'tier_too_low')
  })

  test('framework RPC shape comes from the decoded transport, not path regexes', () => {
    const url = (p: string) => new URL(`${APP}${p}`)
    assert.equal(
      isFrameworkRpcPost({
        method: 'POST',
        url: url('/p'),
        headers: { 'next-action': 'a'.repeat(40) },
      }),
      true,
    )
    assert.equal(
      isFrameworkRpcPost({
        method: 'POST',
        url: url('/graphql'),
        body: '{"query":"mutation M { a }"}',
      }),
      true,
    )
    assert.equal(
      isFrameworkRpcPost({ method: 'POST', url: url('/api/items'), body: '{"name":"x"}' }),
      false,
    )
    assert.equal(isFrameworkRpcPost({ method: 'GET', url: url('/graphql') }), false)
    assert.equal(isReadOnlyProtocolPost({ url: url('/api/items'), body: '{"name":"x"}' }), false)
  })
})
