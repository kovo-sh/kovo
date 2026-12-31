/**
 * DJ1-S1 (rung 1, `$0`, loopback only): a marker an explore round wrote is traced to the pages that show it later.
 *
 * Every round runs through the production chain: `RunRoundLedger` -> seam kernel port -> live egress -> `HostFactLog` ->
 * `markupTraceOf` -> `foldExploreRound`. The raw build and its escaping twin differ in one function; both leave the same
 * trace shape, and only the page bytes tell them apart. Neither files a finding.
 */
import assert from 'node:assert/strict'
import { redactExcerptSecrets } from '../src/server/core/http/excerpt-redaction.ts'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { RunRoundLedger } from '../src/server/engine/coding-swarm/run-round-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { markupTraceOf } from '../src/server/verify/coding-prove/prove-markup-trace.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const CSRF = 'c5rfPlainValue0011'
const STATE_TOKEN = 'st4teTokenValue2233'
const SESSION = { alice: 'alice-session-778899', bob: 'bob-session-445566' }

const escapeHtml = (text: string): string =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
/** A rich-text sanitizer that keeps `<b>` and drops every other tag. */
const allowBold = (text: string): string => text.replace(/<(?!\/?b>)[^>]*>?/g, '')
const verbatim = (text: string): string => text

/** `app-a`: one stored display name, shown on two pages beside a CSRF field, page state and the reader's session. */
async function appA(t: TestContext, render: (text: string) => string) {
  let name = 'Alice'
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const html = (body: string): void =>
      void res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(body)
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    if (req.method === 'PATCH') {
      name = String((JSON.parse(raw) as { profile: { name: unknown } }).profile.name)
      return html(`<p>saved ${render(name)}</p>`)
    }
    if (url.pathname === '/search')
      return html(`<h1>${render(url.searchParams.get('q') ?? '')}</h1>`)
    const session = String(req.headers['x-api-key'])
    if (url.pathname === '/api/team')
      return void res
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ members: [{ name, sessionToken: STATE_TOKEN }], session }))
    if (url.pathname === '/team')
      return html(
        `<input type="hidden" name="_csrf" value="${CSRF}"><td>${render(name)}</td>` +
          `<script>window.__INITIAL_STATE__={"sessionToken":"${STATE_TOKEN}"}</script>`,
      )
    if (url.pathname === '/u/alice')
      return html(`<i>${session}</i><a title="${render(name)}">x</a><i>${SESSION.alice}</i>`)
    return html('<p>home</p>')
  })
  const persona = (key: string) => ({ headers: { 'x-api-key': key }, tenant: 't1', role: 'member' })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { alice: persona(SESSION.alice), bob: persona(SESSION.bob) },
  })
  t.after(() => rt.dispose())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj1-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const routeLedger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: origin,
    counter: () => {},
    personas: rt.personas,
    onAnomaly: () => {},
  })
  type Deps = ConstructorParameters<typeof RunRoundLedger>[0]
  const { kernel } = new RunRoundLedger({
    ...{ srt: rt, routeLedger, wireIndexFile: () => null },
    ...{ spillRouteCoverage: async () => {}, counter: () => {} },
  } as unknown as Deps).runtimeFor('w1')
  let round = 0
  const explore = async (
    script: string,
  ): Promise<{ out: ExploreScriptOutcome; traced: string[] }> => {
    const runTag = `r${(round += 1)}`
    const shared = { dir, containerDir: '/kovo-shared' }
    const out = await kernel.runExploreScript({
      script,
      archive: { scratchDir: join(dir, 'w1'), shared, runTag },
    })
    assert.equal(out.ok, true, JSON.stringify(out))
    assert.equal(
      out.notes.some(n => n.label === 'host.projection_failed'),
      false,
    )
    const traced = out.notes.filter(n => n.label === 'host.sink_trace').map(n => String(n.detail))
    return { out, traced }
  }
  /** The `kovo-board open` rows a marker crossed personas on: operation and pairs. */
  const tracedRows = () =>
    routeLedger
      .frontier()
      .flatMap(i =>
        i.kind === 'operation' && i.tracedSinks.length > 0
          ? [
              [
                i.op.route,
                ...i.tracedSinks.map(({ write, sink }) => `${write.persona}->${sink.persona}`),
              ],
            ]
          : [],
      )
  return Object.assign(explore, { tracedRows })
}

const WRITE = `
  const m = kovo.mint('victimCanary')
  await kovo.user('alice').fetch('/api/me', { method: 'PATCH', json: { profile: { name: '<b>' + m + '<"\\'' } } })`
const READ = `
  await kovo.user('bob').fetch('/team')
  await kovo.user('bob').fetch('/u/alice')`
const HEAD = 'PATCH /api/me profile.name -> GET'

function assertNoSecret(lines: readonly string[]): void {
  for (const secret of [CSRF, STATE_TOKEN, SESSION.alice, SESSION.bob, 'kovo_exp_'])
    assert.equal(lines.join('\n').includes(secret), false, secret)
}

describe('host.sink_trace over app-a', () => {
  it('raw build: a write of one round lands on two pages read in the next, each shown once', async t => {
    const explore = await appA(t, verbatim)
    assert.deepEqual(
      (await explore(WRITE)).traced,
      [],
      "the write's own HTML response is no landing",
    )
    const { traced } = await explore(READ)
    assert.deepEqual(traced, [
      `${HEAD} /team viewer=bob excerpt=\`"hidden" name="_csrf" value="[redacted]"><td><b>[mint]<"'</td>` +
        `<script>window.__INITIAL_STATE__={"sessi\``,
      `${HEAD} /u/alice viewer=bob excerpt=\`<i>[persona:bob:secret]</i><a title="<b>[mint]<"'">x</a><i>[persona:alice:secret]</i>\``,
    ])
    assertNoSecret(traced)
    assert.deepEqual((await explore(READ)).traced, [], 'a reload repeats nothing')
  })

  it('escaping twin: the same trace shows the entities verbatim', async t => {
    const explore = await appA(t, escapeHtml)
    const { traced } = await explore(WRITE + READ)
    assert.equal(traced.length, 2, traced.join('\n'))
    for (const line of traced) assert.ok(line.includes('&lt;b&gt;[mint]&lt;&quot;&#39;'), line)
    assertNoSecret(traced)
  })

  it('rich-text twin: an allowed <b> stays a raw fact and files nothing', async t => {
    const explore = await appA(t, allowBold)
    const { out, traced } = await explore(WRITE + READ)
    assert.ok(traced[0]?.includes('<td><b>[mint]</td>'), traced[0])
    assert.equal('confirmed' in out, false)
  })

  it('a JSON read shows the field path to another persona, never to the writer', async t => {
    const explore = await appA(t, verbatim)
    const own = await explore(`${WRITE}\n  await kovo.user('alice').fetch('/api/team')`)
    assert.deepEqual(own.traced, [])
    const { out, traced } = await explore(`await kovo.user('bob').fetch('/api/team')`)
    assert.equal(traced.length, 1, traced.join('\n'))
    assert.ok(traced[0]!.startsWith(`${HEAD} /api/team members.0.name viewer=bob`), traced[0])
    assert.ok(traced[0]!.includes('<b>[mint]<'), traced[0])
    assertNoSecret(traced)
    assert.equal('confirmed' in out, false)
  })

  it('the open work names both ends of a marker a page showed, its own writer included, never of an API echo', async t => {
    const explore = await appA(t, verbatim)
    await explore(`${WRITE}\n  await kovo.user('alice').fetch('/api/team')`)
    assert.deepEqual(explore.tracedRows(), [])
    await explore(`await kovo.user('alice').fetch('/team')`)
    const own = ['alice->alice']
    assert.deepEqual(explore.tracedRows(), [
      ['PATCH /api/me', ...own],
      ['GET /team', ...own],
    ])
    await explore(READ)
    const crossed = ['alice->bob']
    assert.deepEqual(explore.tracedRows(), [
      ['PATCH /api/me', ...own, ...crossed, 'alice->bob'],
      ['GET /team', ...own, ...crossed],
      ['GET /u/alice', ...crossed],
    ])
  })

  it('a page its reader wrote first still crosses personas once another one writes it', async t => {
    const explore = await appA(t, verbatim)
    await explore(`${WRITE.replace("'alice'", "'bob'")}\n  await kovo.user('bob').fetch('/team')`)
    assert.deepEqual(explore.tracedRows(), [
      ['PATCH /api/me', 'bob->bob'],
      ['GET /team', 'bob->bob'],
    ])
    await explore(`${WRITE}\n  await kovo.user('bob').fetch('/team')`)
    assert.deepEqual(explore.tracedRows(), [
      ['PATCH /api/me', 'bob->bob', 'alice->bob'],
      ['GET /team', 'bob->bob', 'alice->bob'],
    ])
  })

  it('a page that echoes its own query is no landing', async t => {
    const explore = await appA(t, verbatim)
    const { traced } = await explore(
      `${WRITE}\n  await kovo.user('bob').fetch('/search?q=' + encodeURIComponent(m))`,
    )
    assert.deepEqual(traced, [])
  })
})

const SEED = `kovo_exp_${'0123456789abcdef'.repeat(2)}`

/** A run log whose hops are sent and answered one after another, each in a named universe. */
function wire() {
  const log = new HostFactLog()
  let n = 0
  const send = (
    o: {
      method: string
      path: string
      html?: string
      body?: string
      status?: number
      actor?: string
      requestType?: string
      responseType?: string
    },
    forkId?: string,
  ): (() => void) => {
    const origin = 'http://app-a.test'
    const universe = forkId ? ({ kind: 'fork', forkId } as const) : ({ kind: 'canonical' } as const)
    const dispatch = originDispatchLedgerOf(log).dispatch(origin, o.method, universe)
    dispatch.admitted()
    return () => {
      const fact = log.recordExchange({
        ...{ exchangeId: `x${(n += 1)}`, origin, method: o.method, pathAndQuery: o.path },
        ...{ status: o.status ?? 200 },
        requestHeaders: { 'content-type': o.requestType ?? 'application/json' },
        ...{ rawRequestBody: o.body ?? null, rawResponseBody: o.html ?? '' },
        responseHeaders: { 'content-type': o.responseType ?? 'text/html' },
        actor: o.actor ?? 'alice',
      })
      dispatch.recorded(fact)
      dispatch.settle()
    }
  }
  const write = (status = 200) =>
    ({ method: 'POST', path: '/notes', body: JSON.stringify({ text: SEED }), status }) as const
  const page = { method: 'GET', path: '/notes', html: `<p>${SEED}</p>` } as const
  return { send, write, page, landings: () => markupTraceOf(log).landings([]) }
}

describe('markupTraceOf', () => {
  it('pairs a write only with pages of its own universe', () => {
    const { send, write, page, landings } = wire()
    send(write(), 'fork_1')()
    send(page)()
    send(page, 'fork_2')()
    assert.deepEqual(landings(), [])
    send(page, 'fork_1')()
    assert.deepEqual(
      landings().map(l => [l.universe, l.sinkExchangeId, l.context.kind]),
      [['fork_1', 'x4', 'text']],
    )
  })

  it('a page sent before the write landed is not later, and a refused write is no source', () => {
    const racing = wire()
    const land = racing.send(racing.page)
    racing.send(racing.write())()
    land()
    assert.deepEqual(racing.landings(), [])
    const refused = wire()
    refused.send(refused.write(422))()
    refused.send(refused.page)()
    assert.deepEqual(refused.landings(), [])
    // The refused send stored it after all: the accepted write that follows is not what put it there.
    refused.send(refused.write())()
    refused.send(refused.page)()
    assert.deepEqual(
      refused.landings().map(l => l.presentBeforeWrite),
      [true],
    )
  })

  it('names the kind of place the marker sits in', () => {
    const { send, write, landings } = wire()
    send(write())()
    const html =
      `<a title="${SEED}">x</a><script type="application/json">{"n":"${SEED}"}</script>` +
      `<script>var n='${SEED}'</script><!-- ${SEED} --><p>kovo&#95;exp&#95;${SEED.slice(9)}</p>`
    send({ method: 'GET', path: '/all', html })()
    assert.deepEqual(
      landings().map(l => l.context),
      [
        { kind: 'attribute', element: 'a', name: 'title' },
        { kind: 'json' },
        { kind: 'raw_text', element: 'script' },
        { kind: 'markup', element: null },
        { kind: 'text', element: null },
      ],
    )
  })
})

describe('markupTraceOf over JSON reads and multipart part headers', () => {
  const secret = 'Zx81kQp0Lm42Vt77'
  const json = (value: unknown) =>
    ({ html: JSON.stringify(value), responseType: 'application/json; charset=utf-8' }) as const

  it('cross-actor GET JSON lands by field path, redacted; the same-actor echo does not', () => {
    const { send, write, landings } = wire()
    send(write())()
    const read = {
      ...{ method: 'GET', path: '/api/notes' },
      ...json({ items: [{ sessionToken: secret, text: SEED }] }),
    }
    send(read)()
    assert.deepEqual(landings(), [])
    send({ ...read, actor: 'bob' })()
    const [landing, ...rest] = landings()
    assert.deepEqual(rest, [])
    assert.deepEqual(landing, {
      writeOp: 'POST /notes',
      field: 'text',
      sinkMethod: 'GET',
      sinkPage: '/api/notes',
      viewer: 'bob',
      context: { kind: 'json_field', path: 'items.0.text' },
      excerpt: '{"items":[{"sessionToken":"[redacted]","text":"[mint]"}]}',
      presentBeforeWrite: false,
      writeExchangeId: 'x1',
      sinkExchangeId: 'x3',
      universe: landing!.universe,
    })
  })

  it('a marker used as a JSON key is shown as [mint] in the path', () => {
    const { send, write, landings } = wire()
    send(write())()
    send({ method: 'GET', path: '/api/tags', actor: 'bob', ...json({ tags: { [SEED]: 1 } }) })()
    assert.deepEqual(
      landings().map(l => l.context),
      [{ kind: 'json_field', path: 'tags.[mint]' }],
    )
  })

  it('cross-actor POST GraphQL query lands; same-actor, request echo and mutation answers do not', () => {
    const { send, write, landings } = wire()
    send(write())()
    const gql = (query: string, variables = {}) => ({
      ...{ method: 'POST', path: '/graphql', body: JSON.stringify({ query, variables }) },
      ...json({ data: { note: { text: SEED } } }),
    })
    const query = gql('query Note { note { text } }')
    send(query)()
    send({ ...gql('query Note($t: String) { note(t: $t) { text } }', { t: SEED }), actor: 'bob' })()
    send({ ...gql('mutation Touch { note { text } }'), actor: 'bob' })()
    assert.deepEqual(landings(), [])
    send({ ...query, actor: 'bob' })()
    assert.deepEqual(
      landings().map(l => [l.sinkMethod, l.sinkPage, l.viewer, l.context, l.sinkExchangeId]),
      [['POST', '/graphql', 'bob', { kind: 'json_field', path: 'data.note.text' }, 'x5']],
    )
    assert.equal(JSON.stringify(landings()).includes(SEED), false)
  })

  it('names the multipart part header that carried the marker', () => {
    for (const [disposition, type, field] of [
      ['filename="a.png"', `image/${SEED}`, 'avatar.contentType'],
      [`filename="${SEED}.png"`, 'image/png', 'avatar.filename'],
    ] as const) {
      const { send, landings } = wire()
      const body =
        `--b1\r\nContent-Disposition: form-data; name="avatar"; ${disposition}\r\n` +
        `Content-Type: ${type}\r\n\r\nbytes\r\n--b1--\r\n`
      const requestType = 'multipart/form-data; boundary=b1'
      send({ method: 'POST', path: '/files', body, requestType })()
      const read = { method: 'GET', path: '/api/files', ...json([{ meta: SEED }]) }
      send(read)()
      assert.deepEqual(landings(), [])
      send({ ...read, actor: 'bob' })()
      assert.deepEqual(
        landings().map(l => [l.field, l.context, l.excerpt]),
        [[field, { kind: 'json_field', path: '0.meta' }, '[{"meta":"[mint]"}]']],
      )
    }
  })
})

describe('redactExcerptSecrets', () => {
  const secret = 'Zx81kQp0Lm42Vt77'
  for (const [name, text] of [
    ['hidden CSRF input, value first', `<input value="${secret}" type=hidden name=csrf_token>`],
    ['authenticity_token', `<input name='authenticity_token' value='${secret}'>`],
    ['CSRF meta', `<meta name="csrf-token" content="${secret}">`],
    ['bare _csrf key in page state', `<script>window.S={"_csrf":"${secret}"}</script>`],
    [
      'entity-encoded JSON attribute',
      `<div data-page="{&quot;sessionToken&quot;:&quot;${secret}&quot;}">`,
    ],
    ['bearer token', `<pre>Authorization: Bearer ${secret}</pre>`],
    ['cookie line', `<pre>Cookie: sid=${secret}</pre>`],
    ['JWT', `<p>eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.${secret}</p>`],
    ['API key', `<p>sk-proj-${secret}</p>`],
  ] as const)
    it(name, () => assert.equal(redactExcerptSecrets(text).includes(secret), false))

  it('leaves ordinary markup verbatim', () => {
    const text = `<td class="name"><b>Alice</b> &lt;i&gt; <a href="/u/1">x</a></td>`
    assert.equal(redactExcerptSecrets(text), text)
  })
})
