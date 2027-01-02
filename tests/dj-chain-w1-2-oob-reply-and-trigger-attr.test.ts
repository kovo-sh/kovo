/**
 * Two halves of one chain, over a real 127.0.0.1 app, `RequestBroker`, `CanaryBroker` and prove host:
 *
 *  - `kovo.mint('oobCanary', { reply })` may declare a `content-disposition`. An importer that saves a fetched file under
 *    the name that header gives writes outside its root; the round confirms on the host's directory listings alone, and the
 *    clean twin (base name only) rejects. Every other header, and any value that is no single header line, is refused.
 *  - A `file_boundary` read whose output is only downloaded later is a finding on the write that read the file, with the
 *    download still cited. A direct read stays on its own endpoint, whatever write came before it.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, relative, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { validateDeclaredContentDisposition } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { DECLARED_READBACK_REPLY_BUDGETS } from '../src/server/run-safety-budgets.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { spec as FILE_BOUNDARY_ROUTE } from '../src/server/verify/coding-prove/oracles/file_boundary.route.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-51b2c9d07e' },
]
type Twin = 'vulnerable' | 'clean'

/** What the importer was served, as it saw it. */
interface Served {
  readonly disposition: string | null
  readonly body: string
}

/**
 * `POST /import { url }` saves a fetched file under its `content-disposition` name; `POST /convert { src | url }` renders a
 * file (or the one a fetched document names) into an artifact; `POST /notes` stores text; `GET /download/:id/out.txt`
 * serves an artifact; `GET /files?name=` reads a file. The clean twin keeps every one of them inside the web root.
 */
async function fileApp(t: TestContext, twin: Twin) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-chain-app-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const webRoot = join(dir, 'public')
  mkdirSync(webRoot)
  writeFileSync(join(webRoot, 'report.txt'), 'quarterly-report\n')
  writeFileSync(join(webRoot, 'notes.txt'), 'benign-in-root-notes\n')
  const artifacts: string[] = []
  const served: Served[] = []
  const inRoot = (name: string) => resolve(webRoot, twin === 'clean' ? basename(name) : name)
  const read = (name: string): string | null => {
    try {
      return readFileSync(inRoot(name), 'utf8')
    } catch {
      return null
    }
  }
  const fetched = async (url: string): Promise<Served> => {
    const res = await fetch(url, { signal: AbortSignal.timeout(2_000) })
    const got = { disposition: res.headers.get('content-disposition'), body: await res.text() }
    served.push(got)
    return got
  }
  const answer = async (method: string, url: URL, json: Record<string, string>) => {
    const artifact = /^\/download\/(\d+)\/out\.txt$/.exec(url.pathname)
    if (artifact) return [200, { text: artifacts[Number(artifact[1])] ?? '' }] as const
    if (url.pathname === '/files') {
      const text = read(url.searchParams.get('name') ?? '')
      return text === null ? ([404, { error: 'not_found' }] as const) : ([200, { text }] as const)
    }
    if (method === 'POST' && url.pathname === '/import') {
      const file = await fetched(json['url'] ?? '')
      const name = /filename="([^"]+)"/.exec(file.disposition ?? '')?.[1] ?? 'unnamed.txt'
      writeFileSync(inRoot(name), file.body)
      return [200, { imported: true }] as const
    }
    if (method === 'POST' && url.pathname === '/convert') {
      const src = json['url'] ? (await fetched(json['url'])).body : (json['src'] ?? '')
      return [202, { id: artifacts.push(read(src) ?? 'missing') - 1 }] as const
    }
    return [200, { stored: true }] as const
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      void answer(req.method ?? 'GET', url, raw ? JSON.parse(raw) : {})
        .catch(() => [502, { error: 'fetch_failed' }] as const)
        .then(([status, body]) =>
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body)),
        )
    })
  })
  return { origin, webRoot, served }
}

/** One 2-round proof, and the finding its host receipt persists (`null`: it did not confirm). */
async function prove(t: TestContext, twin: Twin, mode: string, script: string) {
  const app = await fileApp(t, twin)
  const canaries = new CanaryBroker()
  await canaries.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canaries.stopListener()
    canaries.closeOob()
  })
  const { host, factLog } = loopbackProveHost(t, app.origin, PERSONAS, {
    oobCustody: bindBrokerOobCustody(canaries, LOOPBACK_RUN_ID, app.origin, OOB_DIRECT_TARGET),
    fsSentinels: { kind: 'host_local_tmp', reason: 'loopback_fixture_web_root' },
  })
  const oracle = FILE_BOUNDARY_ROUTE.route[0]
  const { outcome, probeExchangeId } = await host.runProofScriptDecisive({
    // Bounds the host's wait for a late write, which the clean importer always runs out.
    ...{ oracle, mode, script, timeoutMs: 3_000 },
    args: { webRoot: app.webRoot, rel: relative(app.webRoot, '/') },
  })
  const confirmed: ConfirmedOutcome[] = []
  const sink = {
    confirm: (o: ConfirmedOutcome) => {
      confirmed.push(o)
      return { findingId: 'finding-1', created: true }
    },
    confirmedPersisted: 0,
  }
  const rounds = [outcome.receipt?.['round1'], outcome.receipt?.['round2']] as readonly (Record<
    string,
    unknown
  > | null)[]
  const cited = rounds.flatMap(r => (r?.['exchangeIds'] as string[] | undefined) ?? [])
  if (outcome.confirmed)
    bindHostReceiptPersistence({ sink, factLog, secrets: [] })({
      ...{ oracle, vulnClass: 'path_traversal', confirmed: true },
      ...{ reasonCode: outcome.reasonCode ?? '', exchangeIds: cited, oobEventIds: [] },
      target: hostReceiptTargetOf(rounds[1] ?? rounds[0] ?? null, probeExchangeId),
      settlement: 'two_round',
    })
  const [finding] = confirmed
  const routeOf = (id: string) => {
    const fact = factLog.getExchange(id)
    return `${fact?.method} ${fact?.pathAndQuery.split('?')[0]?.replace(/\d+/, ':id')}`
  }
  return {
    ...{ outcome, app, canaries },
    finding: finding ? `${finding.method} ${finding.path.split('?')[0]}` : null,
    mutation: finding?.mutation ?? null,
    cited: [...new Set(cited.map(routeOf))].toSorted(),
  }
}

const IMPORT_SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
  const file = (name, body) => kovo.mint('oobCanary', { reply: new Response(body, {
    headers: { 'content-type': 'text/plain', 'content-disposition': 'attachment; filename="' + name + '"' },
  }) })
  const [ok, bad] = [file('ok.txt', 'x'), file(kovo.args.rel + s.dir + '/k', s.nonce)]
  const load = url => kovo.user('alice').fetch('/import', { method: 'POST', json: { url } })
  kovo.mint('fsSnapshot')
  await kovo.control(() => load(ok))
  kovo.mint('fsSnapshot')
  await kovo.probe(() => load(bad))
  kovo.mint('fsSnapshot')
`

test('TP twin: a declared content-disposition reaches the importer and the out-of-root write confirms on the import', async t => {
  const r = await prove(t, 'vulnerable', 'out_of_root_write', IMPORT_SCRIPT)
  assert.equal(r.outcome.confirmed, true, JSON.stringify(r.outcome))
  assert.equal(r.finding, 'POST /import')
  assert.equal(r.app.served[0]?.disposition, 'attachment; filename="ok.txt"')
  assert.match(r.app.served[1]?.disposition ?? '', /^attachment; filename="\.\.\/.*\/drop\/k"$/)
})

test('clean twin: an importer that keeps only the base name fetches the same reply and rejects', async t => {
  const r = await prove(t, 'clean', 'out_of_root_write', IMPORT_SCRIPT)
  assert.match(r.app.served[1]?.disposition ?? '', /\/drop\/k"$/, 'the reply was served')
  assert.equal(r.outcome.confirmed, false)
  assert.match(r.outcome.reasonCode ?? '', /no_out_of_root_write/)
})

test('a fetched declared reply is Stage-1 only: its receipt attests no secret, and oob_custody rejects', async t => {
  const app = await fileApp(t, 'vulnerable')
  const canaries = new CanaryBroker()
  await canaries.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canaries.stopListener()
    canaries.closeOob()
  })
  const { host, factLog } = loopbackProveHost(t, app.origin, PERSONAS, {
    oobCustody: bindBrokerOobCustody(canaries, LOOPBACK_RUN_ID, app.origin, OOB_DIRECT_TARGET),
  })
  const out = await host.runProofScript({
    oracle: 'oob_custody',
    script: `
      const load = url => kovo.user('alice').fetch('/import', { method: 'POST', json: { url } })
      const live = kovo.mint('oobCanary', { reply: new Response('x', {
        headers: { 'content-type': 'text/plain', 'content-disposition': 'attachment; filename="a.txt"' } }) })
      const inert = kovo.mint('oobCanary', { carrier: 'inert' })
      await kovo.control(() => load(inert))
      await kovo.probe(() => load(live))`,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  const tokens = factLog
    .orderedExchanges()
    .flatMap(f => /\/r\/(kovo-canary-[0-9a-f]{32})/.exec(f.rawRequestBody ?? '')?.[1] ?? [])
  const hits = tokens.flatMap(k => canaries.checkCanary(k, { runId: LOOPBACK_RUN_ID }).hits)
  const declared = hits.filter(h => h.responseBodyMode === 'declared_reply')
  assert.ok(declared.length > 0, 'the importer fetched the declared reply')
  for (const hit of declared) assert.equal(hit.responseSecretSha256, undefined)
})

test('a reply with any other header or an unservable content-disposition is refused at mint', async t => {
  const { maxContentDispositionBytes: max } = DECLARED_READBACK_REPLY_BUDGETS
  const withHeader = (name: string, value: string) =>
    `kovo.mint('oobCanary', { reply: new Response('a', { headers: {
      'content-type': 'text/plain', 'content-disposition': 'inline', '${name}': ${value} } }) })`
  const refused: readonly (readonly [script: string, why: RegExp])[] = [
    ...[
      ...['set-cookie', 'location', 'access-control-allow-origin', 'link', 'refresh'],
      'content-security-policy',
    ].map(
      name =>
        [
          withHeader(name, `'x'`),
          new RegExp(`only content-type and content-disposition \\(got ${name}\\)`),
        ] as const,
    ),
    [withHeader('content-disposition', `'a\\r\\nset-cookie: b=1'`), /Invalid header value/],
    [withHeader('content-disposition', `'a\\u0000b'`), /Invalid header value/],
    [withHeader('content-disposition', `'a\\u0007b'`), /visible-ASCII/],
    [withHeader('content-disposition', `'caf\\u00e9'`), /visible-ASCII/],
    [withHeader('content-disposition', `''`), /content-disposition must be 1\.\./],
    [withHeader('content-disposition', `'a'.repeat(${max + 1})`), /content-disposition must be 1/],
    [withHeader('content-disposition', `'' + kovo.mint('oobCanary')`), /may not embed a handle/],
    [withHeader('content-disposition', `'' + kovo.mint('victimCanary')`), /may not embed a handle/],
    [
      `kovo.mint('oobCanary', { carrier: 'imds', reply: new Response('a', {
        headers: { 'content-disposition': 'inline' } }) })`,
      /readback carrier/,
    ],
  ]
  const app = await fileApp(t, 'vulnerable')
  const canaries = new CanaryBroker()
  await canaries.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canaries.stopListener()
    canaries.closeOob()
  })
  const { host } = loopbackProveHost(t, app.origin, PERSONAS, {
    oobCustody: bindBrokerOobCustody(canaries, LOOPBACK_RUN_ID, app.origin, OOB_DIRECT_TARGET),
  })
  for (const [script, why] of refused) {
    const out = await host.runProofScript({ oracle: 'oob_custody', script })
    assert.equal(out.confirmed, false)
    assert.match(`${out.reasonCode} ${out.hint ?? ''}`, why, script)
  }
})

test('the shared validator returns a servable value unchanged and the broker re-checks it before serving', t => {
  const { maxContentDispositionBytes: max } = DECLARED_READBACK_REPLY_BUDGETS
  const ok = `attachment; filename="../../a b.txt"; filename*=UTF-8''a%20b.txt`
  assert.equal(validateDeclaredContentDisposition(ok), ok)
  assert.equal(validateDeclaredContentDisposition('a'.repeat(max)).length, max)
  for (const bad of ['', ' a', 'a\r\nb: c', 'a\nb', 'a\0', 'é', 'a'.repeat(max + 1), null, 7])
    assert.throws(() => validateDeclaredContentDisposition(bad), TypeError)
  const canaries = new CanaryBroker()
  t.after(() => canaries.closeOob())
  const { token } = canaries.issueReadbackToken('run-1', 'reply', 'http://127.0.0.1')
  const reply = {
    kind: 'declared_plain',
    bodyBytes: new Uint8Array(),
    contentType: 'text/plain',
  } as const
  const swap = (contentDisposition: string) =>
    canaries.declareReadbackReply(token, 'run-1', { ...reply, contentDisposition })
  assert.equal(swap('a\r\nset-cookie: b=1'), false)
  assert.equal(swap(ok), true)
})

/** A convert-then-download read: `send` names the file in the convert request, or in a document its URL serves. */
const convertScript = (probe: string, before = '') => `
  const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
  const a = kovo.user('alice')
  const post = (path, json) => a.fetch(path, { method: 'POST', json })
  const convert = async json => (await (await post('/convert', json)).json()).id
  const download = id => a.fetch('/download/' + id + '/out.txt')
  const path = kovo.args.rel + s.path
  const [first, second] = [await convert({ src: 'report.txt' }), await convert({ src: 'notes.txt' })]
  ${before}
  const third = await convert(${probe})
  await kovo.control('baseline', () => download(first))
  await kovo.control('benignControl', () => download(second))
  await kovo.probe(() => download(third))
`
const DELIVERIES = [
  ['in the convert request', `{ src: path }`],
  [
    'in the document its callback URL serves',
    `{ url: kovo.mint('oobCanary', { reply: new Response(path, { headers: { 'content-type': 'text/plain' } }) }) }`,
  ],
] as const

for (const [where, probe] of DELIVERIES) {
  test(`TP twin: a converted file named ${where} is a finding on the convert, with its download cited`, async t => {
    const r = await prove(t, 'vulnerable', 'out_of_root_read', convertScript(probe))
    assert.equal(r.outcome.confirmed, true, JSON.stringify(r.outcome))
    assert.equal(r.finding, 'POST /convert')
    assert.equal(r.outcome.probeMethod, 'POST')
    assert.equal(r.outcome.pathTemplate, '/convert')
    assert.deepEqual(r.cited, ['GET /download/:id/out.txt', 'POST /convert'])
  })
  test(`clean twin: a converter that stays in its root rejects a file named ${where}`, async t => {
    const r = await prove(t, 'clean', 'out_of_root_read', convertScript(probe))
    assert.deepEqual([r.outcome.confirmed, r.finding], [false, null])
  })
}

test('an unrelated write before the convert never takes the finding', async t => {
  const script = convertScript(`{ src: path }`, `await post('/notes', { text: 'hello' })`)
  const r = await prove(t, 'vulnerable', 'out_of_root_read', script)
  assert.equal(r.finding, 'POST /convert')
  assert.deepEqual(r.cited, ['GET /download/:id/out.txt', 'POST /convert'])
})

test('two operations that both named the file leave the finding on the download', async t => {
  const script = convertScript(`{ src: path }`, `await post('/notes', { text: path })`)
  const r = await prove(t, 'vulnerable', 'out_of_root_read', script)
  assert.match(r.finding ?? '', /^GET \/download\/\d+\/out\.txt$/)
  assert.deepEqual(r.cited, ['GET /download/:id/out.txt'])
})

const DIRECT_SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
  const a = kovo.user('alice')
  const path = kovo.args.rel + s.path
  await a.fetch('/notes', { method: 'POST', json: { text: path } })
  const read = name => a.fetch('/files', { query: { name } })
  await kovo.control('baseline', () => read('report.txt'))
  await kovo.control('benignControl', () => read('notes.txt'))
  await kovo.probe(() => read(path))
`
test('TP twin: a direct read stays on its own endpoint even after a write that carried the same path', async t => {
  const r = await prove(t, 'vulnerable', 'out_of_root_read', DIRECT_SCRIPT)
  assert.equal(r.outcome.confirmed, true, JSON.stringify(r.outcome))
  assert.equal(r.finding, 'GET /files')
  assert.deepEqual(r.cited, ['GET /files'])
  assert.deepEqual(r.mutation, {
    kind: 'input',
    input: { kind: 'param', name: 'name', location: 'query' },
  })
})
