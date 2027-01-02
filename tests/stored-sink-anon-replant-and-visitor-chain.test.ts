/**
 * A stored script first uploaded without an account, on an app that signs in by a request header (`x-session-token`):
 * neither the write nor any page view carries a credential, so no two principals can be told apart. The host sends the
 * write again as a `low` account and judges the page that replant created on the credential-free visitor's own view.
 *
 * Real loopback Chromium over the production spine (`createSeamScanRuntimeOnHost` -> real broker -> `CodingProveHost` ->
 * untouched kernel). Defensive QA verification only: a synthetic app and a benign execution canary.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  planStoredSinkArm,
  storedSinkPersonasOf,
  type StoredSinkView,
} from '../src/server/verify/coding-prove/choreography/stored-sink.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createdPageUrlOf } from '../src/server/verify/coding-prove/prove-stored-created-id-remap.ts'
import { isCrossPrincipalStoredExecution } from '../src/server/verify/leads/stored-sink-outranked-writer.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TAG = 'x-session-token'
const TOKENS = { alice: 'tok-alice-5d20c7aa', bob: 'tok-bob-81fe3abb' }
const STORED_SINK = 'coding_prove.auto_armer.stored_sink'

interface AppOptions {
  /** Every upload lands on one URL (absent: each gets an opaque URL of its own). */
  readonly fixedName?: true
  /** How the store names the created file (absent: its URL in the JSON answer). */
  readonly answer?: 'id' | 'location'
  /** Uploads are served as text: every one, or only those of a signed-in account. */
  readonly inert?: 'all' | 'accounts'
  /** Only the first visitor may upload: an account is refused. */
  readonly refusesAccounts?: true
  /** Every page calls the binding itself, whatever it was sent. */
  readonly selfFires?: true
  /** The app hands every client a guest cookie, which the script's anonymous uploads then carry. */
  readonly guestCookie?: true
  readonly role?: string
}

async function prove(t: TestContext, options: AppOptions) {
  const files = new Map<string, { readonly content: string; readonly byAccount: boolean }>()
  const uploads: string[] = []
  const app = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const json = (status: number, body: unknown, headers: Record<string, string> = {}): void =>
      void res
        .writeHead(status, { 'content-type': 'application/json', ...headers })
        .end(JSON.stringify(body))
    if (pathname === '/api/files' && req.method === 'POST') {
      const account = Object.entries(TOKENS).find(([, token]) => token === req.headers[TAG])?.[0]
      uploads.push(account ?? 'visitor')
      if (account !== undefined && options.refusesAccounts) return json(403, {})
      const name = options.fixedName ? 'profile.html' : `${randomBytes(9).toString('hex')}zk`
      const url = `/uploads/${name}`
      const { content } = JSON.parse(raw) as { content: string }
      files.set(url, { content, byAccount: account !== undefined })
      const cookie: Record<string, string> = options.guestCookie
        ? { 'set-cookie': 'guest=g-4471c0de; Path=/api' }
        : {}
      if (options.answer === 'location')
        return json(201, { stored: true }, { ...cookie, location: url })
      return json(201, options.answer === 'id' ? { id: name } : { url }, cookie)
    }
    const file = files.get(pathname)
    if (file === undefined) return json(404, {})
    const isText = options.inert === 'all' || (options.inert === 'accounts' && file.byAccount)
    const own = options.selfFires ? '<script>__kovoAttestExecution("not-the-nonce")</script>' : ''
    res
      .writeHead(200, { 'content-type': `text/${isText ? 'plain' : 'html'}; charset=utf-8` })
      .end(`<!doctype html><title>File</title>${file.content}${own}`)
  })
  const account = (token: string) => ({
    headers: { [TAG]: token },
    tenant: 'tenant-a',
    role: options.role ?? 'member',
  })
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: app.origin,
      browser: true,
      personas: { alice: account(TOKENS.alice), bob: account(TOKENS.bob) },
    },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const read = {
    url: '(await res.json()).url',
    id: "'/uploads/' + (await res.json()).id",
    location: "res.headers.get('location')",
  }[options.answer ?? 'url']
  const out = await rt.kernel.runProofScript({
    oracle: 'xss_stored',
    script: `
const n = kovo.mint('browserExecNonce')
const anon = kovo.users.anon, bob = kovo.user('bob')
const upload = async content => {
  const res = await anon.fetch('/api/files', { method: 'POST', json: { content } })
  return ${read}
}
const clean = await kovo.setup(() => upload('hello'))
await kovo.control(async () => { await (await bob.newPage()).goto(clean) })
await kovo.probe(async () => {
  const url = await upload('<img src="data:," onerror="__kovoAttestExecution(\\'' + n + '\\')">')
  await (await bob.newPage()).goto(url)
})`,
  })
  const reader = host.storage.createKisExchangeReader(rt.cell.run.id)
  const capsules = host.storage.listKernelInputSnapshots(rt.cell.run.id).map(row => {
    const snapshot = readKernelInputSnapshot(row.snapshotJson, reader.read)
    assert.ok(snapshot.ok, 'the stored capsule reads back')
    return snapshot.snapshot
  })
  reader.dispose()
  const stored = capsules.flatMap(({ causal }) =>
    causal?.family === 'browser_exec' && causal.sinkCustody.execution.kind === 'stored'
      ? [causal.sinkCustody.execution.writer]
      : [],
  )
  return {
    ...{ out, uploads, counters: rt.counters(), dump: JSON.stringify(out), writers: stored },
    reviewable: capsules.filter(isCrossPrincipalStoredExecution).length,
  }
}

let gap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

describe('a script uploaded without an account on an app that signs in by a request header', () => {
  const answers = { 'its URL': {}, 'its id': { answer: 'id' }, Location: { answer: 'location' } }
  for (const [name, options] of Object.entries(answers) as [string, AppOptions][])
    it(`TP: replanted by an account, the page named by ${name} lacks only a clean twin`, async t => {
      if (gap) return t.skip(gap)
      const { out, uploads, counters, writers, reviewable, dump } = await prove(t, options)
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, 'clean_twin_not_same_page', dump)
      assert.deepEqual(uploads, ['visitor', 'visitor', 'alice'], 'one replant, as a low account')
      assert.deepEqual(writers, ['anon', 'low'], 'the first write is attested credential-free')
      assert.equal(reviewable, 1, 'the replanted round alone is one for review')
      assert.equal(counters[`${STORED_SINK}.rejected.clean_twin_not_same_page`], 1)
    })

  it('TP: an upload that replaces the page it was first served on confirms', async t => {
    if (gap) return t.skip(gap)
    const { out, counters, dump } = await prove(t, { fixedName: true })
    assert.equal(out.confirmed, true, dump)
    assert.ok((counters[`${STORED_SINK}.confirmed`] ?? 0) > 0, 'through the replant')
  })

  it('TP: a guest cookie on the first write leaves its writer undeclared, and the replant settles it', async t => {
    if (gap) return t.skip(gap)
    const { out, writers, reviewable, dump } = await prove(t, { guestCookie: true })
    assert.equal(out.reasonCode, 'clean_twin_not_same_page', dump)
    assert.deepEqual(writers, ['undeclared', 'low'])
    assert.equal(reviewable, 1)
  })

  const ONE_URL = { fixedName: true } as const
  const rejected: readonly (readonly [string, AppOptions])[] = [
    ['uploads are served as text', { inert: 'all' }],
    ['one URL served as text', { inert: 'all', ...ONE_URL }],
    ["an account's upload is served as text", { inert: 'accounts' }],
    ["an account's upload is served as text on one URL", { inert: 'accounts', ...ONE_URL }],
    ['an account may not upload', { refusesAccounts: true }],
    ['an account may not upload to one URL', { refusesAccounts: true, ...ONE_URL }],
    ['every account is an administrator', { role: 'admin' }],
    ['every account is an administrator, one URL', { role: 'admin', ...ONE_URL }],
    ['the clean page calls the binding too', { selfFires: true }],
    ['so does one URL', { selfFires: true, ...ONE_URL }],
  ]
  for (const [name, options] of rejected)
    it(`clean twin: ${name}`, async t => {
      if (gap) return t.skip(gap)
      const { out, reviewable, dump } = await prove(t, options)
      assert.equal(out.confirmed, false, dump)
      assert.notEqual(out.reasonCode, 'clean_twin_not_same_page', dump)
      assert.equal(reviewable, 0, 'nothing for review either')
    })
})

describe('planStoredSinkArm: a write sent without an account', () => {
  const ORIGIN = 'http://app-a.example'
  const persona = (id: string, role: string) => ({ id, role, tenant: 't-a', authenticated: true })
  const guest = { id: 'guest', role: null, tenant: null, authenticated: false }
  const roster = [persona('root', 'admin'), persona('alice', 'member'), persona('bob', 'member')]
  const writeAs = (actorPersona: string, headers: Record<string, string> = {}) =>
    ({
      ...{ exchangeId: 'w', actorPersona, actorTenant: null, credentialFingerprint: null },
      ...{ pathAndQuery: '/files', requestHeaders: headers, rawRequestHeaders: headers },
    }) as unknown as RecordedProveExchange
  const bareView = { probeUrl: `${ORIGIN}/u/2`, twinUrl: `${ORIGIN}/u/1` }
  const OTHER: StoredSinkView = { kind: 'credentialed_or_unattested' }
  const UNBOUND: StoredSinkView = { kind: 'bare_beside_unbound_write', ...bareView }
  const plan = (rejectCode: string, view: StoredSinkView = OTHER, write = writeAs('anonymous')) => {
    const all = [...roster, guest]
    // No account has sent anything yet, so the host attests no credential of any.
    const personas = storedSinkPersonasOf({ run: all, round: all }, write, () => null)
    const surface = { kind: 'browser', probeSource: 'script_page', view } as const
    return planStoredSinkArm({ rejectCode, write, personas, surface })
  }
  const replants = {
    kind: 'steps',
    steps: ['alice', 'bob'].map(id => ({
      ...{ kind: 'replant_as', persona: id, writeExchangeId: 'w' },
    })),
  }

  it('is replanted as each low account, never as an administrator or another visitor', () => {
    for (const code of ['xss_stored_writer_undeclared', 'xss_stored_privileged_writer'])
      assert.deepEqual(plan(code), replants)
  })

  it('is replanted too when nobody is bound to the view or the write', () => {
    for (const code of ['clean_twin_not_viewer', 'writer_viewer_persona_unattested'])
      assert.deepEqual(plan(code, UNBOUND), replants)
    const declined = { kind: 'declined', reason: 'reject_not_rearmable' }
    assert.deepEqual(plan('clean_twin_not_viewer'), declined, 'a view somebody is bound to')
    assert.deepEqual(plan('binding_invoked_by_twin', UNBOUND), declined)
  })

  it("is never replanted with the script's own credential header, nor as an unattested signed-in writer's peer", () => {
    const carrying = writeAs('anonymous', { authorization: 'Bearer caller-supplied' })
    for (const [code, view] of [
      ['xss_stored_writer_undeclared', OTHER],
      ['clean_twin_not_viewer', UNBOUND],
    ] as const)
      assert.deepEqual(plan(code, view, carrying), {
        ...{ kind: 'declined', reason: 'write_carries_caller_auth_headers' },
      })
    const signedIn = plan('xss_stored_privileged_writer', OTHER, writeAs('root'))
    assert.deepEqual(signedIn.kind === 'steps' && signedIn.steps.map(s => s.persona), ['guest'])
  })
})

describe('createdPageUrlOf: the page a second store created', () => {
  const ORIGIN = 'http://app-a.example'
  const store = (responseJson: unknown) =>
    ({
      ...{ origin: ORIGIN, method: 'POST', path: '/files', pathAndQuery: '/files', status: 201 },
      ...{ responseHeaders: {}, requestHeaders: {}, responseJson },
    }) as unknown as RecordedProveExchange
  const pageOf = (a: unknown, b: unknown, page = `${ORIGIN}/u/a1`) =>
    createdPageUrlOf(store(a), store(b), page)

  it('is the URL or the id the second answer names where the first named the page', () => {
    assert.equal(pageOf({ url: '/u/a1' }, { url: '/u/b2' }), `${ORIGIN}/u/b2`)
    assert.equal(pageOf({ url: `${ORIGIN}/u/a1` }, { url: `${ORIGIN}/u/b2` }), `${ORIGIN}/u/b2`)
    assert.equal(pageOf({ file: { id: 'a1' } }, { file: { id: 'b2' } }), `${ORIGIN}/u/b2`)
  })

  it('is the same page when the stores named nothing of it', () => {
    assert.equal(pageOf({ url: '/u/a1' }, { url: '/u/a1' }), `${ORIGIN}/u/a1`)
    assert.equal(pageOf({ at: 1 }, { at: 2 }), `${ORIGIN}/u/a1`)
  })

  it('is none when the answer names two pages, or one on another origin', () => {
    const two = [
      { url: '/u/a1', self: '/u/a1' },
      { url: '/u/b2', self: '/u/b3' },
    ] as const
    assert.equal(pageOf(...two), null)
    assert.equal(pageOf({ url: '/u/a1' }, { url: 'http://app-b.example/u/b2' }), null)
  })
})
