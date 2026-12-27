/**
 * Rung-1 (<5s, `$0`) guard: a read-mode `adoptRecordedValue` fallback never clobbers a bound host seed mint with a value the
 * kernel refuses as a baseline id. A server-rendered app whose PRG (`302`) create names its object only by a small
 * integer — adopted as text from the owner's HTML readback — used to shadow the 128-bit seed mint, so every round
 * died at the kernel's `baseline_id_invalid`. `adoptGetFallbackBinding` now only re-binds an adopted value that is a
 * valid baseline id read from a decoded JSON anchor; otherwise the seed mint stays authoritative and the untouched
 * kernel judges the round (vulnerable twin confirms, clean twin rejects: 0 FP).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { adoptGetFallbackBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const FALLBACK = 'coding_prove.tenancy.adopt_get_fallback'
const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
}

/** Server-rendered notes: PRG `302` create to `/notes/<int>`, HTML show page. `clean` enforces ownership. */
async function startHtmlNotesApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const notes = new Map<string, { tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return void res.writeHead(302, { location: '/login' }).end()
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/notes' && req.method === 'POST') {
      const id = String(notes.size + 7)
      notes.set(id, { tenant, body: String((JSON.parse(raw || '{}') as { body?: unknown }).body) })
      return void res.writeHead(302, { location: `/notes/${id}` }).end()
    }
    const id = /^\/notes\/(\d+)$/.exec(url.pathname)?.[1] ?? ''
    const note = notes.get(id)
    const html = (status: number, page: string) =>
      void res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' }).end(page)
    if (!note || (twin === 'clean' && note.tenant !== tenant))
      return html(404, '<html><body><h1>Not found</h1></body></html>')
    return html(
      200,
      `<html><body><article data-id="${id}"><p>${note.body}</p></article></body></html>`,
    )
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

/**
 * PRG create, owner HTML readbacks (the first after a redirect may replay flash input), small-int id read with DOMParser
 * from that readback, cross-tenant probe.
 */
const PRG_HTML_ADOPT = `
  const v = kovo.mint('victimCanary');
  const created = await kovo.http('org_a', { method: 'POST', url: '/notes', json: { body: v } }); kovo.bind({ victimSetup: created });
  const path = created.headers['location'];
  await kovo.http('org_a', { method: 'GET', url: path });
  const page = await kovo.http('org_a', { method: 'GET', url: path }); kovo.bind({ victimSetup: page });
  const id = new DOMParser().parseFromString((await page.text()), 'text/html').querySelector('[data-id]').getAttribute('data-id');
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/notes/' + id }) });
`

async function proveOn(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const rt = await createSeamScanRuntime({
    target: await startHtmlNotesApp(t, twin),
    personas: PERSONAS,
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: PRG_HTML_ADOPT,
  })
  return { out, counters: rt.counters() }
}

describe('PRG 302 + small-int HTML adopt keeps the 128-bit seed mint authoritative', () => {
  it('vulnerable twin stays open on the seed mint (never baseline_id_invalid); clean twin rejects (0 FP)', async t => {
    const vuln = await proveOn(t, 'vulnerable')
    assert.equal(vuln.counters[FALLBACK] ?? 0, 0)
    assert.notEqual(vuln.out.reasonCode, 'baseline_id_invalid', JSON.stringify(vuln.out))
    assert.equal(vuln.out.reasonCode, 'effect_policy_open', JSON.stringify(vuln.out))
    const clean = await proveOn(t, 'clean')
    assert.equal(clean.counters[FALLBACK] ?? 0, 0)
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
  })
})

describe('adoptGetFallbackBinding: only a valid baseline id from a decoded JSON owner read re-binds', () => {
  const VALID_ID = '3f9c2a71-8b4e-4d10-9a6c-5e7b1d2f8c90'
  const ex = (over: Partial<RecordedProveExchange> & { exchangeId: string; seq: number }) => {
    const persona = over.actorPersona ?? 'org_a'
    const path = over.path ?? '/notes'
    return {
      origin: 'http://o',
      method: 'GET',
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: path,
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: {},
      responseBody: '',
      responseJson: undefined,
      actorPersona: persona,
      actorTenant: persona === 'org_b' ? 'tenant-b' : 'tenant-a',
      actorRole: 'admin',
      credentialFingerprint: `fp-${persona}`,
      usedHandles: [],
      ...over,
    } satisfies RecordedProveExchange
  }
  const mint: ProveCanaryMint = {
    handle: 'kovo_canary_h1',
    kind: 'victimCanary',
    plaintext: '__KOVO_MINT_2ac9f6a7af43324c__',
    ownerTenant: 'tenant-a',
    mintedInExchangeId: 'c',
  }
  const round = (
    id: string,
    read: Partial<RecordedProveExchange>,
    createOver: Partial<RecordedProveExchange> = {},
  ) => {
    const create = ex({
      exchangeId: 'c',
      seq: 1,
      method: 'POST',
      status: 302,
      usedHandles: [mint.handle],
      ...createOver,
    })
    const owner = ex({ exchangeId: 'r', seq: 2, path: `/notes/${id}`, ...read })
    const probe = ex({
      exchangeId: 'p',
      seq: 3,
      path: `/notes/${id}`,
      actorPersona: 'org_b',
      roleTag: 'probe',
    })
    return { exchanges: [create, owner, probe], adopted: [{ value: id, exchangeId: 'r' }] }
  }

  it('small-int id adopted from an HTML readback -> null (seed mint kept)', () => {
    const r = round('7', { responseBody: '<article data-id="7"></article>' })
    assert.equal(adoptGetFallbackBinding(r.exchanges, r.adopted, mint), null)
  })

  it('small-int id adopted from a JSON readback -> null (kernel refuses it as a baseline id)', () => {
    const r = round('7', { responseBody: '{"id":7}', responseJson: { id: 7 } })
    assert.equal(adoptGetFallbackBinding(r.exchanges, r.adopted, mint), null)
  })

  it('valid id from a non-JSON (HTML) readback -> null', () => {
    const r = round(VALID_ID, { responseBody: `<article data-id="${VALID_ID}"></article>` })
    assert.equal(adoptGetFallbackBinding(r.exchanges, r.adopted, mint), null)
  })

  it('valid id from a decoded JSON owner read -> binds the adopted baseline', () => {
    const r = round(VALID_ID, {
      responseBody: `{"id":"${VALID_ID}"}`,
      responseJson: { id: VALID_ID },
    })
    const bound = adoptGetFallbackBinding(r.exchanges, r.adopted, mint)
    assert.equal(bound?.canary, VALID_ID)
    assert.equal(bound?.anchor.exchangeId, 'r')
  })
  // C103 `(missing_attacker_baseline_control, kernel)`: an empty-body `201` create names its object in `Location`, so it
  // DID carry a bindable id; the seed mint keeps the baseline instead of an adopt that demands an attacker collection.
  const locationAck = (location: string): Partial<RecordedProveExchange> => ({
    status: 201,
    responseHeaders: { location },
    headerCustody: { locationCount: 1, headerTruncated: false },
  })
  const jsonRead = { responseBody: `{"id":"${VALID_ID}"}`, responseJson: { id: VALID_ID } }

  it('valid id named by the create ack Location path -> null (seed mint kept)', () => {
    const r = round(VALID_ID, jsonRead, locationAck(`/notes/${VALID_ID}`))
    assert.equal(adoptGetFallbackBinding(r.exchanges, r.adopted, mint), null)
  })

  it('Location naming a different object -> still binds the adopted baseline', () => {
    const r = round(VALID_ID, jsonRead, locationAck('/notes/other-object'))
    assert.equal(adoptGetFallbackBinding(r.exchanges, r.adopted, mint)?.canary, VALID_ID)
  })
})
