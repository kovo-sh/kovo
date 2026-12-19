/**
 * Host-custody CSRF placeholder rehydration on FORM bodies (`FormData` / structured multipart + url-encoded).
 *
 * Failure class: the broker scrubs a rendered page's hidden `<input>` CSRF token to its digest-attested placeholder
 * BEFORE the script reads it, so a script that reads the page with `DOMParser` and submits a `FormData` could only echo
 * the placeholder: a structured multipart body was never rehydrated (`419`), and a page read under ANOTHER persona (a
 * cross-persona probe reusing one page read) carried that persona's placeholder into this persona's submit (`419`).
 *
 * Proven over a REAL `RequestBroker` against a loopback twin (bearer personas + round session jars):
 *   - same persona: an echoed placeholder in a multipart text part rides the wire as the live token (`201`);
 *   - cross persona (`csrf: 'auto'`): a foreign placeholder in the form carrier field carries THIS jar's own token,
 *     never the other principal's (`201`, the twin checks the per-principal token), multipart and url-encoded alike;
 *   - 0% FP: `csrf: 'omit'`, a literal tampered token, a foreign placeholder outside the carrier field, and a persona
 *     with no jar token all stay verbatim on the wire (`419`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { DOMParser } from 'linkedom'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  BrokerMultipartPart,
} from '../src/server/boundary/transport/broker-types.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type TwinScope = { after: (fn: () => void | Promise<void>) => void }
type Seen = { who: string; csrf: string | null; note: string | null; title: string | null }

/**
 * `GET /notes` renders a per-principal hidden `csrf` input in a POST `<form action="/notes">` beside a session cookie;
 * `POST /notes` (multipart or url-encoded, decoded by the Web `Request.formData()` codec) demands `csrf` == that
 * principal's rendered token.
 */
async function startTwin(t: TwinScope): Promise<{ origin: string; seen: Seen[] }> {
  const seen: Seen[] = []
  const page = new Map<string, string>()
  const handler: RequestListener = (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      void (async () => {
        const who = String(req.headers.authorization ?? '')
        if (!who.startsWith('Bearer ')) return void res.writeHead(401).end()
        if (req.method === 'GET') {
          const token = randomBytes(12).toString('hex')
          page.set(who, token)
          res.writeHead(200, {
            'content-type': 'text/html; charset=utf-8',
            'set-cookie': `sid=${randomBytes(8).toString('hex')}; Path=/; HttpOnly; SameSite=Lax`,
          })
          return void res.end(
            `<html><body><form method="post" action="/notes"><input type="hidden" name="csrf" value="${token}">` +
              `<input name="title"><textarea name="note"></textarea></form></body></html>`,
          )
        }
        const form = await new Request('http://twin/notes', {
          method: 'POST',
          headers: { 'content-type': String(req.headers['content-type'] ?? '') },
          body: Buffer.concat(chunks),
        }).formData()
        const field = (name: string): string | null => {
          const v = form.get(name)
          return typeof v === 'string' ? v : null
        }
        const s = { who, csrf: field('csrf'), note: field('note'), title: field('title') }
        seen.push(s)
        const ok = s.csrf !== null && s.csrf === page.get(who)
        res.writeHead(ok ? 201 : 419, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok }))
      })()
    })
  }
  const server = createServer(handler)
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen }
}

const bearer = (handle: string, origin: string): ResolvedPersona =>
  ({
    id: `persona-${handle}`,
    handle,
    roleLabel: 'member',
    tenantRef: `org-${handle}`,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: `tok-${handle}-${randomBytes(6).toString('hex')}`,
    canaryMarkers: [],
  }) as unknown as ResolvedPersona

/** `new FormData()` + `append` text entries, as the sandbox hands them to the broker (structured multipart parts). */
const formDataParts = (fields: Record<string, string>): BrokerMultipartPart[] =>
  Object.entries(fields).map(([name, content]) => ({ name, contentType: 'text/plain', content }))

async function harness(t: TwinScope, runId: string) {
  const twin = await startTwin(t)
  const personas = new Map(['a', 'b', 'c'].map(h => [h, bearer(h, twin.origin)] as const))
  const grant = makeLabGrant(twin.origin, { tier: 3, personas })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const signal = new AbortController().signal
  const send = (persona: string, extra: Partial<BrokerHttpRequest>) =>
    broker.executeHttp(
      {
        origin: twin.origin,
        method: 'GET',
        pathAndQuery: '/notes',
        headers: {},
        persona,
        session: roundSessionBrokerHandle(`${runId}:${persona}`),
        runId,
        followRedirects: false,
        ...extra,
      },
      grant,
      signal,
    )
  /** The page's hidden token as a script reads it with `DOMParser` (the broker's custody placeholder). */
  const pageToken = async (persona: string): Promise<string> => {
    const page = await send(persona, {})
    assert.equal(page.status, 200)
    const doc = new DOMParser().parseFromString(String(page.body ?? ''), 'text/html')
    const token = doc.querySelector('form input[name="csrf"]')?.getAttribute('value') ?? null
    assert.ok(token?.startsWith('[redacted:csrf:'), `custody placeholder, got ${token}`)
    return token
  }
  type Bind = { readonly csrfBind: true } | Record<string, never>
  const auto: Bind = { csrfBind: true }
  const multipart = (persona: string, fields: Record<string, string>, bind: Bind = auto) =>
    send(persona, { method: 'POST', multipartParts: formDataParts(fields), ...bind })
  const urlencoded = (persona: string, fields: Record<string, string>, bind: Bind = auto) =>
    send(persona, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString(),
      ...bind,
    })
  return { twin, pageToken, multipart, urlencoded }
}

const isLive = (v: string | null | undefined): boolean =>
  typeof v === 'string' && v.length > 0 && !v.includes('redacted')

test('same persona: an echoed placeholder in a FormData part rides the wire as the live page token', async t => {
  const { twin, pageToken, multipart } = await harness(t, 'run-formdata-rehydrate-same')
  const token = await pageToken('a')
  const res = await multipart('a', { title: 'hello', csrf: token })
  assert.equal(res.status, 201, JSON.stringify(twin.seen))
  const [wire] = twin.seen
  assert.ok(isLive(wire?.csrf), `live token on the wire, got ${wire?.csrf}`)
  assert.equal(wire?.title, 'hello', 'other parts ride verbatim')
  assert.ok(res.csrfWireCarriers?.includes('form_field'), 'the rehydrated body is a host carrier')
})

test("cross persona: a foreign placeholder in the carrier field carries this jar's own token", async t => {
  const { twin, pageToken, multipart, urlencoded } = await harness(t, 'run-formdata-rehydrate-x')
  const tokenA = await pageToken('a')
  const tokenB = await pageToken('b')
  assert.notEqual(tokenA, tokenB)
  // DOMParser read persona a's page; the FormData submit runs as persona b.
  assert.equal((await multipart('b', { title: 't', csrf: tokenA })).status, 201)
  assert.equal((await urlencoded('b', { title: 't', csrf: tokenA })).status, 201)
  assert.equal(twin.seen.length, 2)
  // The twin accepts only b's own rendered token: b's jar filled the field, never a's value.
  for (const s of twin.seen) assert.ok(s.who.includes('tok-b-') && isLive(s.csrf))
  // A persona whose jar holds no token for the origin binds nothing: the placeholder stays verbatim (fail closed).
  assert.equal((await multipart('c', { title: 't', csrf: tokenA })).status, 419)
  assert.equal(twin.seen.at(-1)?.csrf, tokenA)
})

test('0% FP: csrf omit, literal tamper values and foreign placeholders outside the carrier stay verbatim', async t => {
  const { twin, pageToken, multipart, urlencoded } = await harness(t, 'run-formdata-rehydrate-fp')
  const tokenA = await pageToken('a')
  await pageToken('b')
  const omit = {}
  // `csrf: 'omit'` never rehydrates: own and foreign placeholders reach the wire byte-for-byte.
  assert.equal((await multipart('a', { csrf: tokenA }, omit)).status, 419)
  assert.equal(twin.seen.at(-1)?.csrf, tokenA)
  assert.equal((await multipart('b', { csrf: tokenA }, omit)).status, 419)
  assert.equal(twin.seen.at(-1)?.csrf, tokenA)
  assert.equal((await urlencoded('b', { csrf: tokenA }, omit)).status, 419)
  assert.equal(twin.seen.at(-1)?.csrf, tokenA)
  // A literal tampered token is the script's deliberate value under `csrf: 'auto'` too.
  for (const tamper of ['tampered-token', `${tokenA}x`, '']) {
    assert.equal((await multipart('b', { csrf: tamper })).status, 419)
    assert.equal(twin.seen.at(-1)?.csrf, tamper)
    assert.equal((await urlencoded('b', { csrf: tamper })).status, 419)
    assert.equal(twin.seen.at(-1)?.csrf, tamper)
  }
  // A foreign placeholder in a non-carrier field is never filled (only the binder's own carrier field is).
  assert.equal((await multipart('b', { note: tokenA, csrf: 'tampered-token' })).status, 419)
  assert.equal(twin.seen.at(-1)?.note, tokenA)
})
