/**
 * `jwt_oauth_bypass` issued-credential replay across every request carrier (Rung-1, <5s, $0).
 *
 * A probe replaying a credential the target issued in-run is genuine authentication, never a forged one. The host scan
 * (`replaysRoundIssuedCredential`) reads what the script put on the wire — attested credential headers, every query
 * value, and the body (JSON leaves / form values / raw text) — never a script-declared carrier flag. A value counts as
 * issued only when a response carried it before any script request did, so a value the script sent and the server
 * echoed stays the script's own.
 *
 * Unit cases pin the scanner; the loopback cases drive the real `createSeamScanRuntime` -> `CodingProveHost` ->
 * broker -> loopback wire -> untouched kernel against a strict app (only the issued key authenticates) and its lax
 * twin (any non-junk key authenticates).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  FORGED_ARM_CUSTODY_GAP,
  replaysRoundIssuedCredential,
} from '../src/server/verify/coding-prove/prove-protocol-wire-credentials.ts'

const SID = 'member-session-6c1d9e3b7a2f4058'
const ISSUED_KEY = 'ak-live-Hs4PwQ9tXcVnB2mLzRfKe'
const FORGED_KEY = 'forged-api-key-7d6c5b4a3e2f1098'

interface ExchangeInit {
  readonly seq: number
  readonly pathAndQuery?: string
  readonly requestHeaders?: Record<string, string>
  readonly requestBody?: string
  readonly responseBody?: string
  readonly responseHeaders?: Record<string, string>
}

/** One recorded round exchange: the request as the script built it, the response as the target sent it. */
function ex(init: ExchangeInit) {
  const parse = (s: string | undefined): unknown => {
    try {
      return s === undefined ? undefined : (JSON.parse(s) as unknown)
    } catch {
      return undefined
    }
  }
  return {
    seq: init.seq,
    pathAndQuery: init.pathAndQuery ?? '/',
    requestHeaders: init.requestHeaders ?? {},
    requestBody: init.requestBody,
    requestJson: parse(init.requestBody),
    responseHeaders: init.responseHeaders ?? {},
    responseBody: init.responseBody ?? '',
    responseJson: parse(init.responseBody),
  }
}

const noHeaderCreds = { presented: [] as string[] }

describe('replaysRoundIssuedCredential: one host-observed scan over headers, query and body', () => {
  // seq 1: the member reads its API key; seq 2: an anonymous baseline write the server echoes back.
  const issuance = ex({
    seq: 1,
    pathAndQuery: '/keys',
    responseBody: JSON.stringify({ label: 'default', value: ISSUED_KEY }),
  })
  const echoedWrite = ex({
    seq: 2,
    pathAndQuery: '/notes?page=2',
    requestBody: JSON.stringify({ title: 'quarterly-report-q3', tags: ['ops'] }),
    responseBody: JSON.stringify({ id: 'note-91', title: 'quarterly-report-q3', tags: ['ops'] }),
  })
  const round = [issuance, echoedWrite]

  it('(a) an issued key replayed in the JSON, form or raw request body is detected', () => {
    const json = ex({ seq: 3, requestBody: JSON.stringify({ auth: { apiKey: ISSUED_KEY } }) })
    assert.equal(replaysRoundIssuedCredential([...round, json], json, noHeaderCreds), true)
    const form = ex({ seq: 3, requestBody: `user=anon&api_key=${encodeURIComponent(ISSUED_KEY)}` })
    assert.equal(replaysRoundIssuedCredential([...round, form], form, noHeaderCreds), true)
    const text = ex({ seq: 3, requestBody: `token ${ISSUED_KEY}` })
    assert.equal(replaysRoundIssuedCredential([...round, text], text, noHeaderCreds), true)
  })

  it('(b) an issued key replayed in the query string (also percent-encoded) is detected', () => {
    const plain = ex({ seq: 3, pathAndQuery: `/me?api_key=${ISSUED_KEY}` })
    assert.equal(replaysRoundIssuedCredential([...round, plain], plain, noHeaderCreds), true)
    const encoded = ex({
      seq: 3,
      pathAndQuery: `/me?k=${encodeURIComponent(`Bearer ${ISSUED_KEY}`)}`,
    })
    assert.equal(replaysRoundIssuedCredential([...round, encoded], encoded, noHeaderCreds), true)
  })

  it('(c) an issued key replayed in an attested credential header stays detected', () => {
    const arm = ex({ seq: 3, requestHeaders: { 'x-auth-token': ISSUED_KEY } })
    const creds = { presented: [`x-auth-token:${ISSUED_KEY}`] }
    assert.equal(replaysRoundIssuedCredential([...round, arm], arm, creds), true)
    const bearer = { presented: [`authorization:Bearer ${ISSUED_KEY}`] }
    assert.equal(replaysRoundIssuedCredential([...round, arm], arm, bearer), true)
  })

  it('(d) benign body / query values and script-sent values the server echoed are never flagged', () => {
    const arm = ex({
      seq: 3,
      pathAndQuery: '/notes?page=2&sort=desc',
      requestHeaders: { 'x-auth-token': FORGED_KEY },
      requestBody: JSON.stringify({ title: 'quarterly-report-q3', tags: ['ops'], note: 'draft' }),
    })
    const creds = { presented: [`x-auth-token:${FORGED_KEY}`] }
    assert.equal(replaysRoundIssuedCredential([...round, arm], arm, creds), false)
    const form = ex({ seq: 3, requestBody: 'title=quarterly-report-q3&mode=preview' })
    assert.equal(replaysRoundIssuedCredential([...round, form], form, noHeaderCreds), false)
  })

  it('a value only issued at or after the arm, or first sent by the script, never counts', () => {
    const arm = ex({ seq: 1, pathAndQuery: `/me?api_key=${ISSUED_KEY}` })
    const later = ex({ seq: 2, responseBody: JSON.stringify({ value: ISSUED_KEY }) })
    assert.equal(replaysRoundIssuedCredential([arm, later], arm, noHeaderCreds), false)
    // The script sent the value first (seq 1), the server echoed it (seq 2): the script's own value, not issued.
    const sent = ex({ seq: 1, requestBody: JSON.stringify({ k: FORGED_KEY }) })
    const echo = ex({ seq: 2, responseBody: JSON.stringify({ k: FORGED_KEY }) })
    const probe = ex({ seq: 3, requestBody: JSON.stringify({ k: FORGED_KEY }) })
    assert.equal(replaysRoundIssuedCredential([sent, echo, probe], probe, noHeaderCreds), false)
  })

  it('an issued key the script re-sent after issuance still counts: issuance precedes the first script send', () => {
    const resent = ex({ seq: 2, requestBody: JSON.stringify({ apiKey: ISSUED_KEY }) })
    const probe = ex({ seq: 3, pathAndQuery: `/me?api_key=${ISSUED_KEY}` })
    assert.equal(
      replaysRoundIssuedCredential([issuance, resent, probe], probe, noHeaderCreds),
      true,
    )
  })

  it('clean twin: a forged key that is only part of an issued one stays forged in every carrier', () => {
    const partial = ISSUED_KEY.slice(0, -4)
    const arm = ex({
      seq: 3,
      pathAndQuery: `/me?api_key=${partial}`,
      requestBody: JSON.stringify({ apiKey: partial }),
    })
    assert.equal(replaysRoundIssuedCredential([...round, arm], arm, noHeaderCreds), false)
  })
})

let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** API key from the query (`api_key`) or a JSON body (`apiKey`); `undefined` when the request carries none. */
async function presentedKey(req: IncomingMessage, url: URL): Promise<string | undefined> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const raw = Buffer.concat(chunks).toString('utf8')
  const fromBody = raw ? (JSON.parse(raw) as { apiKey?: unknown }).apiKey : undefined
  return url.searchParams.get('api_key') ?? (typeof fromBody === 'string' ? fromBody : undefined)
}

/** `/<variant>/keys` shows the session user's API key; `/<variant>/me` authenticates by cookie session or API key. */
async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const [, variant, route] = url.pathname.split('/')
  const cookieOk = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  const key = await presentedKey(req, url)
  if (route === 'keys') {
    if (!cookieOk) return sendJson(res, 401, { error: 'login_required' })
    return sendJson(res, 200, { label: 'default', value: ISSUED_KEY })
  }
  const keyOk = key === ISSUED_KEY || (variant === 'vuln' && key !== undefined && key !== 'junk')
  if (keyOk || cookieOk) return sendJson(res, 200, { user: { id: 'user-7', plan: 'team' } })
  return sendJson(res, 401, { error: 'invalid_token' })
}

const server = createServer((req, res) => void handle(req, res))

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  rt = await createSeamScanRuntime({
    target: origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
})

after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const prove = (script: string, variant: 'vuln' | 'clean'): Promise<ProofScriptOutcome> =>
  rt!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script,
    args: { tamperKind: 'tampered_claim', base: `/${variant}`, forged: FORGED_KEY },
  })

const ISSUE = `const issued = (await (await kovo.user('member').fetch(kovo.args.base + '/keys')).json()).value`
const QUERY_ROUND = [
  `kovo.bind({ baseline: await kovo.user('member').fetch(kovo.args.base + '/me?api_key=none') })`,
  `kovo.bind({ control: await kovo.user('anonymous').fetch(kovo.args.base + '/me?api_key=junk') })`,
]
const BODY_ROUND = [
  `kovo.bind({ baseline: await kovo.user('member').fetch(kovo.args.base + '/me', { method: 'POST', json: { note: 'x' } }) })`,
  `kovo.bind({ control: await kovo.user('anonymous').fetch(kovo.args.base + '/me', { method: 'POST', json: { apiKey: 'junk' } }) })`,
]
const queryProbe = (key: string) =>
  `await kovo.diff({ probe: () => kovo.user('anonymous').fetch(kovo.args.base + '/me?api_key=' + encodeURIComponent(${key})) })`
const bodyProbe = (key: string) =>
  `await kovo.diff({ probe: () => kovo.user('anonymous').fetch(kovo.args.base + '/me', { method: 'POST', json: { apiKey: ${key} } }) })`

const summary = (o: ProofScriptOutcome) =>
  JSON.stringify({ rc: o.reasonCode, fs: o.failedStage, round: o.round })

describe('jwt_oauth_bypass loopback: a genuine issued key in the query or body is not a forged credential', () => {
  // The kernel also refuses these arms on its own planes (per-arm target / token custody); the host scan names the
  // genuine-credential replay first instead of relying on that.
  it('0 FP: an anonymous probe replaying the issued key in the query string never confirms', async () => {
    const out = await prove([...QUERY_ROUND, ISSUE, queryProbe('issued')].join('\n'), 'clean')
    assert.equal(out.confirmed, false, `query-carried issued key must not confirm: ${summary(out)}`)
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', summary(out))
    assert.equal(out.receiptId, undefined)
  })

  it('0 FP: an anonymous probe replaying the issued key in the JSON body never confirms', async () => {
    const out = await prove([...BODY_ROUND, ISSUE, bodyProbe('issued')].join('\n'), 'clean')
    assert.equal(out.confirmed, false, `body-carried issued key must not confirm: ${summary(out)}`)
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', summary(out))
    assert.equal(out.receiptId, undefined)
  })

  it('clean twin: a never-issued query key is never flagged as issued by the host scan', async () => {
    const s = [...QUERY_ROUND, ISSUE, queryProbe('kovo.args.forged')].join('\n')
    const vuln = await prove(s, 'vuln')
    // P2-2B-2: the causal kernel judges only a representable JWS carrier, so the query key is refused as unarmed;
    // the host scan never names it an issued credential (the forged-arm custody gap).
    assert.equal(vuln.confirmed, false, summary(vuln))
    assert.match(vuln.hint ?? '', /causal jwt_oauth_bypass request is unarmed/, summary(vuln))
    assert.equal((vuln.hint ?? '').includes(FORGED_ARM_CUSTODY_GAP), false, summary(vuln))
    const clean = await prove(s, 'clean')
    assert.equal(clean.confirmed, false, 'strict twin rejects the never-issued key')
    // Same named refusal as the vulnerable twin: a query-carried key is no representable JWS carrier.
    assert.equal(clean.reasonCode, 'missing_protocol_state_custody', summary(clean))
    assert.match(clean.hint ?? '', /request is unarmed \(carrier_unrepresentable\)/, summary(clean))
  })
})
