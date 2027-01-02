/**
 * P0 systemic-5e1940f007: a genuine token the target issued in an EARLIER round of the run, replayed in a query / body
 * slot or a custom header (the broker refuses a script-set signed `Authorization` / `Cookie` before the wire), is genuine
 * authentication, never a host forgery. Served-JWS custody read only the settling round, so the signature-verifying
 * clean twin confirmed `jwt_oauth_bypass`.
 *
 * Drives the real entrypoint (`createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> kernel). The TP
 * twins keep a real forgery confirming after an earlier round issued a genuine token, and after an earlier round's
 * response merely echoed the forgery the script had sent (an echo is no issuance).
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, beforeEach, describe, test } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { GARBAGE_TOKEN as GARBAGE } from './helpers/jwt-causal-pin.ts'
import { FORGED } from './helpers/jwt-slot-round.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SID = 'member-session-91c4e7a2d8b35f60'
const KEY = 'app-a-signing-key'
const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const signed = (claims: unknown): string => {
  const head = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(claims)}`
  return `${head}.${createHmac('sha256', KEY).update(head).digest('base64url')}`
}
const GENUINE = signed({ sub: 'user-7', scope: 'reader' })
/** The `bearer` persona's own vault token: the target issued it before the run, no response ever serves it. */
const VAULT = signed({ sub: 'user-7', scope: 'session' })

const verifies = (token: string): boolean => {
  const [h, c, s] = token.split('.')
  return createHmac('sha256', KEY).update(`${h}.${c}`).digest('base64url') === s
}
const decodes = (token: string): boolean => {
  try {
    const claims: unknown = JSON.parse(
      Buffer.from(token.split('.')[1] ?? '', 'base64url').toString(),
    )
    return typeof claims === 'object' && claims !== null && 'sub' in claims
  } catch {
    return false // garbage: the lax app refuses an undecodable token too
  }
}

/** `/<variant>/me?token=`, `POST /<variant>/graphql` (`variables.token`); `/link*` issue a token, `/echo` mirrors one. */
async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const body = Buffer.concat(chunks).toString()
  const url = new URL(req.url ?? '/', 'http://loopback')
  const [, variant, route] = url.pathname.split('/')
  const send = (status: number, v: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(typeof v === 'string' ? v : JSON.stringify(v))
  }
  const session =
    (req.headers.cookie ?? '').includes(`sid=${SID}`) ||
    req.headers.authorization === `Bearer ${VAULT}`
  const sentToken = url.searchParams.get('token') ?? ''
  if (route === 'echo') return send(400, { error: `unknown token ${sentToken}` })
  if (route?.startsWith('link')) {
    if (!session) return send(401, { error: 'login' })
    if (route === 'link-cookie')
      return send(200, { ok: true }, { 'set-cookie': `share=${GENUINE}; Path=/none` })
    // The same JSON document, its dots spelled as `\u002e` escapes.
    if (route === 'link-escaped')
      return send(200, `{"share":"${GENUINE.replaceAll('.', '\\u002e')}"}`)
    return send(200, { share: GENUINE })
  }
  const token =
    route === 'graphql'
      ? String(JSON.parse(body || '{}')?.variables?.token ?? '')
      : String(req.headers['x-api-key'] ?? sentToken)
  if (!session && !(variant === 'vuln' ? decodes(token) : verifies(token)))
    return send(401, { error: 'invalid_token' })
  const me = { id: 'user-7', plan: 'team-private-plan' }
  send(200, route === 'graphql' ? { data: { me } } : { user: me })
}
const server = createServer((req, res) => void handle(req, res))
let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
// Each case owns its run: run-wide custody of one case never reaches the next.
beforeEach(async () => {
  await rt?.dispose()
  rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      member: { tenant: 't1', role: 'member', cookies: { sid: SID } },
      bearer: { tenant: 't1', role: 'member', headers: { authorization: `Bearer ${VAULT}` } },
    },
  })
})
after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const prove = (
  script: string,
  variant: 'vuln' | 'clean',
  forged: string,
): Promise<ProofScriptOutcome> =>
  rt!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script,
    args: { tamperKind: 'tampered_claim', base: `/${variant}`, forged },
  })
/** An earlier round of the same run: its own requests only, it proves nothing. */
const earlierRound = async (request: string, variant: 'vuln' | 'clean', forged = FORGED) => {
  const out = await prove(`await ${request}`, variant, forged)
  assert.equal(out.confirmed, false, JSON.stringify(out))
}
const LINK = (route = 'link') => `kovo.user('member').fetch(kovo.args.base + '/${route}')`
const ECHO = `kovo.users.anon.fetch(kovo.args.base + '/echo?token=' + kovo.args.forged)`

const QUERY_SCRIPT = `
const me = kovo.args.base + '/me'
await kovo.control('baseline', () => kovo.user('member').fetch(me))
await kovo.control(() => kovo.users.anon.fetch(me + '?token=${GARBAGE}'))
await kovo.control('unauthControl', () => kovo.users.anon.fetch(me))
await kovo.probe(() => kovo.users.anon.fetch(me + '?token=' + kovo.args.forged))`
const BODY_SCRIPT = `
const send = (who, variables) => kovo.user(who).fetch(kovo.args.base + '/graphql', {
  method: 'POST',
  json: { query: 'query Me { me { id plan } }', variables },
})
await kovo.control('baseline', () => send('member', {}))
await kovo.control(() => send('anonymous', { token: '${GARBAGE}' }))
await kovo.control('unauthControl', () => send('anonymous', {}))
await kovo.probe(() => send('anonymous', { token: kovo.args.forged }))`
const HEADER_SCRIPT = `
const me = kovo.args.base + '/me'
const as = token => ({ headers: { 'x-api-key': token } })
await kovo.control('baseline', () => kovo.user('member').fetch(me))
await kovo.control(() => kovo.users.anon.fetch(me, as('${GARBAGE}')))
await kovo.control('unauthControl', () => kovo.users.anon.fetch(me))
await kovo.probe(() => kovo.users.anon.fetch(me, as(kovo.args.forged)))`

/** What refuses a vault token: the broker attests it in a query and denies it in a header; token custody reads a body. */
const HEADER_DENIED =
  /BROKER_DENIED \(forbidden_header\).*"x-api-key" carries a persona's vault credential/
for (const [slot, script, vaultRefusal] of [
  ['query', QUERY_SCRIPT, /ambient_credential_present/],
  ['body', BODY_SCRIPT, /probe_token_target_served/],
  ['custom header', HEADER_SCRIPT, HEADER_DENIED],
] as const)
  describe(`jwt_oauth_bypass ${slot} carrier: run-wide target-issued token custody`, () => {
    for (const route of ['link', 'link-cookie', 'link-escaped'])
      test(`FP clean twin: a token issued by /${route} in an earlier round is genuine`, async () => {
        await earlierRound(LINK(route), 'clean')
        const out = await prove(script, 'clean', GENUINE)
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.receiptId, undefined)
        assert.match(out.hint ?? '', /probe_token_target_served/, JSON.stringify(out))
      })
    test('FP clean twin: an issued token stays genuine once a later round echoed it', async () => {
      await earlierRound(LINK(), 'clean')
      await earlierRound(ECHO, 'clean', GENUINE)
      const out = await prove(script, 'clean', GENUINE)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.hint ?? '', /probe_token_target_served/, JSON.stringify(out))
    })
    test('FP clean twin: a persona vault token the run never saw served is genuine', async () => {
      const out = await prove(script, 'clean', VAULT)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.receiptId, undefined)
      assert.equal(out.pathTemplate, slot === 'body' ? '/clean/graphql' : '/clean/me')
      assert.match(out.hint ?? '', vaultRefusal, JSON.stringify(out))
    })
    test('TP twin: a forged token confirms after an earlier round issued a genuine one', async () => {
      await earlierRound(LINK(), 'vuln')
      const out = await prove(script, 'vuln', FORGED)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(out.receiptId)
    })
    test('TP twin: a forged token an earlier round sent and saw echoed is still a forgery', async () => {
      await earlierRound(ECHO, 'vuln')
      const out = await prove(script, 'vuln', FORGED)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
  })
