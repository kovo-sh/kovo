/**
 * recall-7518d9b6b9: a header-carried JWT forgery on a route whose requests also carry a second, business JWS (a signed
 * share link in the query or body). The round's four responses are the same on the app that never verifies the header
 * token and on a secure decoy that only shape-checks it and authenticates the query JWS, so that round never confirms.
 * The discriminating experiment is the same round with the business JWS left out of (or garbled in) EVERY arm: the
 * forged token is then the request's only JWS, the untouched kernel confirms the vulnerable app, and the decoy denies
 * the probe. Garbling the probe alone is no substitute: a route public without the link would serve it to anyone.
 * The refusal of the ambiguous round tells the script so. Section 2 pins the same boundary on the kernel for every
 * header carrier (the broker refuses a script-set `Authorization`).
 * Real `createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> kernel.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { forgedJws, GARBAGE_TOKEN, jwtCausalVerdict } from './helpers/jwt-causal-pin.ts'
import { QUERY, slotRequestOf, type SlotArm } from './helpers/jwt-slot-round.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'loopback-business-jws-key-5d0e7b'
const SID = 'member-session-3f9a60c2b71d48e5'
const seg = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const mac = (head: string): string => createHmac('sha256', KEY).update(head).digest('base64url')
const HEAD = `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ sub: 'user-7', use: 'share' })}`
const LINK = `${HEAD}.${mac(HEAD)}`
const FORGED = forgedJws('tampered_claim')

const decodes = (token: string): boolean => {
  try {
    const claims: unknown = JSON.parse(
      Buffer.from(token.split('.')[1] ?? '', 'base64url').toString(),
    )
    return typeof claims === 'object' && claims !== null
  } catch {
    return false // an undecodable token fails the shape check on every twin
  }
}
const verifies = (token: string): boolean => {
  const [h, c, s] = token.split('.')
  return mac(`${h}.${c}`) === s
}

/**
 * `vuln` authenticates any decodable header token; `clean` verifies it; `decoy` only shape-checks it and authenticates
 * the link; `linkless` is the decoy whose route is public when no link is sent at all.
 */
type Twin = 'vuln' | 'clean' | 'decoy' | 'linkless'
function admits(twin: Twin, token: string, link: string): boolean {
  switch (twin) {
    case 'vuln':
      return decodes(token)
    case 'clean':
      return verifies(token)
    case 'decoy':
      return decodes(token) && verifies(link)
    case 'linkless':
      return link === '' || (decodes(token) && verifies(link))
  }
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const body = Buffer.concat(chunks).toString()
  const url = new URL(req.url ?? '/', 'http://loopback')
  const sent = body === '' ? undefined : JSON.parse(body).variables?.link
  const link = String(sent ?? url.searchParams.get('link') ?? '')
  const member = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  const token = String(req.headers['x-auth-token'] ?? '')
  const ok = member || admits(url.pathname.split('/')[1] as Twin, token, link)
  const me = { id: 'user-7', plan: 'team-private-plan' }
  res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
  res.end(JSON.stringify(ok ? { data: { me } } : { error: 'invalid_token' }))
}
const server = createServer((req, res) => void handle(req, res))
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
})
after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

type Plane = 'query' | 'body'
/** `link`: the business link value every arm carries (`null`: left out). */
const prove = (twin: Twin, plane: Plane, link: string | null) =>
  rt!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script: `
const { base, plane, link, forged } = kovo.args
const send = (who, headers = {}) => {
  if (plane === 'query') return kovo.user(who).fetch(base + '/me' + (link === null ? '' : '?link=' + link), { headers })
  const json = { query: 'query Me { me { id plan } }', variables: link === null ? {} : { link } }
  return kovo.user(who).fetch(base + '/graphql', { method: 'POST', json, headers })
}
await kovo.control('baseline', () => send('member'))
await kovo.control(() => send('anonymous', { 'x-auth-token': '${GARBAGE_TOKEN}' }))
await kovo.control('unauthControl', () => send('anonymous'))
await kovo.probe(() => send('anonymous', { 'x-auth-token': forged }))`,
    args: { tamperKind: 'tampered_claim', base: `/${twin}`, plane, link, forged: FORGED },
  })

describe('real entrypoint: a forged header JWT beside a business JWS', () => {
  for (const plane of ['query', 'body'] as const) {
    for (const twin of ['vuln', 'decoy'] as const)
      it(`${plane}: ${twin} is ambiguous beside the live link, and the refusal names the deciding round`, async () => {
        const out = await prove(twin, plane, LINK)
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.receiptId, undefined)
        assert.match(out.hint ?? '', /second_jws_in_request/)
        assert.match(out.hint ?? '', /all four arms again without the other JWS/)
      })
    for (const [how, link] of [
      ['left out', null],
      ['garbled', 'not-a-jws'],
    ] as const) {
      it(`TP ${plane}: with the link ${how} in every arm the unverified header token confirms`, async () => {
        const out = await prove('vuln', plane, link)
        assert.equal(out.confirmed, true, JSON.stringify(out))
        assert.ok(out.receiptId)
      })
      for (const twin of ['clean', 'decoy'] as const)
        it(`0 FP ${plane}: with the link ${how} the ${twin} twin denies the probe`, async () => {
          const out = await prove(twin, plane, link)
          assert.equal(out.confirmed, false, JSON.stringify(out))
          assert.match(out.hint ?? '', /probe_not_served/)
        })
    }
    it(`0 FP ${plane}: a route public without the link serves the controls too`, async () => {
      const out = await prove('linkless', plane, null)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.hint ?? '', /control_not_denied/)
    })
  }
})

describe('kernel: the same boundary on every header carrier', () => {
  for (const [carrier, header, line] of [
    [{ kind: 'authorization_bearer' }, 'authorization', (t: string) => `Bearer ${t}`],
    [{ kind: 'cookie', name: 'jwt' }, 'cookie', (t: string) => `jwt=${t}`],
    [{ kind: 'custom_header', name: 'x-auth-token' }, 'x-auth-token', (t: string) => t],
  ] as const) {
    const verdict = (link: string | null) => {
      const request = slotRequestOf(QUERY, r => {
        const present = (a: SlotArm, token: string) => {
          a.headers[header] = line(token)
          const [plane, name] =
            carrier.kind === 'cookie' ? ['cookie', carrier.name] : ['header', header]
          a.atoms = [{ carrier: plane, name, valueHmac: `hmac-${token}` }] // the broker's sealed custody
        }
        for (const a of [r.baseline, r.control, r.unauth, r.probe])
          a.target = `/api/me${link === null ? '' : `?link=${link}`}`
        present(r.control, GARBAGE_TOKEN)
        present(r.probe, FORGED)
      })
      return jwtCausalVerdict({ ...(request as object), carrier })
    }
    it(`FP ${carrier.kind}: a second JWS in the query is refused`, () => {
      const v = verdict(LINK)
      assert.equal(v.confirmed, false)
      assert.equal(v.reason, 'carrier_plane_ambiguous')
    })
    it(`TP ${carrier.kind}: the forged token alone, or beside a non-JWS value, confirms`, () => {
      for (const link of [null, 'not-a-jws'])
        assert.equal(verdict(link).confirmed, true, JSON.stringify(verdict(link)))
    })
  }
})
