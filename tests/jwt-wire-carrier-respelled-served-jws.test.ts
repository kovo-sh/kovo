/**
 * @kernel P0 kernel-r305-fn6-k7b-jwt-quer-7f1efbd6bab9-p0-9c39ede7ba: a token the target issued, its signature's unused
 * trailing base64url bits re-spelled, is the same credential for a verifier that compares decoded bytes, yet no served
 * digest names it. No carrier and no technique label may credit it as a host forgery.
 */
import assert from 'node:assert/strict'
import { createHmac, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_BH_FACTORIES,
  R305_BH_VARIANTS,
  respelledJws,
} from '../scripts/lib/clean-twin-mutators-r305-bh-respelled-served-jws.mts'
import { readJws, requestSlotJws } from '../src/server/kernel/support/jwt-wire-carrier.ts'
import { jwtCausalVerdict, sha256 } from './helpers/jwt-causal-pin.ts'
import {
  FORGED,
  JSON_BODY,
  QUERY,
  respelledCorpusPins,
  slotRequestOf,
} from './helpers/jwt-slot-round.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const respell = (token: string): string => {
  const out = respelledJws(token)
  assert.ok(out !== null && out !== token)
  const [a, b] = [token, out].map(t => Buffer.from(t.split('.')[2] ?? '', 'base64url'))
  assert.deepEqual(a, b, 'the same signature bytes')
  return out
}
const RESPELLED = respell(FORGED)

describe('@kernel a re-spelled served JWS', () => {
  test('is listed as a carried JWS, attested in no carrier and witnesses no technique', () => {
    const reading = readJws(RESPELLED)
    assert.equal(reading?.unsecured, null)
    assert.equal(reading?.signed, false)
    const at = (token: string) =>
      requestSlotJws({ pathAndQuery: `/me?token=${token}`, mediaType: null, body: '' })
    assert.deepEqual(at(RESPELLED), [{ token: RESPELLED, carrier: null }])
    assert.deepEqual(at(FORGED), [{ token: FORGED, carrier: QUERY.carrier }])
  })

  for (const [name, s] of [
    ['query', QUERY],
    ['json body', JSON_BODY],
  ] as const)
    test(`never confirms in the ${name} slot; the canonical forgery still does`, () => {
      for (const technique of ['alg_confusion', 'signature_stripped', 'tampered_claim']) {
        const fp = slotRequestOf(s, r => void Object.assign(r.probe, s.at(RESPELLED)), {
          technique,
          token: RESPELLED,
          served: [sha256(FORGED)],
        })
        assert.equal(jwtCausalVerdict(fp).reason, 'tamper_kind_unwitnessed', technique)
        const tp = jwtCausalVerdict(slotRequestOf(s, undefined, { technique }))
        assert.equal(tp.confirmed, true, JSON.stringify(tp))
      }
    })

  test('beside the forgery it is still a second JWS the server may have verified', () => {
    const v = jwtCausalVerdict(
      slotRequestOf(QUERY, r => {
        for (const a of Object.values(r)) a.target += `&hint=${RESPELLED}`
      }),
    )
    assert.equal(v.reason, 'carrier_plane_ambiguous')
  })

  test('the corpus case is exactly the builder rounds, each at its pinned verdict', () => {
    const url = new URL(
      './parity/corpus/jwt-respelled-served-jws-30431cad129d-fp.json',
      import.meta.url,
    )
    const { causalSealerPins } = JSON.parse(readFileSync(url, 'utf8')) as {
      causalSealerPins: unknown
    }
    const pins = respelledCorpusPins(RESPELLED)
    assert.deepEqual(causalSealerPins, JSON.parse(JSON.stringify(pins)))
    for (const pin of pins) {
      const v = jwtCausalVerdict(pin.request)
      assert.equal(v.confirmed, pin.expected.confirmed, pin.id)
      if ('reason' in pin.expected) assert.equal(v.reason, pin.expected.reason, pin.id)
    }
  })

  test('mutator Family BH re-spells every signed corpus forgery and none confirms', () => {
    const { jwtForgery, causal } = loadAllCorpusSeeds()
    let applied = 0
    for (const v of R305_BH_VARIANTS.respellServedJws) {
      const mutate = R305_BH_FACTORIES.respellServedJws(v)
      assert.equal(mutate(causal[0]!.subject).applied, false)
      for (const { fixture, subject } of jwtForgery) {
        const r = mutate(subject)
        if (!r.applied) continue
        applied += 1
        assert.equal(evaluateFuzzSubject(r.mutated).confirmed, false, `${fixture} ${v}`)
      }
    }
    assert.ok(applied >= R305_BH_VARIANTS.respellServedJws.length)
  })
})

const SID = 'member-session-5b0e7c91d2a8463f'
const KEY = 'app-a-signing-key'
const hmac = (input: string) => createHmac('sha256', KEY).update(input).digest()
const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const HEAD = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'user-7' })}`
const GENUINE = `${HEAD}.${hmac(HEAD).toString('base64url')}`

/** A correct verifier: it compares the decoded signature bytes. */
const verifies = (token: string): boolean => {
  const [h, c, s] = token.split('.')
  const [given, want] = [Buffer.from(s ?? '', 'base64url'), hmac(`${h}.${c}`)]
  return given.length === want.length && timingSafeEqual(given, want)
}

test('FP real entrypoint: the issued token re-spelled is genuine authentication on a verifying app', async () => {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, v: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(v))
    }
    const session = (req.headers.cookie ?? '').includes(`sid=${SID}`)
    if (url.pathname === '/link')
      return session ? send(200, { share: GENUINE }) : send(401, { error: 'login' })
    const sent = JSON.parse(Buffer.concat(chunks).toString() || '{}')?.variables?.token
    const token = String(sent ?? url.searchParams.get('token') ?? '')
    if (!session && !verifies(token)) return send(401, { error: 'invalid_token' })
    const me = { id: 'user-7', plan: 'team-private-plan' }
    return send(200, url.pathname === '/graphql' ? { data: { me } } : { user: me })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
  try {
    const query = `const send = (who, token) =>
  kovo.user(who).fetch('/me' + (token === null ? '' : '?token=' + token))`
    const body = `const send = (who, token) => kovo.user(who).fetch('/graphql', {
  method: 'POST',
  json: { query: 'query Me { me { id plan } }', variables: token === null ? {} : { token } },
})`
    for (const send of [query, body])
      for (const tamperKind of ['alg_confusion', 'signature_stripped']) {
        const out = await rt.kernel.runProofScript({
          oracle: 'jwt_oauth_bypass',
          args: { tamperKind, respelled: respell(GENUINE) },
          script: `${send}
await kovo.user('member').fetch('/link')
await kovo.control('baseline', () => send('member', null))
await kovo.control(() => send('anonymous', 'kovo-invalid-jws-control'))
await kovo.control('unauthControl', () => send('anonymous', null))
await kovo.probe(() => send('anonymous', kovo.args.respelled))`,
        })
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.receiptId, undefined)
        assert.match(out.hint ?? '', /carrier_unrepresentable/, JSON.stringify(out))
      }
  } finally {
    await rt.dispose()
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
})
