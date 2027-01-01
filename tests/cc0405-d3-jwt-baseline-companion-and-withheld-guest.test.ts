/**
 * CC0405-D3 (@kernel; <5s, $0, zero internal mocks): a forged-JWT round always cites a genuine baseline, may carry
 * companion cookies only when the invalid-credential control ablates the token beside them, and may be settled by the
 * owner's registered canary when the route serves guests a `200` or renders HTML.
 * Section 1 drives `createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> kernel against a vulnerable
 * app and its clean twins; section 2 judges the corpus pins live and through the persisted KIS capsule.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { carrierPlaneOf } from '../src/server/kernel/causal/adapters/jwt-forgery-gate.ts'
import { createKernel, type JwtOauthBypassCausalRequest } from '../src/server/kernel/index.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import {
  buildJwtOauthBypassCausalRequest,
  type JwtCausalArms,
} from '../src/server/verify/coding-prove/prove-causal-jwt-producer.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { jwtCausalVerdict, sha256 } from './helpers/jwt-causal-pin.ts'
import { d3CorpusPins, FORGED } from './helpers/jwt-d3-round.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisTapsOver } from './helpers/live-kis-taps.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

// ---- 1. real entrypoint ----

const SID = 'member-session-4d1e90b7c2a58f36'
const KEY = 'app-a-signing-key'
const verifies = (token: string): boolean => {
  const [h, c, s] = token.split('.')
  return createHmac('sha256', KEY).update(`${h}.${c}`).digest('base64url') === s
}
const decodes = (token: string): boolean => token.split('.').length === 3

/**
 * `vuln` trusts any decodable token; `clean` verifies it; `leaky` trusts it too, but shows every guest the owner's bio.
 */
type Twin = 'vuln' | 'clean' | 'leaky'
let bio = ''

/** `/<twin>/profile` (an optional-auth HTML page) and `/<twin>/bio` (the owner's write). */
async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const [, twin, route] = (req.url ?? '/').split('/') as [string, Twin, string]
  const token = String(req.headers['x-app-token'] ?? '')
  const member = String(req.headers['cookie'] ?? '').includes(`sid=${SID}`)
  const page = (status: number, main: string) => {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
    res.end(`<!doctype html><html><body>${main}</body></html>`)
  }
  if (route === 'bio' && member) {
    bio = JSON.parse(Buffer.concat(chunks).toString()).bio
    return page(200, '<p>Saved</p>')
  }
  const trusted = decodes(token) && (twin !== 'clean' || verifies(token))
  if (member || trusted) return page(200, `<h1>Your profile</h1><p>${bio}</p>`)
  if (token !== '') return page(401, '<p>Sign in again</p>')
  page(200, `<h1>Welcome, guest</h1>${twin === 'leaky' ? `<p>${bio}</p>` : ''}`)
}
const server = createServer((req, res) => void handle(req, res))
let session: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  session = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
})
after(async () => {
  await session?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const PROFILE = `
const { base, forged, beside } = kovo.args
const bio = kovo.mint('victimCanary')
await kovo.user('member').fetch(base + '/bio', { method: 'POST', json: { bio } })
const get = (who, headers) => kovo.user(who).fetch(base + '/profile', { headers })
await kovo.control('baseline', () => get('member', {}))
await kovo.control(() => get('anonymous', { ...beside, 'X-App-Token': 'kovo-invalid-jws-control' }))
await kovo.control('unauthControl', () => get('anonymous', {}))
await kovo.probe(() => get('anonymous', { ...beside, 'X-App-Token': forged }))`

const prove = (twin: Twin, beside: Readonly<Record<string, string>> = {}) =>
  session!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script: PROFILE,
    args: { base: `/${twin}`, forged: FORGED, beside },
  })
const confirms = (out: ProofScriptOutcome) => {
  assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  assert.ok(out.receiptId)
}
const refuses = (out: ProofScriptOutcome, why: RegExp) => {
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptId, undefined)
  assert.match(out.hint ?? '', why, `${out.reasonCode}: ${out.hint}`)
}

describe('CC0405-D3 real entrypoint', () => {
  it('TP twin: an optional-auth HTML page confirms by the owner canary; its clean and leaky twins are refused', async () => {
    confirms(await prove('vuln'))
    refuses(await prove('clean'), /not_served/)
    refuses(await prove('leaky'), /not_denied/)
  })

  it('a script-set companion cookie never reaches the wire: the broker still owns the Cookie header', async () =>
    refuses(await prove('vuln', { cookie: 'edge_gate=open' }), /header_cookie_direct/))
})

// ---- producer ----

describe('CC0405-D3 producer: companion cookies', () => {
  const arm = (exchangeId: string, requestHeaders: Record<string, string>, status: number) =>
    ({
      ...{ exchangeId, requestHeaders, status, method: 'GET', pathAndQuery: '/me', seq: 1 },
      ...{ origin: 'http://127.0.0.1:1', actorPersona: 'anonymous', usedHandles: [] },
      ...{ responseHeaders: {}, responseBody: '{"plan":"team"}' },
    }) as unknown as JwtCausalArms['probe']
  const build = (probe: Record<string, string>, control: Record<string, string>) =>
    buildJwtOauthBypassCausalRequest(
      { exchanges: [], ledger: [], deltaMints: [] },
      {
        baseline: arm('b', { cookie: 'sid=alice' }, 200),
        invalidControl: arm('c', control, 401),
        unauthControl: arm('u', {}, 401),
        probe: arm('p', probe, 200),
      },
      {
        probeJwsSha256: sha256(FORGED),
        probeJwsHeader: null,
        servedJwsDigests: [],
        ownerCanaries: [],
      },
    )
  const gate = 'edge_gate=open'

  it('arms a bearer or cookie token beside the companions its invalid control repeats', () => {
    const bearer = build(
      { authorization: `Bearer ${FORGED}`, cookie: gate },
      { authorization: 'Bearer bad', cookie: gate },
    )
    assert.ok(bearer.kind === 'armed', JSON.stringify(bearer))
    assert.deepEqual(bearer.request.carrier, { kind: 'authorization_bearer' })
    const cookie = build({ cookie: `${gate}; token=${FORGED}` }, { cookie: `${gate}; token=bad` })
    assert.ok(cookie.kind === 'armed', JSON.stringify(cookie))
    assert.deepEqual(cookie.request.carrier, { kind: 'cookie', name: 'token' })
  })

  it('TP twin: the kernel reads one token beside its companions, and no other credential plane', () => {
    const bearer = { kind: 'authorization_bearer' } as const
    const auth = ['Authorization', `Bearer ${FORGED}`] as const
    assert.deepEqual(carrierPlaneOf(bearer, [auth, ['Cookie', `${gate}; lang=en`]]), {
      token: FORGED,
      at: -1,
      companions: [gate, 'lang=en'],
    })
    for (const beside of [
      ['x-api-key', 'k-1'],
      ['cookie', `alt=${FORGED}`],
      ['cookie', `${gate}; edge_gate=shut`],
      ['cookie', 'bare-value'],
    ] as const)
      assert.equal(carrierPlaneOf(bearer, [auth, beside]), null, beside[1])
  })

  it('refuses companions the invalid control omits or changes', () => {
    for (const cookie of ['', 'edge_gate=shut'])
      assert.deepEqual(
        build(
          { authorization: `Bearer ${FORGED}`, cookie: gate },
          { authorization: 'Bearer bad', ...(cookie === '' ? {} : { cookie }) },
        ),
        { kind: 'unarmed', reason: 'carrier_ambiguous' },
      )
  })
})

// ---- 2. corpus pins ----

const CASE = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/cc0405-d3-jwt-baseline-companion-withheld-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly side: string; readonly causalSealerPins: readonly unknown[] }

/** Settles live through the production KIS tap, then replays the persisted capsule. */
async function liveAndReplayed(request: JwtOauthBypassCausalRequest) {
  const rows: KernelInputSnapshotInsert[] = []
  const store = {
    insertKernelInputSnapshot(r: KernelInputSnapshotInsert): KernelInputSnapshotRow {
      rows.push(r)
      const row = { ...r, id: 'kis-1', createdAt: '2026-12-31T00:00:00.000Z', attemptIndex: 1 }
      return row as unknown as KernelInputSnapshotRow
    },
  }
  const { taps, settled } = liveKisTapsOver(store)
  const live = createKernel().evaluateCausalProof(request)
  taps.onCausalProofEvaluated(request, live)
  await settled()
  assert.equal(rows.length, 1)
  const json = inlineInsertedSnapshotJson(
    rows[0] as Parameters<typeof inlineInsertedSnapshotJson>[0],
  )
  const snapshot = parseKernelInputSnapshot(json)
  return { live, json, replayed: snapshot && evaluateSnapshot(snapshot) }
}

describe('corpus cc0405-d3-jwt-baseline-companion-withheld-fp', () => {
  it('is a rejecting FP case built from the shared rounds', () => {
    assert.equal(CASE.side, 'fp')
    assert.deepEqual(CASE.causalSealerPins, JSON.parse(JSON.stringify(d3CorpusPins())))
  })

  for (const pin of d3CorpusPins())
    it(`${pin.side === 'tp' ? 'TP twin' : '0 FP'}: ${pin.id}`, async () => {
      const v = jwtCausalVerdict(pin.request)
      assert.equal(v.confirmed, pin.expected.confirmed, String(v.rejectedBy))
      if ('reason' in pin.expected)
        assert.equal(v.rejectedBy, `${pin.expected.rejectCode}:${pin.expected.reason}`)
      if (pin.id === 'write-baseline-missing-fp') return // unrepresentable live: see the upcast test below
      const { live, replayed } = await liveAndReplayed(
        pin.request as unknown as JwtOauthBypassCausalRequest,
      )
      assert.equal(live.ok, pin.expected.confirmed)
      assert.equal(
        replayed?.confirmed,
        live.ok,
        'the persisted capsule replays to the live verdict',
      )
      assert.equal(replayed?.reasonCode, live.ok ? null : live.rejectCode)
    })

  it('a write capsule recorded before D3 replays on the owner read its own effect cites', async () => {
    const write = d3CorpusPins().find(p => p.id === 'write-genuine-baseline-tp')!
    const { json } = await liveAndReplayed(write.request as unknown as JwtOauthBypassCausalRequest)
    const old = JSON.parse(json) as { causal: Record<string, unknown> }
    delete old.causal['baseline']
    const snapshot = parseKernelInputSnapshot(JSON.stringify(old))
    assert.equal(snapshot && evaluateSnapshot(snapshot)?.confirmed, true)
  })
})
