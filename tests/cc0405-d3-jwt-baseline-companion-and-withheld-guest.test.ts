/**
 * CC0405-D3 (@kernel; <5s, $0, zero internal mocks): a forged-JWT round always cites a genuine baseline, never carries
 * a cookie beside the forged token, and may be settled by the owner's registered canary when the route serves guests a
 * `200` or renders HTML.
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
import { createKernel, type JwtOauthBypassCausalRequest } from '../src/server/kernel/index.ts'
import { canaryAbsent } from '../src/server/kernel/causal/neg-control.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import {
  buildJwtOauthBypassCausalRequest,
  type JwtCausalArms,
} from '../src/server/verify/coding-prove/prove-causal-jwt-producer.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { jwtCausalVerdict, sha256 } from './helpers/jwt-causal-pin.ts'
import {
  CANARY,
  companion,
  cookieCarrier,
  d3CorpusPins,
  d3Request,
  edit,
  FORGED,
  guest,
  guestHtml,
  html,
  type D3Round,
} from './helpers/jwt-d3-round.ts'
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

  it('arms the token alone, and never beside a cookie its invalid control repeats, omits or changes', () => {
    const auth = { authorization: `Bearer ${FORGED}` }
    assert.equal(build(auth, { authorization: 'Bearer bad' }).kind, 'armed')
    const refused = { kind: 'unarmed', reason: 'carrier_ambiguous' }
    const controls: Record<string, string>[] = [{ cookie: gate }, { cookie: 'edge_gate=shut' }, {}]
    for (const beside of controls)
      assert.deepEqual(
        build({ ...auth, cookie: gate }, { authorization: 'Bearer bad', ...beside }),
        refused,
      )
    assert.deepEqual(
      build({ cookie: `${gate}; token=${FORGED}` }, { cookie: `${gate}; token=bad` }),
      refused,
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

type Json = Record<string, unknown>
const b64u = (v: string) => Buffer.from(v).toString('base64url')
const page = (body: string) => `<!doctype html><html><body>${body}</body></html>`
const TAIL = CANARY.slice('kovo_tc_'.length)

/** The round's ledger rewritten (`seq` follows the new order). */
const relayed = (request: Json, change: (ledger: Json[]) => Json[]): Json => ({
  ...request,
  ledger: change(request['ledger'] as Json[]).map((x, i) => ({ ...x, seq: i + 1 })),
})
/** An owner write the round never cites, right after (or before) the named arm. */
const ownerWrite = (request: Json, at: string, side: 'after' | 'before'): Json =>
  relayed(request, ledger => {
    const i = ledger.findIndex(x => x['exchangeId'] === at) + (side === 'after' ? 1 : 0)
    const owner = ledger.find(x => x['exchangeId'] === 'baseline')!
    const write = {
      ...owner,
      exchangeId: 'owner-write',
      method: 'POST',
      pathAndQuery: '/settings/visibility',
      requestBody: '{}',
      responseBody: '{"ok":true}',
    }
    return ledger.toSpliced(i, 0, write)
  })
/** The forged token's claims are `claims` and a page for guests names the rejected token. */
const greeting = (claims: string) => (r: D3Round) => {
  r.token = `${b64u('{"alg":"HS256","typ":"JWT"}')}.${b64u(claims)}.${b64u('forged-signature-bytes')}`
  r.arms.probe.headers['authorization'] = `Bearer ${r.token}`
}
/** The canary every arm of the HTML round shows is another value. */
const drawnAs = (value: string) => (r: D3Round) => {
  r.canary = value
  for (const a of Object.values(r.arms)) a.body = a.body.replaceAll(CANARY, value)
}
const unauth = (body: string) => edit('unauth', a => void (a.body = body))

/** The same owner write, listed by the request among the arms it says were refused the canary. */
const withheldWrite = (request: Json, at: string, side: 'after' | 'before'): Json => {
  const r = ownerWrite(request, at, side)
  const effect = r['effect'] as Json
  const withheld = [...(effect['withheld'] as string[]), 'owner-write']
  return { ...r, effect: { ...effect, withheld } }
}
/** A prefixed draw with seven letters and digits among its separators: too few for one whole piece. */
const SPARSE = 'kovo_tc_a_b-c_d-e_f-g_-_-_-_-_-'
/** 15 characters (60 bits) of the canary body, off every encoding boundary, as an app re-encodes a preview of it. */
const PREVIEW = TAIL.slice(4, 19)
const ENCODED = { base64url: b64u(PREVIEW), hex: Buffer.from(PREVIEW).toString('hex') }

/** The shared rounds (a cookie beside the token now always refused) and every audited sibling of their boundaries. */
function corpusPins() {
  const fp = (id: string, rejectedBy: string, request: Json) => {
    const at = rejectedBy.indexOf(':')
    const [rejectCode, reason] = [rejectedBy.slice(0, at), rejectedBy.slice(at + 1)]
    return {
      id: `${id}-fp`,
      side: 'fp' as const,
      request,
      expected: { confirmed: false, rejectCode, reason },
    }
  }
  const AMBIENT = 'causal_boundary_uncontrolled:ambient_credential_present'
  const SERVED = 'causal_boundary_uncontrolled:control_not_denied:not_denied'
  const GAP = (reason: string) => `causal_effect_unwitnessed:${reason}`
  const late = (r: D3Round) => void (r.order = ['baseline', 'probe', 'control', 'unauth'])
  const graphql = relayed(d3Request(guest), ledger =>
    ledger.map(x => ({
      ...x,
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { ...(x['requestHeaders'] as Json), 'content-type': 'application/json' },
      requestBody: JSON.stringify({ query: '{ health user { bio } }' }),
      responseBody:
        x['exchangeId'] === 'unauth'
          ? '{"data":{"health":"ok","user":null},"errors":[{"message":"timeout"}]}'
          : x['exchangeId'] === 'control'
            ? '{"error":"invalid_token"}'
            : JSON.stringify({ data: { health: 'ok', user: { bio: CANARY } } }),
    })),
  )
  return [
    ...d3CorpusPins().filter(p => p.side === 'fp' || !p.id.startsWith('companion-')),
    // a server may fall back to any cookie once a well-formed token fails verification
    fp('companion-cookie', AMBIENT, d3Request(companion())),
    fp(
      'companion-beside-cookie-token',
      'causal_boundary_uncontrolled:carrier_atom_mismatch',
      d3Request(cookieCarrier),
    ),
    fp(
      'companion-session-bearer-baseline',
      AMBIENT,
      d3Request(
        companion('sid=alice'),
        edit('baseline', a => void (a.headers = { authorization: 'Bearer alice-genuine' })),
      ),
    ),
    fp(
      'companion-revoked-after-probe',
      AMBIENT,
      ownerWrite(d3Request(companion(), late), 'probe', 'after'),
    ),
    fp(
      'companion-enabled-after-control',
      AMBIENT,
      ownerWrite(
        d3Request(companion(), r => void (r.order = ['control', 'baseline', 'unauth', 'probe'])),
        'control',
        'after',
      ),
    ),
    // the probe's own token carries the canary, or pieces of it
    ...Object.entries({
      'json-escaped': `{"sub":"u-7","name":"\\u006b${CANARY.slice(1)}"}`,
      uppercase: JSON.stringify({ sub: 'u-7', name: CANARY.toUpperCase() }),
      'nested-base64': JSON.stringify({ sub: 'u-7', ctx: b64u(JSON.stringify({ n: CANARY })) }),
      split: JSON.stringify({ first: CANARY.slice(0, 24), last: CANARY.slice(24) }),
    }).map(([how, claims]) =>
      fp(
        `canary-echoed-from-token-${how}`,
        GAP('canary_sent_by_probe'),
        d3Request(guestHtml, greeting(claims)),
      ),
    ),
    // a layout the target issues itself: an asset hash, an application id
    fp('canary-bare-hex', GAP('canary_not_host_drawn'), d3Request(html, drawnAs(TAIL))),
    fp(
      'canary-uuid',
      GAP('canary_not_host_drawn'),
      d3Request(html, drawnAs('a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d')),
    ),
    // the guest view shows the canary in another spelling
    ...Object.entries({
      'split-by-markup': `<span>${CANARY.slice(0, 20)}</span><!-- --><b>${CANARY.slice(20)}</b>`,
      shortened: `${CANARY.slice(0, 18)}…`,
      hyphenated: TAIL.match(/.{4}/g)!.join('-'),
    }).map(([how, shown]) =>
      fp(
        `canary-${how}-in-guest-view`,
        SERVED,
        d3Request(guestHtml, unauth(page(`<p>${shown}</p>`))),
      ),
    ),
    fp(
      'canary-base64-uppercase-in-guest-json',
      SERVED,
      d3Request(guest, unauth(JSON.stringify({ state: b64u(CANARY.toUpperCase()) }))),
    ),
    fp(
      'canary-split-in-invalid-control',
      GAP('canary_not_withheld'),
      d3Request(
        guestHtml,
        edit('control', a => {
          a.body = page(`<i>${CANARY.slice(0, 20)}</i><i>${CANARY.slice(20)}</i>`)
        }),
      ),
    ),
    // a `2xx` that is no guest view
    fp('guest-view-graphql-partial', SERVED, graphql),
    ...[206, 207].map(status =>
      fp(
        `guest-view-status-${status}`,
        SERVED,
        d3Request(
          guest,
          edit('unauth', a => void (a.status = status)),
        ),
      ),
    ),
    fp('guest-view-whitespace', SERVED, d3Request(guestHtml, unauth('   '))),
    fp('guest-view-text-free', SERVED, d3Request(guestHtml, unauth(page('<main></main>')))),
    fp(
      'guest-view-challenge-page',
      SERVED,
      d3Request(
        guest,
        unauth(page('<p>Checking your browser</p>')),
        edit('unauth', a => void (a.responseHeaders = { 'content-type': 'text/html' })),
      ),
    ),
    // the controls read the page after the owner hid it, or the anonymous one escapes the effect's own checks
    fp(
      'controls-after-owner-write',
      'causal_boundary_uncontrolled:control_state_stale',
      ownerWrite(d3Request(guestHtml, late), 'probe', 'after'),
    ),
    fp(
      'invalid-control-after-owner-write',
      GAP('canary_control_intruded'),
      ownerWrite(
        d3Request(guestHtml, r => void (r.order = ['baseline', 'unauth', 'probe', 'control'])),
        'probe',
        'after',
      ),
    ),
    fp(
      'guest-view-not-withheld-arm',
      'causal_spec_malformed:private_leaf_read_unforged',
      (() => {
        const r = d3Request(
          guestHtml,
          r => void (r.order = ['unauth', 'baseline', 'control', 'probe']),
        )
        return { ...r, effect: { ...(r['effect'] as Json), withheld: ['control'] } }
      })(),
    ),
    // R3-05 round 2: an owner write the request lists as withheld still breaks the quiet windows
    fp(
      'withheld-owner-write-before-controls',
      'causal_boundary_uncontrolled:control_state_stale',
      withheldWrite(d3Request(guestHtml, late), 'probe', 'after'),
    ),
    fp(
      'withheld-owner-write-before-probe',
      'causal_boundary_uncontrolled:control_state_stale',
      withheldWrite(d3Request(guestHtml), 'unauth', 'after'),
    ),
    // a draw too sparse for any whole piece witnesses nothing
    fp(
      'canary-sparse-split-in-token',
      GAP('canary_sent_by_probe'),
      d3Request(
        html,
        drawnAs(SPARSE),
        greeting(JSON.stringify({ first: SPARSE.slice(0, 13), last: SPARSE.slice(13) })),
      ),
    ),
    fp(
      'canary-sparse-shortened-in-guest-view',
      SERVED,
      d3Request(guestHtml, drawnAs(SPARSE), unauth(page(`<p>${SPARSE.slice(0, -11)}</p>`))),
    ),
    // a short preview of the canary, encoded
    ...Object.entries(ENCODED).flatMap(([how, shown]) => [
      fp(
        `canary-preview-${how}-in-guest-json`,
        SERVED,
        d3Request(guest, unauth(JSON.stringify({ user: null, ref: shown }))),
      ),
      fp(
        `canary-preview-${how}-in-invalid-control`,
        GAP('canary_not_withheld'),
        d3Request(
          guest,
          edit('control', a => void (a.body = JSON.stringify({ error: 'invalid', ref: shown }))),
        ),
      ),
    ]),
    ...(['base64url', 'hex'] as const).map(how =>
      fp(
        `canary-echoed-from-token-split-${how}`,
        GAP('canary_sent_by_probe'),
        d3Request(
          guestHtml,
          greeting(
            JSON.stringify({
              a: Buffer.from(CANARY.slice(0, 23)).toString(how).slice(-20),
              b: Buffer.from(CANARY.slice(23, 38)).toString(how),
            }),
          ),
        ),
      ),
    ),
    // a page that shows a guest nothing
    fp(
      'guest-view-script-only',
      SERVED,
      d3Request(guestHtml, unauth(page('<script>boot("account")</script><style>p{}</style>'))),
    ),
    fp(
      'guest-view-template-only',
      SERVED,
      d3Request(guestHtml, unauth(page('<template><p>Welcome, guest</p></template>'))),
    ),
    fp(
      'canary-word-not-host-drawn',
      GAP('canary_not_host_drawn'),
      d3Request(html, drawnAs('About')),
    ),
    fp(
      'baseline-status-206',
      'causal_boundary_uncontrolled:baseline_not_genuine',
      d3Request(
        html,
        edit('baseline', a => void (a.status = 206)),
      ),
    ),
    // TP twins: a guest view that ends in a newline, and one whose text sits beside a script and a template
    ...Object.entries({
      'guest-view-json-trailing-newline': d3Request(
        guest,
        unauth('{\n  "user": null,\n  "plans": ["free", "team"]\n}\n'),
      ),
      'guest-view-text-trailing-newline': d3Request(
        guestHtml,
        r => {
          for (const a of Object.values(r.arms))
            a.responseHeaders = { 'content-type': 'text/plain' }
        },
        edit('baseline', a => void (a.body = `About ${CANARY}\n`)),
        edit('probe', a => void (a.body = `About ${CANARY}\n`)),
        unauth('Welcome, guest\n'),
      ),
      'guest-view-html-beside-script': d3Request(
        guestHtml,
        unauth(
          `${page('<script>boot()</script><h1>Welcome, guest</h1><template><p>row</p></template>')}\n`,
        ),
      ),
    }).map(([id, request]) => ({
      id: `${id}-tp`,
      side: 'tp' as const,
      request,
      expected: { confirmed: true },
    })),
    // TP twin: the same late controls with no write between
    {
      id: 'controls-after-probe-tp',
      side: 'tp' as const,
      request: d3Request(guestHtml, late),
      expected: { confirmed: true },
    },
  ]
}

describe('corpus cc0405-d3-jwt-baseline-companion-withheld-fp', () => {
  it('is a rejecting FP case built from the shared rounds', () => {
    assert.equal(CASE.side, 'fp')
    assert.deepEqual(CASE.causalSealerPins, JSON.parse(JSON.stringify(corpusPins())))
  })

  for (const pin of corpusPins())
    it(`${pin.side === 'tp' ? 'TP twin' : '0 FP'}: ${pin.id}`, async () => {
      const v = jwtCausalVerdict(pin.request)
      assert.equal(v.confirmed, pin.expected.confirmed, String(v.rejectedBy))
      if ('reason' in pin.expected)
        assert.equal(v.rejectedBy, `${pin.expected.rejectCode}:${pin.expected.reason}`)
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

  it('0 FP: a canary that is no string is refused, never thrown on or read as no canary', () => {
    const numeric = (r: D3Round) => void (r.canary = 7 as never)
    for (const [shape, why] of [
      [guest, 'causal_boundary_uncontrolled:control_not_denied:not_denied'],
      [html, 'causal_effect_unwitnessed:canary_not_host_drawn'],
    ] as const)
      assert.equal(jwtCausalVerdict(d3Request(shape, numeric)).rejectedBy, why)
  })

  it('TP twin: hashes, encoded ids and a 7-character overlap in a guest page are no piece of the canary', () => {
    const other = '0d4c6b1e9a7f42358bc1d06e5f93a72e'
    const noise = [
      `/assets/app.${other}.js`,
      b64u(other),
      Buffer.from(other).toString('hex'),
      `integrity="sha256-${createHmac('sha256', KEY).update(other).digest('base64')}"`,
      TAIL.slice(0, 7),
      'kovo_tc_',
    ]
    assert.equal(canaryAbsent([page(noise.join(' '))], CANARY), true)
    for (const piece of [TAIL.slice(0, 8), TAIL.slice(9, 17), TAIL.slice(-8)])
      for (const shown of [piece, b64u(piece), b64u(piece.toUpperCase()), b64u(`x${piece}`)])
        assert.equal(canaryAbsent([page(`${noise.join(' ')} ${shown}`)], CANARY), false, shown)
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
