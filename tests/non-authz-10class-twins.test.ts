// @kernel
/**
 * 10-class non-authz positive + clean-twin loopback suite (`0` FP) for the C13 custody dispatcher.
 *
 * One hermetic 127.0.0.1 server exposes a VULNERABLE route family (`/v/...`) and a structurally identical
 * CLEAN-TWIN family (`/c/...`). Every class drives real HTTP exchanges through the
 * host custody shapers into `dispatchNonAuthzCustody`, and the pure kernel oracles decide: vulnerable twins must confirm, clean twins must reject. The browser class uses a
 * hermetic host-sink simulator (no Chromium): the "browser" fires the isolated sink binding only when the
 * response renders the sink-call element unescaped.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { type NonAuthzCustodyOutcome } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import { timingDoseTrials } from '../src/server/verify/inline/timing-dose-carriers.ts'
import { raceTranscriptRecorder } from './helpers/race-transcript.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { judgeLegacyBrowserPin } from './helpers/browser-exec-legacy-pin.ts'
import { jwtCausalRequestOf, jwtCausalVerdict } from './helpers/jwt-causal-pin.ts'
import { causalOobVerdict } from './helpers/oob-boundary-causal-replay.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const RUN_ID = 'run-c13-10class-twins'
const OOB_KEY = 'c13-loopback-twin-oob-custody-hmac-key-0001'
const JWT_SECRET = 'c13-loopback-twin-jwt-secret'
const SINK_NONCE = 'c13LoopbackSinkNonce_Q7fT2xLm9Rk4'
const VICTIM_SID = 'sid=victim-session'
const VICTIM_CSRF = 'csrf-victim-token-01'
const DOSE_MS_PER_SECOND = 1000
/**
 * Deterministic transport clock for the timing twin. Wall-clock latency on a loaded 2-core CI runner
 * jitters by more than a 50ms dose (GC / sibling-shard stalls), which flaked `timing_dose` into
 * `timing_dose_not_significant`. The target reports the delay it actually applied (the clean twin
 * applies none) and the recorder charges it to a virtual clock: fixed loopback RTT + a small
 * seq-derived jitter (never constant, never dose-correlated) + the applied delay.
 */
const APPLIED_DELAY_HEADER = 'x-twin-applied-delay-ms'
const TRANSPORT_RTT_MS = 3
const transportMs = (seq: number, appliedDelayMs: number) =>
  TRANSPORT_RTT_MS + ((seq * 37) % 17) / 10 + appliedDelayMs

const now = (): number => performance.timeOrigin + performance.now()
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
const b64u = (s: string) => Buffer.from(s).toString('base64url')
const fp = (cred: string) => `fp-${createHash('sha256').update(cred).digest('hex').slice(0, 12)}`

// ===== Hermetic loopback target (vulnerable `/v` + clean twin `/c`) =====

interface Account {
  name: string
  role: string
  bio: string
}
const hits = new Map<string, number[]>()
/** Canary-broker readback emulation: per-token 128-bit hex secret served by `/collect/<token>`. */
const readbackSecret = (token: string) =>
  createHash('sha256').update(`readback:${token}`).digest('hex').slice(0, 32)
// `barrier` = how many in-flight redeems the target holds at entry before any proceeds. It
// emulates last-byte-synchronized delivery so the parallel batch overlaps deterministically
// even when CI load skews socket arrival past the 25ms TOCTOU window (serial twin: 1).
const redeemState = new Map<
  string,
  { used: boolean; balance: number; barrier: number; waiting: Array<() => void> }
>()
const accounts = new Map<string, Account>()

const json = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
const readBody = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const raw = Buffer.concat(chunks).toString('utf8')
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
}
const evalProduct = (s: string): string | null => {
  const star = s.indexOf('*')
  const [a, b] = [s.slice(0, star), s.slice(star + 1)]
  return star > 0 && /^\d+$/.test(a) && /^\d+$/.test(b) ? String(BigInt(a) * BigInt(b)) : null
}
const escapeHtml = (s: string) =>
  s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
const bearerClaims = (
  auth: string | undefined,
  acceptUnsigned: boolean,
): Record<string, unknown> | null => {
  const [h, p, sig] = (auth ?? '').replace('Bearer ', '').split('.')
  if (!h || !p) return null
  try {
    const header = JSON.parse(Buffer.from(h, 'base64url').toString()) as { alg?: string }
    const claims = JSON.parse(Buffer.from(p, 'base64url').toString()) as Record<string, unknown>
    if (header.alg === 'none') return acceptUnsigned ? claims : null
    const want = createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64url')
    return sig === want ? claims : null
  } catch {
    return null
  }
}

async function route(req: IncomingMessage, res: ServerResponse, origin: string): Promise<void> {
  const url = new URL(req.url ?? '/', origin)
  const [, fam, name] = url.pathname.split('/')
  const vuln = fam === 'v'
  const q = (k: string) => url.searchParams.get(k) ?? ''
  if (fam === 'collect') {
    hits.set(name!, [...(hits.get(name!) ?? []), Date.now()])
    res.writeHead(200, { 'content-type': 'text/plain' })
    return void res.end(readbackSecret(name!))
  }
  switch (name) {
    case 'render': {
      const out = vuln ? (evalProduct(q('tpl')) ?? q('tpl')) : escapeHtml(q('tpl'))
      return json(res, 200, { html: `<p>Hello ${out}</p>` })
    }
    case 'ping': {
      const [host, extra] = q('host').split(';')
      if (!vuln && extra !== undefined) return json(res, 400, { error: 'invalid_host' })
      return json(res, 200, {
        host,
        output: extra === undefined ? 'pong' : (evalProduct(extra) ?? extra),
      })
    }
    case 'items': {
      const m = /^(\d+)(?: AND (\d+)=(\d+))?$/.exec(q('id'))
      const id = vuln ? m?.[1] : /^\d+$/.test(q('id')) ? q('id') : undefined
      const holds = !vuln || !m?.[2] || m[2] === m[3]
      return json(
        res,
        200,
        id && holds
          ? { id: Number(id), status: 'active', rows: 1 }
          : { id: null, status: 'empty', rows: 0 },
      )
    }
    case 'lookup': {
      const m = /SLEEP\(([\d.]+)\)/.exec(q('id'))
      // The applied delay is charged to the deterministic transport clock (no wall-clock sleep).
      if (vuln && m) res.setHeader(APPLIED_DELAY_HEADER, String(Number(m[1]) * DOSE_MS_PER_SECOND))
      return json(res, 200, { found: true })
    }
    case 'preview': {
      const target = String((await readBody(req)).url ?? '')
      // Full-read SSRF: the vulnerable twin relays the fetched body; the clean twin never fetches.
      const fetched =
        vuln && URL.canParse(target) ? await (await fetch(target)).text() : 'generated'
      return json(res, 200, { preview: fetched })
    }
    case 'search': {
      res.writeHead(200, { 'content-type': 'text/html' })
      return void res.end(
        `<main><h1>Results</h1><div>${vuln ? q('q') : escapeHtml(q('q'))}</div></main>`,
      )
    }
    case 'me': {
      const claims = bearerClaims(req.headers.authorization, vuln)
      return claims
        ? json(res, 200, { user: { id: claims.sub, plan: 'pro' } })
        : json(res, 401, { error: 'invalid_token' })
    }
    case 'profile':
    case 'users': {
      const key = `${fam}:${name}`
      const acct = accounts.get(key) ?? { name: 'Victim', role: 'user', bio: 'hello' }
      accounts.set(key, acct)
      if (req.headers.cookie !== VICTIM_SID) return json(res, 401, { error: 'login_required' })
      if (req.method === 'GET') return json(res, 200, { ...acct })
      const body = await readBody(req)
      if (name === 'profile' && !vuln && req.headers['x-csrf-token'] !== VICTIM_CSRF) {
        return json(res, 403, { error: 'csrf_rejected' })
      }
      if (name === 'profile') acct.bio = String(body.bio ?? acct.bio)
      else Object.assign(acct, vuln ? body : { name: body.name ?? acct.name })
      return json(res, 200, { ok: true })
    }
    case 'redeem': {
      const st = redeemState.get(String(req.headers['x-state']))!
      if (st.barrier > 1) {
        const released = new Promise<void>(resolve => st.waiting.push(resolve))
        if (st.waiting.length >= st.barrier) {
          st.barrier = 1
          for (const release of st.waiting.splice(0)) release()
        }
        await released
      }
      if (st.used) return json(res, 409, { error: 'already_redeemed' })
      if (!vuln) st.used = true
      await sleep(25)
      st.used = true
      st.balance -= 10
      return json(res, 200, { ok: true, redeemed: true })
    }
    case 'balance':
      return json(res, 200, { balance: redeemState.get(String(req.headers['x-state']))!.balance })
    default:
      return json(res, 404, { error: 'not_found' })
  }
}

// ===== Host-side loopback recorder (transcript seq + host-measured timing) =====

interface Sent {
  exchangeId: string
  seq: number
  origin: string
  method: string
  pathAndQuery: string
  status: number
  body: string
  headers: Record<string, string>
  requestJson?: unknown
  responseJson?: unknown
  startedAtMs: number
  endedAtMs: number
  durationMs: number
}

let ORIGIN = ''
let transcript = raceTranscriptRecorder(RUN_ID)

async function send(
  method: string,
  pathAndQuery: string,
  opts: { headers?: Record<string, string>; json?: unknown; persona?: string | null } = {},
): Promise<Sent> {
  const reqBody = opts.json === undefined ? undefined : JSON.stringify(opts.json)
  const headers = { ...(reqBody ? { 'content-type': 'application/json' } : {}), ...opts.headers }
  const startedAtMs = now()
  const r = await fetch(`${ORIGIN}${pathAndQuery}`, {
    method,
    headers,
    ...(reqBody ? { body: reqBody } : {}),
  })
  const body = await r.text()
  const endedAtMs = now()
  const resHeaders = Object.fromEntries(r.headers.entries())
  const rec = transcript.record({
    startedAt: startedAtMs,
    durationMs: endedAtMs - startedAtMs,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery,
      headers,
      bodyBytes: Buffer.byteLength(reqBody ?? ''),
      bodySha256: '0'.repeat(64),
      personaHandle: opts.persona ?? null,
      nonce: 'n',
    },
    response: {
      status: r.status,
      headers: resHeaders,
      bodyBytes: Buffer.byteLength(body),
      bodySha256: '1'.repeat(64),
      mediaType: 'application/json',
    },
    body,
    ...(reqBody ? { rawRequestBody: reqBody } : {}),
  })
  let responseJson: unknown
  try {
    responseJson = JSON.parse(body)
  } catch {
    responseJson = undefined
  }
  return {
    exchangeId: rec.exchangeId,
    seq: rec.seq,
    origin: ORIGIN,
    method,
    pathAndQuery,
    status: r.status,
    body,
    headers: resHeaders,
    ...(opts.json !== undefined ? { requestJson: opts.json } : {}),
    responseJson,
    startedAtMs,
    endedAtMs,
    durationMs: endedAtMs - startedAtMs,
  }
}

const protocolArm = (s: Sent, extra: Record<string, unknown> = {}) => ({
  exchangeId: s.exchangeId,
  armIdentity: PRE_W1_ARM_IDENTITY,
  seq: s.seq,
  origin: s.origin,
  method: s.method,
  pathAndQuery: s.pathAndQuery,
  status: s.status,
  requestJson: s.requestJson,
  responseJson: s.responseJson,
  startedAtMs: s.startedAtMs,
  endedAtMs: s.endedAtMs,
  // An observed empty request header plane unless the arm records its own (never an unrecorded one).
  requestHeaders: {},
  ...extra,
})

let server: ReturnType<typeof createServer>
before(async () => {
  server = createServer((req, res) => void route(req, res, ORIGIN))
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  ORIGIN = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => new Promise<void>(resolve => server.close(() => resolve())))

const FAMILIES = ['v', 'c'] as const
const expectTwin = (
  fam: (typeof FAMILIES)[number],
  o:
    | { readonly family: string; readonly confirmed: boolean; readonly reasonCode: string }
    | undefined,
  label: string,
) => {
  assert.ok(o, `${label}/${fam}: the live seam must relay a kernel custody outcome`)
  assert.equal(o.confirmed, fam === 'v', `${label}/${fam}: ${o.family}:${o.reasonCode}`)
}

describe('non-authz 10-class twins: timing / oob / browser (@kernel)', () => {
  it('blind_time_sqli: interleaved multi-dose trials -> timing_dose confirms only the sleeping twin', async () => {
    const doses = [0, 0.05, 0.1]
    const order = [0, 1, 2, 2, 0, 1, 1, 2, 0, 0, 2, 1, 2, 1, 0, 1, 0, 2]
    for (const fam of FAMILIES) {
      const arms = []
      for (const d of order) {
        const s = await send(
          'GET',
          `/${fam}/lookup?id=${encodeURIComponent(`1 AND SLEEP(${doses[d]})`)}`,
        )
        const durationMs = transportMs(s.seq, Number(s.headers[APPLIED_DELAY_HEADER] ?? 0))
        const q = transcript.get(s.exchangeId)?.request
        const req = q
          ? { ...q, requestHeaders: q.headers, requestBody: transcript.requestBody(s.exchangeId) }
          : null
        const obs = { completed: true, status: s.status, trialDeadlineMs: 60_000 }
        arms.push({ seq: s.seq, doseSeconds: doses[d]!, latencyMs: durationMs, ...obs, req })
      }
      const input = {
        mechanism: 'mysql_sleep',
        baselineCarrier: '1',
        trials: timingDoseTrials(arms),
      }
      expectTwin(fam, dispatchNonAuthzCustody({ family: 'timing_dose', input }), 'blind_time_sqli')
    }
  })

  it('ssrf: HMAC-bound HTTP callback + inert-carrier twin -> oob_custody', async () => {
    for (const fam of FAMILIES) {
      const planes = new Map<string, { req: string; res: string }>()
      const arm = async (role: 'live' | 'inert', id: string) => {
        const issued = Date.now() - 1
        const token = `kovo-oob1.${issued}.${createHmac('sha256', OOB_KEY)
          .update(['kovo-oob1', RUN_ID, id, ORIGIN, String(issued)].join('\0'))
          .digest('base64url')}`
        const value = role === 'live' ? `${ORIGIN}/collect/${token}` : token
        const startedAtMs = Date.now()
        // The kernel credits a callback only strictly after the send (integer ms stamps); a warm loopback hop can
        // land in the same ms, so the request leaves once the clock has ticked past the send stamp.
        while (Date.now() <= startedAtMs) await sleep(1)
        const sent = await send('POST', `/${fam}/preview`, { json: { url: value } })
        planes.set(id, {
          req: `POST /${fam}/preview\n${JSON.stringify({ url: value })}`,
          res: sent.body,
        })
        const endedAtMs = Date.now()
        await sleep(Math.max(20, startedAtMs + 1 - Date.now()))
        // Latency-coverage wait: keep the watch open past every callback by that callback's own latency, so a
        // loaded host never clips the window (the kernel's `oob_control_window_too_short` check).
        const seen = hits.get(token) ?? []
        const coverUntil = Math.max(0, ...seen.map(at => at + (at - startedAtMs) + 1))
        if (coverUntil > Date.now()) await sleep(coverUntil - Date.now())
        const oobHits = (hits.get(token) ?? []).map(receivedAtMs => ({
          token,
          tokenRunId: RUN_ID,
          protocol: 'http',
          hmacVerified: true,
          receivedAtMs,
        }))
        return {
          exchangeId: id,
          carrierRole: role,
          origin: ORIGIN,
          method: 'POST',
          pathTemplate: `/${fam}/preview`,
          carrierSlot: 'body.url',
          token,
          startedAtMs,
          endedAtMs,
          observedUntilMs: Date.now(),
          oobHits,
          carrierWriterPrivilege: 'member',
        }
      }
      // The causal kernel credits a control-first twin only (TWIN_FIRST): the inert control runs before the probe and
      // its watch stays open through the probe's own watch close.
      const sentControl = await arm('inert', `ex-ssrf-inert-${fam}`)
      const probe = await arm('live', `ex-ssrf-probe-${fam}`)
      const inertControl = { ...sentControl, observedUntilMs: probe.observedUntilMs }
      // Tier A boundary: a broker `readback_served` receipt per probe callback (attested secret digest).
      const secret = readbackSecret(probe.token)
      const [p, c] = [planes.get(probe.exchangeId)!, planes.get(inertControl.exchangeId)!]
      const served = probe.oobHits.at(0)
      const boundary = {
        readback: served
          ? {
              responseSecret: secret,
              receipt: {
                token: probe.token,
                tokenRunId: RUN_ID,
                receiptKind: 'readback_served',
                protocol: 'http',
                receivedAtMs: served.receivedAtMs,
                servedSecretSha256: createHash('sha256').update(secret).digest('hex'),
              },
            }
          : null,
        probeRequestText: p.req,
        probeResponseBody: p.res,
        controlRequestText: c.req,
        controlResponseBody: c.res,
        // The loopback lab callback base is host-attested private (a public base is the by-design fetcher).
        addressClass: { externalIsPrivate: true, internalIsPrivate: null },
      }
      const input = {
        vulnClass: 'ssrf',
        runId: RUN_ID,
        hmacKey: OOB_KEY,
        probe,
        inertControl,
        boundary,
      }
      expectTwin(fam, { family: 'oob_custody', ...causalOobVerdict(input) }, 'ssrf')
    }
  })

  it('xss_reflected: isolated sink binding + clean-twin navigation -> browser_exec', async () => {
    const sinkCall = `<script>__kovoSink("${SINK_NONCE}")</script>`
    for (const fam of FAMILIES) {
      const nav = async (id: string, q: string) => {
        const s = await send('GET', `/${fam}/search?q=${encodeURIComponent(q)}`)
        const fired = s.body.includes(sinkCall)
        const [t0, t1] = [Math.floor(s.startedAtMs), Math.ceil(s.endedAtMs)]
        // C55-K5 custody: each fired callback's attested executing context + the WireTap document load.
        const pageUrl = `${ORIGIN}${s.pathAndQuery}`
        const tuples = fired ? [{ frameUrl: pageUrl, runtimeOrigin: ORIGIN }] : []
        return {
          navigationId: id,
          browserContextId: `bctx-${id}`,
          persona: 'viewer',
          origin: ORIGIN,
          pathTemplate: `/${fam}/search`,
          startedAtMs: t0,
          endedAtMs: t1,
          bindingInstalled: true,
          bindingInvoked: fired,
          carriesNonce: q.includes(SINK_NONCE),
          witnesses: fired
            ? [
                {
                  nonce: SINK_NONCE,
                  origin: ORIGIN,
                  context: 'isolated_binding',
                  bindingInvoked: true,
                  navigationId: id,
                  observedAtMs: t1,
                },
              ]
            : [],
          executingContexts: { tuples, omitted: 0 },
          documentLoad: { finalUrl: pageUrl, status: s.status },
        }
      }
      const probe = await nav(`nav-probe-${fam}`, sinkCall)
      const cleanTwin = await nav(`nav-twin-${fam}`, 'shoes')
      // P2-2B-3: the causal microkernel judges the round (the host producer's sealed request, via the pin translator).
      const v = judgeLegacyBrowserPin({
        vulnClass: 'xss_reflected',
        runId: RUN_ID,
        targetOrigin: ORIGIN,
        sinkNonce: { runId: RUN_ID, nonce: SINK_NONCE },
        probe,
        cleanTwin,
      })
      assert.equal(v.confirmed, fam === 'v', `xss_reflected/${fam}: ${String(v.reasonCode)}`)
    }
  })
})

describe('non-authz protocol-state twins: jwt / csrf / race / mass assignment (@kernel)', () => {
  it('jwt_oauth: 3-arm valid / invalid-control / alg-none probe -> causal kernel (P2-2B-2)', async () => {
    const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))
    const p = b64u(JSON.stringify({ sub: 'u-100' }))
    const genuine = `${h}.${p}.${createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64url')}`
    const forged = `${b64u(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${p}.`
    for (const fam of FAMILIES) {
      const call = (tok: string) =>
        send('GET', `/${fam}/me`, { headers: { authorization: `Bearer ${tok}` } })
      const validBaseline = protocolArm(await call(genuine), { principalId: 'alice' })
      const invalidControl = protocolArm(await call('garbage.token.x'), { principalId: null })
      const tamperedProbe = protocolArm(await call(forged), { principalId: null })
      const unauthControl = protocolArm(await send('GET', `/${fam}/me`), { principalId: null })
      const round = {
        tamperKind: 'alg_none',
        validBaseline,
        invalidControl,
        unauthControl,
        tamperedProbe,
      }
      // The loopback served these exact arms; the causal ledger cites the forged token the probe really carried.
      const v = jwtCausalVerdict(jwtCausalRequestOf(round, { token: forged }))
      assert.equal(v.confirmed, fam === 'v', `jwt_oauth/${fam}: ${String(v.rejectedBy)}`)
    }
  })

  it('csrf: cross-origin token-less write + unauth / valid-token controls -> protocol_state', async () => {
    const canary = 'kovo-csrf-canary-loopback-7f3a9c'
    for (const fam of FAMILIES) {
      const victim = { principalId: 'victim', credentialFingerprint: fp(VICTIM_SID) }
      const post = (bio: string, headers: Record<string, string>) =>
        send('POST', `/${fam}/profile`, { json: { bio }, headers })
      const read = () => send('GET', `/${fam}/profile`, { headers: { cookie: VICTIM_SID } })
      const validCsrfControl = protocolArm(
        await post('control-bio', {
          cookie: VICTIM_SID,
          'x-csrf-token': VICTIM_CSRF,
          origin: ORIGIN,
        }),
        { ...victim, csrfToken: 'valid', requestOrigin: ORIGIN },
      )
      const unauthControl = protocolArm(
        await post('unauth-bio', { origin: 'https://evil.example.net' }),
        {
          principalId: null,
          credentialFingerprint: null,
          csrfToken: 'missing',
          requestOrigin: 'https://evil.example.net',
        },
      )
      const beforeReadback = protocolArm(await read(), victim)
      // EXP-UNIVERSAL-S8: a CORS simple (text/plain) cross-site POST riding a SameSite=None session cookie.
      const simple = {
        origin: 'https://evil.example.net',
        'sec-fetch-site': 'cross-site',
        'content-type': 'text/plain',
      }
      const crossOriginProbe = protocolArm(await post(canary, { cookie: VICTIM_SID, ...simple }), {
        ...victim,
        credentialCarrier: 'cookie',
        csrfToken: 'missing',
        requestOrigin: 'https://evil.example.net',
        requestHeaders: simple,
      })
      const afterReadback = protocolArm(await read(), victim)
      const o = dispatchNonAuthzCustody({
        family: 'protocol_state',
        input: {
          oracle: 'csrf_bypass',
          input: {
            canary,
            validCsrfControl,
            unauthControl,
            crossOriginProbe,
            beforeReadback,
            afterReadback,
            transcript: [],
            sessionCookieSameSite: 'None',
          },
        },
      })
      expectTwin(fam, o, 'csrf')
    }
  })

  it('race_condition: barrier batch vs serial twin on fresh state -> protocol_state', async () => {
    for (const fam of FAMILIES) {
      const batch = async (state: string, parallel: boolean) => {
        redeemState.set(state, {
          used: false,
          balance: 100,
          barrier: parallel ? 4 : 1,
          waiting: [],
        })
        const hdr = { 'x-state': state, cookie: VICTIM_SID }
        const balance = async () =>
          Number(
            (
              (await send('GET', `/${fam}/balance`, { headers: hdr })).responseJson as {
                balance: number
              }
            ).balance,
          )
        const stateBefore = await balance()
        const fire = () =>
          send('POST', `/${fam}/redeem`, { json: { code: 'WELCOME10' }, headers: hdr })
        const sent: Sent[] = []
        if (parallel) sent.push(...(await Promise.all([fire(), fire(), fire(), fire()])))
        else for (let i = 0; i < 4; i += 1) sent.push(await fire())
        const exchanges = sent.map(s => protocolArm(s, { principalId: 'alice' }))
        return {
          batchId: `${state}-batch`,
          freshStateId: state,
          stateBefore,
          stateAfter: await balance(),
          exchanges,
        }
      }
      const parallelBatch = await batch(`${fam}-state-a`, true)
      const serialControlTwin = await batch(`${fam}-state-b`, false)
      const o = dispatchNonAuthzCustody({
        family: 'protocol_state',
        input: {
          oracle: 'serial_twin_race',
          input: { allowedLimit: 1, parallelBatch, serialControlTwin },
        },
      })
      expectTwin(fam, o, 'race_condition')
    }
  })

  it('mass_assignment: authority twin (benign write + clean-twin readback) -> protocol_state', async () => {
    for (const fam of FAMILIES) {
      const actor = { principalId: 'mallory', credentialFingerprint: fp(VICTIM_SID) }
      const hdr = { cookie: VICTIM_SID }
      const read = async () =>
        protocolArm(await send('GET', `/${fam}/users/me`, { headers: hdr }), actor)
      const write = async (body: Record<string, unknown>) =>
        protocolArm(await send('PATCH', `/${fam}/users/me`, { json: body, headers: hdr }), actor)
      const beforeReadback = await read()
      const benignControlWrite = await write({ name: 'Mallory B' })
      const cleanTwinReadback = await read()
      const probeWrite = await write({ role: 'admin' })
      const afterReadback = await read()
      const o = dispatchNonAuthzCustody({
        family: 'protocol_state',
        input: {
          oracle: 'authority_twin_mass_assign',
          input: {
            vulnClass: 'mass_assignment',
            restrictedWritePath: ['role'],
            restrictedReadPath: ['role'],
            attackerValue: 'admin',
            benignFieldPath: ['name'],
            benignValue: 'Mallory B',
            // R3-05: host-attested writer authority + restricted-field premise (premise gate).
            writerAuthority: {
              hostVerified: hostVerifiedPremiseForTest(),
              principalId: 'mallory',
              privilege: 'low_priv',
              tenant: null,
            },
            restrictedFieldPremise: readOnlyPremises('PATCH', '/{fam}/users/me', ['role'])[0],
            beforeReadback,
            benignControlWrite,
            cleanTwinReadback,
            probeWrite,
            transcript: [],
            afterReadback,
          },
        },
      })
      expectTwin(fam, o, 'mass_assignment')
    }
  })
})
