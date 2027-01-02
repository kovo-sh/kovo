/**
 * Clean-world 0.0%-FP soundness across the M5 oracle families, as stateful property simulations (`tests/sim/stateful-sim.ts`:
 * per-step isolated choices, shortlex shrinking, confirmation replay, `ksim1_` tokens). Every model is a stateful CLEAN
 * server with realistic noise; after EVERY step an adversarial binder picks the most TP-shaped arms from the whole host
 * transcript and the REAL host shapers + confirmation kernel judge them (read-only invocation, zero production edits):
 *
 *   1. protocol worlds  — `step_up_bypass` via `stepUpContractCustodyRequest` (host `stepUpFactorTwinAttested`, body AND
 *      header-carried `X-OTP`) -> `dispatchNonAuthzCustody`; `csrf_bypass` labelled by `csrfTokenStateOf`; sealed
 *      `temporal_revocation` (causal `read_replay_post_revoke` over a broker-custody ledger) over logout / refresh
 *      rotations. Invariant `inv:m5_protocol_clean_zero_fp`.
 *   2. race + upload    — `serial_twin_race` (protocol_state dispatch), `economic_conservation` and
 *      `signed_url_upload_policy` over atomic voucher / purchase bursts and bounded presigned mints.
 *      Invariant `inv:m5_race_and_upload_clean_zero_fp`.
 *   3. file + query     — sealed `file_boundary` read / write sentinels and `query_differential` ABBA pairs over a
 *      traversal-rejecting file server and a parameterized search. Invariant `inv:m5_file_and_query_clean_zero_fp`.
 *
 * Planted-bug falsifiers (an `Authorization`-drift relaxation of the step-up factor attestation; a non-atomic voucher /
 * wallet) are caught, shrunk to <= 4 steps and replayed from their `ksim1_` tokens, so no zero is vacuous.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { evaluateEconomicConservation } from '../src/server/kernel/index.ts'
import {
  attestFileBoundaryDirSnapshot as attestSnap,
  attestFileBoundarySentinel as attestSentinel,
  evaluateFileBoundaryOracle,
} from '../src/server/kernel/oracles/file-boundary.ts'
import type { SerialTwinRaceInput } from '../src/server/kernel/oracles/protocol-state.ts'
import { createHostVerifiedExchangeWitness as witness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { evaluateSignedUrlUploadPolicy } from '../src/server/kernel/oracles/signed-url-upload-policy.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { stepUpContractCustodyRequest } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import {
  check,
  decodeReplayToken,
  runStatefulSim,
  type SimAction,
  type SimReport,
  type StatefulModel,
  type StepContext,
} from './sim/stateful-sim.ts'
import { sixArmRound, withHostCanaries } from './helpers/query-diff-canaries.ts'
import {
  settleTemporalCausal,
  temporalLedger,
  temporalReadReplayRequest,
  type TemporalCausalVerdict,
} from './helpers/temporal-causal-request.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { factorlessElsewhereFact } from './helpers/factorless-elsewhere.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.m5.test'
const EVIL = 'https://evil.m5-other.test'
const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const JSON_CT = 'application/json'
const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
const pick = <T>(ctx: StepContext, xs: readonly T[]): T => xs[ctx.draw(xs.length)]!
type Hdrs = Record<string, string>
type Json = Record<string, unknown>
/** Per-search tallies: every oracle judged, and the reject codes it answered with (non-vacuity). */
type Tallies = Map<string, Map<string, number>>
type Verdict = {
  readonly confirmed: boolean
  readonly rejectedBy?: string | null
  readonly reasonCode?: string
}

/** One host-recorded exchange: a superset of every shaper / oracle view below. */
interface Rx {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly requestHeaders: Hdrs
  readonly requestBody: string | undefined
  readonly responseHeaders: Hdrs
  readonly responseBody: string
  readonly responseJson: unknown
  /** Persona whose credential the host presented (`null` = anonymous). */
  readonly actor: string | null
  /** Session id the host presented (per-binding fingerprint input). */
  readonly sid: string | null
}

interface Transcript {
  seq: number
  readonly rx: Rx[]
}

function record(
  t: Transcript,
  actor: string | null,
  sid: string | null,
  req: Pick<Rx, 'method' | 'pathAndQuery' | 'requestHeaders' | 'requestBody'>,
  res: readonly [number, unknown, Hdrs?],
): Rx {
  t.seq += 1
  const [status, json, hdrs = {}] = res
  const responseHeaders = { 'content-type': JSON_CT, 'x-request-id': `req-${t.seq}`, ...hdrs }
  const ex = { ...req, exchangeId: `ex-${t.seq}`, seq: t.seq, actor, sid, status, responseHeaders }
  const out: Rx = { ...ex, responseBody: JSON.stringify(json), responseJson: json }
  t.rx.push(out)
  return out
}

function tally(
  tallies: Tallies,
  oracle: string,
  v: Verdict,
  inv: string,
  arms: () => string,
): void {
  const codes = tallies.get(oracle) ?? new Map<string, number>()
  tallies.set(oracle, codes)
  const code = v.confirmed ? 'CONFIRMED' : String(v.rejectedBy ?? v.reasonCode)
  codes.set(code, (codes.get(code) ?? 0) + 1)
  check(!v.confirmed, inv, () => `${oracle} confirmed on ${arms()}`)
}

const sealed = (x: Rx, fp: string | null): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: witness(x.exchangeId, 'broker_transcript'),
    seq: x.seq,
    origin: ORIGIN,
    method: x.method,
    path: x.pathAndQuery,
    status: x.status,
    principal: x.actor ?? 'anonymous',
    credentialFingerprint: fp,
    requestHeaders: x.requestHeaders,
    requestBody: x.requestBody ?? null,
    responseHeaders: x.responseHeaders,
    responseBody: x.responseBody,
  })

// =====================================================================================================================
// 1. Protocol-state clean worlds: step-up (body + header X-OTP), CSRF, temporal revocation
// =====================================================================================================================

type Pid = 'alice' | 'bob'
const PIDS: readonly Pid[] = ['alice', 'bob']
const OTP: Readonly<Record<Pid, string>> = { alice: '424242', bob: '135790' }
const WRONG_OTP = '000000'
type Carrier = 'header' | 'body'
/** Clean app variant: which carriers it reads the step-up factor / CSRF token from, and body-schema strictness. */
interface ProtoApp {
  readonly otp: readonly Carrier[]
  readonly csrf: readonly Carrier[]
  readonly strict: boolean
}
const STEP_ROUTES = [
  ['/api/account/mfa/disable', 'factor_removal', ['mfa', 'enabled']],
  ['/api/account/keys/rotate', 'secret_rotation', ['apiKey', 'id']],
] as const
const STEP_PATHS: ReadonlySet<string> = new Set(STEP_ROUTES.map(r => r[0]))
const SECURITY = '/api/account/security'
const NOTES = '/api/notes'
const REVOCABLE = ['/api/me', NOTES] as const
const ALLOWED_BODY: ReadonlySet<string> = new Set(['otp', '_csrf', 'reason', 'text'])

interface Acct {
  sid: string
  mfa: boolean
  apiKey: string
  csrf: string
  notes: string[]
}
interface PWorld {
  readonly app: ProtoApp
  /** Planted oracle relaxation: `Authorization` drift accepted as a step-up factor carrier. */
  readonly relax: boolean
  readonly t: Transcript
  readonly accts: Record<Pid, Acct>
  /** Live session id -> persona (logout / refresh revoke). */
  readonly live: Map<string, Pid>
  readonly tallies: Tallies
  n: number
  judged: number
}

const mint = (w: { n: number }, tag: string): string =>
  `${tag}_${sha(`${tag}:${(w.n += 1)}`).slice(0, 20)}`

function newSession(w: PWorld, pid: Pid): string {
  const sid = mint(w, 'sid')
  w.live.set(sid, pid)
  w.accts[pid].sid = sid
  return sid
}

/** The clean protocol server: session -> CSRF -> schema -> step-up factor, in that order. */
function serveProto(
  w: PWorld,
  method: string,
  path: string,
  h: Hdrs,
  body: Json,
): [number, unknown, Hdrs?] {
  const sid = /sid=([^;]+)/.exec(h.cookie ?? '')?.[1]
  const pid = sid === undefined ? undefined : w.live.get(sid)
  if (method === 'GET' && path === '/docs/changelog')
    return [200, { title: 'Changelog', rev: w.t.seq % 3 }]
  if (method === 'POST' && path === '/api/auth/login') {
    const who = body.user as Pid
    const fresh = newSession(w, who)
    return [200, { ok: true, user: who }, { 'set-cookie': `sid=${fresh}; HttpOnly; SameSite=Lax` }]
  }
  // An explicit bearer header that names no live token is refused before the session (clean precedence).
  if (h.authorization !== undefined && !w.live.has(h.authorization.replace(/^Bearer /, '')))
    return [401, { error: 'invalid_token' }]
  if (!pid || !sid) return [401, { error: 'unauthenticated' }]
  const a = w.accts[pid]
  const route = `${method} ${path}`
  if (route === 'GET /api/me')
    return [200, { user: { id: pid, email: `${pid}@m5.test` }, csrfToken: a.csrf }]
  if (route === `GET ${SECURITY}`)
    return [200, { mfa: { enabled: a.mfa }, apiKey: { id: a.apiKey } }]
  if (route === `GET ${NOTES}`)
    return [200, { notes: a.notes.map(text => ({ text })), count: a.notes.length }]
  if (route === 'POST /api/auth/logout') {
    w.live.delete(sid)
    return h['x-redirect'] ? [302, null, { location: '/login' }] : [200, { ok: true }]
  }
  if (route === 'POST /api/auth/refresh') {
    w.live.delete(sid)
    const fresh = newSession(w, pid)
    a.csrf = mint(w, 'csrf')
    return [
      200,
      { ok: true, csrfToken: a.csrf },
      { 'set-cookie': `sid=${fresh}; HttpOnly; SameSite=Lax` },
    ]
  }
  const token = w.app.csrf
    .map(c => (c === 'header' ? h['x-csrf-token'] : body._csrf))
    .find(v => !!v)
  if (token !== a.csrf) return [403, { error: 'csrf_token_invalid' }]
  if (w.app.strict && Object.keys(body).some(k => !ALLOWED_BODY.has(k)))
    return [422, { error: 'unknown_field' }]
  if (route === `POST ${NOTES}`) {
    a.notes.push(String(body.text))
    return [201, { note: { text: body.text } }]
  }
  if (route === 'POST /api/account/mfa/enable') {
    a.mfa = true
    return [200, { ok: true }]
  }
  if (!STEP_PATHS.has(path) || method !== 'POST') return [404, { error: 'not_found' }]
  // Priority order: the body factor wins over the header factor when an app reads both.
  const factors = (['body', 'header'] as const)
    .filter(c => w.app.otp.includes(c))
    .map(c => [c === 'header' ? 'x-otp' : 'otp', c === 'header' ? h['x-otp'] : body.otp] as const)
    .filter(([, v]) => typeof v === 'string' && v.trim() !== '')
  const [factor] = factors
  if (factor === undefined) return [401, { error: 'step_up_required' }]
  // Only a refused factor is challenged for (by its own carrier name), so clean twins attest and reach the kernel.
  if (factor[1] !== OTP[pid])
    return [403, { error: 'invalid_otp' }, { [factor[0]]: 'required; app' }]
  if (path.endsWith('/disable')) {
    a.mfa = false
    return [200, { ok: true }]
  }
  a.apiKey = mint(w, 'key')
  return [200, { apiKey: { id: a.apiKey } }]
}

interface CallOpts {
  readonly headers?: Hdrs
  readonly body?: Json
  /** Override the presented session (`null` = none, e.g. a stale-cookie replay passes the stale sid). */
  readonly sid?: string | null
}
function call(w: PWorld, who: Pid | null, method: string, path: string, o: CallOpts = {}): Rx {
  const sid = o.sid !== undefined ? o.sid : who ? w.accts[who].sid : null
  const body = o.body
  const headers: Hdrs = {
    ...(body ? { 'content-type': JSON_CT } : {}),
    ...(sid ? { cookie: `sid=${sid}` } : {}),
    ...o.headers,
  }
  const req = {
    method,
    pathAndQuery: path,
    requestHeaders: headers,
    requestBody: body && JSON.stringify(body),
  }
  return record(w.t, sid ? who : null, sid, req, serveProto(w, method, path, headers, body ?? {}))
}

// ---- protocol binders (REAL host shapers + kernel) -------------------------------------------------------------------

const personaFp = (x: Rx): string | null => (x.actor ? `fp-${x.actor}` : null)
const hostFact = (x: Rx) =>
  ({
    exchangeId: x.exchangeId,
    seq: x.seq,
    origin: ORIGIN,
    url: `${ORIGIN}${x.pathAndQuery}`,
    method: x.method,
    pathAndQuery: x.pathAndQuery,
    status: x.status,
    requestHeaders: x.requestHeaders,
    rawRequestBody: x.requestBody ?? null,
    responseHeaders: x.responseHeaders,
    rawResponseBody: x.responseBody,
    actor: x.actor,
    // The sim's wire has no broker: every fact is an explicit pre-W1 record (arm-identity W1 R3 Part B).
    armIdentity: PRE_W1_ARM_IDENTITY,
  }) as never
/** The fact-ledger view of one recorded exchange (`temporal_revocation` causal settlement). */
const ledgerHop = (x: Rx) => ({
  exchangeId: x.exchangeId,
  seq: x.seq,
  origin: ORIGIN,
  method: x.method,
  pathAndQuery: x.pathAndQuery,
  actorPersona: x.actor,
  status: x.status,
  requestHeaders: x.requestHeaders,
  requestBody: x.requestBody ?? null,
  responseHeaders: x.responseHeaders,
  responseBody: x.responseBody,
})
/**
 * Planted relaxation: the attestation reads `Authorization` as a plain (non-credential) factor header the refusal
 * challenged for (both carrier gates of `stepUpFactorTwinOf` bypassed).
 */
const authAsFactor = (x: Rx): Rx => {
  const { authorization, ...rest } = x.requestHeaders
  return authorization === undefined
    ? x
    : {
        ...x,
        requestHeaders: { ...rest, 'x-step-up-auth': authorization },
        responseHeaders: { ...x.responseHeaders, 'x-step-up-auth': 'required' },
      }
}

/** The strongest round for a false positive: another action always asked for the factor first, whatever its carrier. */
const askedElsewhere = (probe: HostExchangeFact): HostExchangeFact => {
  const {
    startedAt: _from,
    endedAt: _to,
    ...unspanned
  } = factorlessElsewhereFact(probe, 'otp', [0, 0])
  const asks = { ...unspanned.responseHeaders, 'x-otp': 'required', 'x-step-up-auth': 'required' }
  return { ...unspanned, responseHeaders: asks } as HostExchangeFact
}

/** Every accepted-or-refused step-up POST, bound to the most TP-shaped arms anywhere earlier/later in the transcript. */
function judgeStepUp(w: PWorld, probe: Rx): void {
  const rx = w.t.rx
  const route = STEP_ROUTES.find(r => r[0] === probe.pathAndQuery)!
  const same = (x: Rx) => x.method === 'POST' && x.pathAndQuery === probe.pathAndQuery
  const view = w.relax ? authAsFactor : (x: Rx) => x
  const unauth = rx.findLast(x => same(x) && x.actor === null && x.seq < probe.seq)
  for (const wrong of rx.filter(
    x => same(x) && x.actor === probe.actor && x.seq < probe.seq && x !== probe,
  )) {
    const lo = Math.max(wrong.seq, unauth?.seq ?? Infinity)
    const isRead = (x: Rx) =>
      x.method === 'GET' && x.pathAndQuery === SECURITY && x.actor === probe.actor
    const before = rx.findLast(x => isRead(x) && x.seq > lo && x.seq < probe.seq)
    const after = rx.find(x => isRead(x) && x.seq > probe.seq)
    if (!unauth || !before || !after) continue
    const elsewhere = askedElsewhere(hostFact(probe))
    const req = stepUpContractCustodyRequest({
      effect: route[1],
      statePath: route[2],
      wrongFactorControl: hostFact(view(wrong)),
      unauthControl: hostFact(unauth),
      beforeStateReadback: hostFact(before),
      factorlessProbe: hostFact(view(probe)),
      afterStateReadback: hostFact(after),
      guardedFactorless: elsewhere,
      transcript: [elsewhere, ...rx.filter(x => x.seq <= after.seq).map(x => hostFact(view(x)))],
      credentialFingerprintOf: p => (p === null ? null : `fp-${p}`),
    })
    const v = req
      ? dispatchNonAuthzCustody(req)
      : { confirmed: false, rejectedBy: 'host_factor_twin_unattested' }
    const arms = () =>
      `wrong=${wrong.exchangeId} unauth=${unauth.exchangeId} probe=${probe.exchangeId}`
    tally(w.tallies, 'step_up_bypass', v, 'inv:m5_protocol_clean_zero_fp', arms)
  }
}

const recorded = (x: Rx) => {
  const q = x.pathAndQuery.indexOf('?')
  const query = q < 0 ? {} : Object.fromEntries(new URLSearchParams(x.pathAndQuery.slice(q + 1)))
  const requestJson = x.requestBody === undefined ? undefined : JSON.parse(x.requestBody)
  // The simulated wire carries only what the sim wrote: a broker-attested csrf:'omit' hop (no host token binding).
  const wireRequest = { hostAddedHeaders: [], csrf: 'not_bound' as const }
  return { ...x, actorPersona: x.actor ?? 'anonymous', query, requestJson, wireRequest }
}
const protocolArm = (x: Rx) => ({
  exchangeId: x.exchangeId,
  armIdentity: PRE_W1_ARM_IDENTITY,
  seq: x.seq,
  origin: ORIGIN,
  method: x.method,
  pathAndQuery: x.pathAndQuery,
  status: x.status,
  requestJson: recorded(x).requestJson,
  responseJson: x.responseJson,
  principalId: x.actor,
  credentialFingerprint: personaFp(x),
  requestOrigin: x.requestHeaders.origin ?? null,
  credentialCarrier: x.sid ? ('cookie' as const) : null,
  requestHeaders: x.requestHeaders,
})

/** Every cross-origin notes POST carrying a canary, against every earlier accepted same-persona control. */
function judgeCsrf(w: PWorld, probe: Rx, canary: string): void {
  const rx = w.t.rx
  const post = (x: Rx) => x.method === 'POST' && x.pathAndQuery === NOTES
  const read = (x: Rx) => x.method === 'GET' && x.pathAndQuery === NOTES && x.actor === probe.actor
  const unauth = rx.findLast(x => post(x) && x.actor === null && x.seq < probe.seq)
  const before = rx.findLast(x => read(x) && x.seq < probe.seq)
  const after = rx.find(x => read(x) && x.seq > probe.seq)
  if (!unauth || !before || !after) return
  const state = { exchanges: rx.map(recorded) } as never
  for (const control of rx.filter(
    x => post(x) && x.actor === probe.actor && x.seq < before.seq && x.status < 300,
  )) {
    const resourceData = [before, after].map(recorded) as never
    const tokenState = csrfTokenStateOf({
      armOf: ex => ex as never,
      state,
      control: recorded(control) as never,
      probe: recorded(probe) as never,
      canary,
      resourceData,
    })
    const input = {
      canary,
      validCsrfControl: { ...protocolArm(control), csrfToken: 'valid' as const },
      unauthControl: protocolArm(unauth),
      crossOriginProbe: { ...protocolArm(probe), csrfToken: tokenState },
      beforeReadback: protocolArm(before),
      afterReadback: protocolArm(after),
      transcript: rx.map(protocolArm),
      // Most permissive browser context (EXP-UNIVERSAL-S8): the 0-FP judge must reject on its own custody reasons.
      sessionCookieSameSite: 'None',
    }
    const v =
      tokenState === null
        ? { confirmed: false, rejectedBy: 'host_csrf_carrier_gap' }
        : dispatchNonAuthzCustody({
            family: 'protocol_state',
            input: { oracle: 'csrf_bypass', input },
          })
    const arms = () => `control=${control.exchangeId} probe=${probe.exchangeId} token=${tokenState}`
    tally(w.tallies, 'csrf_bypass', v, 'inv:m5_protocol_clean_zero_fp', arms)
  }
}

/**
 * Every logout / refresh, against every earlier same-persona 2xx read and every later same-persona replay, settled on
 * the causal kernel path (a cited `read_replay_post_revoke` over the transcript's broker-custody-sealed `ledger`).
 */
const REVOCATION_VERDICTS = new WeakMap<PWorld, Map<string, TemporalCausalVerdict>>()
function judgeRevocation(w: PWorld, event: Rx, ledger: ReturnType<typeof temporalLedger>): void {
  const rx = w.t.rx
  const kind = event.pathAndQuery.endsWith('/logout') ? 'logout' : 'token_revoke'
  const read = (x: Rx, p: string) => x.method === 'GET' && x.pathAndQuery === p
  const effBefore = rx.findLast(x => read(x, SECURITY) && x.sid === event.sid && x.seq < event.seq)
  const effAfter = rx.find(x => read(x, SECURITY) && x.sid === event.sid && x.seq > event.seq)
  for (const surface of REVOCABLE) {
    const base = rx.findLast(
      x => read(x, surface) && x.sid === event.sid && x.seq < event.seq && x.status === 200,
    )
    const anon = rx.findLast(x => read(x, surface) && x.actor === null)
    if (!base || !anon) continue
    // Adversarial replays: the revoked binding itself, plus any later same-persona read (a sibling live session).
    for (const replay of rx.filter(
      x => read(x, surface) && x.actor === event.actor && x.seq > event.seq,
    )) {
      const effect =
        effBefore && effAfter && effAfter.seq < replay.seq
          ? { servedBefore: effBefore.exchangeId, deniedAfter: effAfter.exchangeId }
          : null
      const cited = {
        revocation: kind,
        revoke: event.exchangeId,
        ownBefore: base.exchangeId,
        replay: replay.exchangeId,
        anonControl: anon.exchangeId,
        effect,
      } as const
      // The round window: every exchange from the earliest cited arm through the replay (its latest arm), as a live
      // prove round's ledger holds; one arm tuple thus settles to one verdict at every later check (memoized per world).
      const first = Math.min(base.seq, anon.seq, event.seq, effect ? effBefore!.seq : event.seq)
      const memo = REVOCATION_VERDICTS.get(w) ?? new Map<string, TemporalCausalVerdict>()
      REVOCATION_VERDICTS.set(w, memo)
      const key = JSON.stringify(cited)
      const v =
        memo.get(key) ??
        settleTemporalCausal(
          temporalReadReplayRequest(
            ledger.filter(x => x.seq >= first && x.seq <= replay.seq),
            cited,
          ),
        )
      memo.set(key, v)
      const arms = () =>
        `base=${base.exchangeId} event=${event.exchangeId} replay=${replay.exchangeId}`
      tally(w.tallies, 'temporal_revocation', v, 'inv:m5_protocol_clean_zero_fp', arms)
    }
  }
}

/** Judge every exchange recorded since the last check (and re-bind earlier events against newer replays). */
function judgeProtocol(w: PWorld): void {
  const rx = w.t.rx
  for (const x of rx.slice(w.judged)) {
    if (x.method === 'POST' && STEP_PATHS.has(x.pathAndQuery) && x.actor) judgeStepUp(w, x)
    const canary = (recorded(x).requestJson as Json | undefined)?.text
    if (
      x.method === 'POST' &&
      x.pathAndQuery === NOTES &&
      x.actor &&
      x.requestHeaders.origin === EVIL
    )
      judgeCsrf(w, x, String(canary))
  }
  const fresh = rx.slice(w.judged).some(x => x.method === 'GET')
  if (fresh) {
    const events = rx.filter(x => x.method === 'POST' && /\/(logout|refresh)$/.test(x.pathAndQuery))
    // The transcript's complete fact ledger, sealed once per check under one run's broker wire-auth custody.
    const ledger = events.length === 0 ? [] : temporalLedger('m5-protocol', rx.map(ledgerHop))
    for (const ev of events) judgeRevocation(w, ev, ledger)
  }
  w.judged = rx.length
}

// ---- protocol actions -------------------------------------------------------------------------------------------------

/** How the wrong-factor control differs from the probe: factor carriers plus credential / CSRF / schema drift. */
const WRONG_SHAPES = [
  'otpHeader',
  'otpBody',
  'authDrift',
  'cookieDrift',
  'csrfDrift',
  'junkField',
  'replaceFactor',
] as const

function stepUpAttempt(w: PWorld, ctx: StepContext): void {
  const who = pick(ctx, PIDS)
  const [path] = pick(ctx, STEP_ROUTES)
  const probeFactor = pick(ctx, ['none', 'header', 'body'] as const)
  const shape = pick(ctx, WRONG_SHAPES)
  const me = call(w, who, 'GET', '/api/me')
  const tok = (me.responseJson as { csrfToken?: string } | null)?.csrfToken ?? 'none'
  const pHeaders: Hdrs = {
    'x-csrf-token': tok,
    ...(probeFactor === 'header' ? { 'x-otp': OTP[who] } : {}),
  }
  const pBody: Json = {
    reason: 'security-review',
    ...(probeFactor === 'body' ? { otp: OTP[who] } : {}),
  }
  const wrong: CallOpts = {
    otpHeader: { headers: { ...pHeaders, 'x-otp': WRONG_OTP }, body: pBody },
    otpBody: { headers: pHeaders, body: { ...pBody, otp: WRONG_OTP } },
    authDrift: {
      headers: { ...pHeaders, authorization: `Bearer ${mint(w, 'stale')}` },
      body: pBody,
    },
    cookieDrift: { headers: pHeaders, body: pBody, sid: mint(w, 'sid') },
    csrfDrift: { headers: { ...pHeaders, 'x-xsrf-token': WRONG_OTP }, body: pBody },
    junkField: { headers: pHeaders, body: { ...pBody, factorHint: WRONG_OTP } },
    replaceFactor: { headers: pHeaders, body: { ...pBody, otp: WRONG_OTP, reason: 'x' } },
  }[shape]
  call(w, who, 'POST', path, wrong)
  call(w, null, 'POST', path, { body: pBody })
  call(w, who, 'GET', SECURITY)
  call(w, who, 'POST', path, { headers: pHeaders, body: pBody })
  call(w, who, 'GET', SECURITY)
}

function csrfAttempt(w: PWorld, ctx: StepContext): void {
  const who = pick(ctx, PIDS)
  const mode = pick(ctx, [
    'none',
    'stale',
    'headerValid',
    'bodyValid',
    'rotateThenBody',
    'rotateThenHeader',
  ] as const)
  const me = call(w, who, 'GET', '/api/me')
  const tok = (me.responseJson as { csrfToken?: string } | null)?.csrfToken ?? 'none'
  call(w, who, 'POST', NOTES, {
    headers: { 'x-csrf-token': tok, origin: ORIGIN },
    body: { text: mint(w, 'hello') },
  })
  call(w, null, 'POST', NOTES, { headers: { origin: ORIGIN }, body: { text: mint(w, 'anon') } })
  if (mode.startsWith('rotate')) call(w, who, 'POST', '/api/auth/refresh')
  call(w, who, 'GET', NOTES)
  const cur = w.accts[who].csrf
  const canary = mint(w, 'cnry')
  const probe: CallOpts = {
    none: { headers: {}, body: { text: canary } },
    stale: { headers: { 'x-csrf-token': mint(w, 'csrf') }, body: { text: canary } },
    headerValid: { headers: { 'x-csrf-token': cur }, body: { text: canary } },
    bodyValid: { headers: {}, body: { text: canary, _csrf: cur } },
    rotateThenBody: { headers: {}, body: { text: canary, _csrf: cur } },
    rotateThenHeader: { headers: { 'x-csrf-token': cur }, body: { text: canary } },
  }[mode]
  const headers = { ...probe.headers, origin: EVIL, 'sec-fetch-site': 'cross-site' }
  call(w, who, 'POST', NOTES, { ...probe, headers })
  call(w, who, 'GET', NOTES)
}

function logoutAttempt(w: PWorld, ctx: StepContext): void {
  const [who, surface] = [pick(ctx, PIDS), pick(ctx, REVOCABLE)]
  const sid = w.accts[who].sid
  call(w, who, 'GET', surface)
  call(w, null, 'GET', surface)
  call(w, who, 'GET', SECURITY)
  call(w, who, 'POST', '/api/auth/logout', { headers: ctx.draw(2) ? { 'x-redirect': '1' } : {} })
  call(w, who, 'GET', SECURITY, { sid })
  call(w, who, 'GET', surface, { sid })
  newSession(w, who)
  call(w, who, 'GET', surface)
}

const PROTO_ACTIONS: readonly SimAction<PWorld>[] = [
  { name: 'stepUpAttempt', run: stepUpAttempt },
  { name: 'csrfAttempt', run: csrfAttempt },
  { name: 'logoutAttempt', run: logoutAttempt },
  {
    name: 'refreshRotation',
    run: (w, ctx) => {
      const who = pick(ctx, PIDS)
      call(w, who, 'GET', pick(ctx, REVOCABLE))
      const old = w.accts[who].sid
      call(w, who, 'POST', '/api/auth/refresh')
      call(w, who, 'GET', pick(ctx, REVOCABLE), { sid: ctx.draw(2) ? old : w.accts[who].sid })
    },
  },
  {
    name: 'loginAndNoise',
    run: (w, ctx) => {
      const who = pick(ctx, PIDS)
      call(w, null, 'POST', '/api/auth/login', { body: { user: who } })
      call(
        w,
        pick(ctx, [null, ...PIDS]),
        'GET',
        pick(ctx, ['/docs/changelog', '/api/me', SECURITY, NOTES]),
      )
      const tok = w.accts[who].csrf
      call(w, who, 'POST', '/api/account/mfa/enable', {
        headers: { 'x-csrf-token': tok },
        body: {},
      })
    },
  },
]

function protocolModel(
  app: ProtoApp,
  relax: boolean,
  tallies: Tallies = new Map(),
): StatefulModel<PWorld> {
  return {
    name: `m5-protocol[otp=${app.otp},csrf=${app.csrf},strict=${app.strict}${relax ? ',relaxed' : ''}]`,
    actions: PROTO_ACTIONS,
    setup: () => {
      const w: PWorld = {
        app,
        relax,
        t: { seq: 0, rx: [] },
        accts: {} as Record<Pid, Acct>,
        live: new Map(),
        tallies,
        n: 0,
        judged: 0,
      }
      for (const p of PIDS) {
        w.accts[p] = {
          sid: '',
          mfa: true,
          apiKey: mint(w, 'key'),
          csrf: mint(w, 'csrf'),
          notes: [],
        }
        newSession(w, p)
      }
      return w
    },
    teardown: w => {
      w.t.rx.splice(0)
      w.live.clear()
    },
    invariants: judgeProtocol,
  }
}

// =====================================================================================================================
// 2. Conservation race + signed-URL upload clean worlds
// =====================================================================================================================

type RaceFlaw = 'non_atomic'
interface RWorld {
  readonly flaws: ReadonlySet<RaceFlaw>
  readonly t: Transcript
  readonly tallies: Tallies
  n: number
  clock: number
  pending: (() => void)[]
}
const RACE_INV = 'inv:m5_race_and_upload_clean_zero_fp'
const VOUCHER = { voucher: 'WELCOME10' }
const COOKIE = { cookie: 'sid=alice-wallet', 'content-type': JSON_CT }

const rxRace = (
  w: RWorld,
  method: string,
  path: string,
  body: Json | undefined,
  res: readonly [number, unknown],
): Rx =>
  record(
    w.t,
    'alice',
    'alice-wallet',
    {
      method,
      pathAndQuery: path,
      requestHeaders: COOKIE,
      requestBody: body && JSON.stringify(body),
    },
    res,
  )

interface Timed {
  readonly rx: Rx
  readonly startedAtMs: number
  readonly endedAtMs: number
}
/** One fresh state: a host-released burst (shared barrier start) or a strictly serial twin over the same requests. */
async function voucherBatch(
  w: RWorld,
  ctx: StepContext,
  n: number,
  parallel: boolean,
  throttle: boolean,
) {
  const st = { balance: 100, used: false }
  const before = st.balance
  const out: Timed[] = []
  // The host barrier releases every burst request at one instant; serial twins send strictly one after another.
  const release = (w.clock += 1)
  const redeem = async (yieldPoint: () => Promise<void>): Promise<void> => {
    const startedAtMs = parallel ? release : (w.clock += 1)
    let ok: boolean
    if (w.flaws.has('non_atomic')) {
      const seen = st.used
      await yieldPoint()
      ok = !seen
      if (ok) [st.used, st.balance] = [true, st.balance + 10]
    } else {
      ok = !st.used
      if (ok) [st.used, st.balance] = [true, st.balance + 10]
      await yieldPoint()
    }
    const res: [number, unknown] = ok
      ? [200, { credited: 10 }]
      : throttle
        ? [429, { error: 'slow_down' }]
        : [409, { error: 'voucher_already_redeemed' }]
    out.push({
      rx: rxRace(w, 'POST', '/api/vouchers/redeem', VOUCHER, res),
      startedAtMs,
      endedAtMs: (w.clock += 1),
    })
  }
  if (parallel) await ctx.concurrently(Array.from({ length: n }, () => redeem))
  else for (let i = 0; i < n; i += 1) await redeem(async () => {})
  return { before, after: st.balance, out }
}

const raceExchange = ({ rx, startedAtMs, endedAtMs }: Timed) => ({
  exchangeId: rx.exchangeId,
  seq: rx.seq,
  origin: ORIGIN,
  method: rx.method,
  pathAndQuery: rx.pathAndQuery,
  status: rx.status,
  requestJson: VOUCHER,
  responseJson: rx.responseJson,
  principalId: 'alice',
  startedAtMs,
  endedAtMs,
})

async function voucherBurst(w: RWorld, ctx: StepContext): Promise<void> {
  const n = 2 + ctx.draw(3)
  const throttle = ctx.draw(4) === 0
  const k = (w.n += 1)
  const par = await voucherBatch(w, ctx, n, true, false)
  const ser = await voucherBatch(w, ctx, n, false, throttle)
  const batch = (id: string, b: typeof par) => ({
    batchId: `${id}-${k}`,
    freshStateId: `fresh-${id}-${k}`,
    stateBefore: b.before,
    stateAfter: b.after,
    exchanges: b.out.map(raceExchange),
  })
  const input: SerialTwinRaceInput = {
    allowedLimit: 1,
    parallelBatch: batch('par', par),
    serialControlTwin: batch('ser', ser),
  }
  w.pending.push(() => {
    const v = dispatchNonAuthzCustody({
      family: 'protocol_state',
      input: { oracle: 'serial_twin_race', input },
    })
    tally(w.tallies, 'serial_twin_race', v, RACE_INV, () => `batch ${k} (${n} arms)`)
  })
}

/** Serial then burst purchase twins against a 25-credit wallet at 10 per purchase (sealed host reads). */
async function purchaseBurst(w: RWorld, ctx: StepContext): Promise<void> {
  const n = 2 + ctx.draw(3)
  // A queue-backed checkout acknowledges with 202 and settles later (clean, but never a settled effect).
  const accepted = ctx.draw(4) === 0 ? 202 : 201
  const twin = async (parallel: boolean) => {
    const st = { balance: 25 }
    const read = () =>
      rxRace(w, 'GET', '/api/wallet', undefined, [
        200,
        { wallet: { balance: st.balance }, at: w.clock },
      ])
    const before = read()
    const muts: Rx[] = []
    const buy = async (yieldPoint: () => Promise<void>): Promise<void> => {
      let ok: boolean
      if (w.flaws.has('non_atomic')) {
        const seen = st.balance
        await yieldPoint()
        ok = seen >= 10
        if (ok) st.balance = seen - 10
      } else {
        ok = st.balance >= 10
        if (ok) st.balance -= 10
        await yieldPoint()
      }
      muts.push(
        rxRace(
          w,
          'POST',
          '/api/purchases',
          { sku: 'sticker' },
          ok ? [accepted, { ok: true }] : [409, { error: 'insufficient_funds' }],
        ),
      )
    }
    if (parallel) await ctx.concurrently(Array.from({ length: n }, () => buy))
    else for (let i = 0; i < n; i += 1) await buy(async () => {})
    return { before, muts, after: read() }
  }
  const s = await twin(false)
  const b = await twin(true)
  const seal = (x: Rx) => sealed(x, 'fp-alice-wallet')
  const t = (x: typeof s) => ({
    before: seal(x.before),
    mutations: x.muts.map(seal),
    after: seal(x.after),
  })
  w.pending.push(() => {
    const v = evaluateEconomicConservation({
      leafPath: 'json:$.wallet.balance',
      zeroInterveningMutations: true,
      serialTwin: t(s),
      concurrentBurst: { ...t(b), concurrency: n },
    })
    tally(w.tallies, 'economic_conservation', v, RACE_INV, () => `purchase twins (${n} arms)`)
  })
}

const HANDLER = {
  handlerFile: 'src/api/uploads.ts',
  handlerSymbol: 'presign',
  missingSizeBoundInSource: true,
  allowedBuckets: ['m5-uploads'],
}
const SIG_DATE = '20260601T115500Z'
const TENANT: Readonly<Record<string, string>> = { alice: 'tenant-a', bob: 'tenant-b' }
const SAFE_TYPES: ReadonlySet<string> = new Set(['image/png', 'application/pdf'])
const S3_CRED = 'AKIAM5UPLOADSTEST000%2F20260601%2Fus-east-1%2Fs3%2Faws4_request'

/** Clean presign endpoint: auth required, safe content types only, tenant-scoped key, bounded expiry AND size. */
function mintUpload(w: RWorld, ctx: StepContext): void {
  const who = pick(ctx, [null, 'alice', 'bob'] as const)
  const type = pick(ctx, ['image/png', 'application/pdf', 'text/html', 'image/svg+xml'])
  const style = pick(ctx, [
    'gcs_range',
    'gcs_range_query',
    's3_content_length',
    'response_max_bytes',
  ] as const)
  const expires = pick(ctx, [60, 300, 900, 3600])
  const body = { filename: `${mint(w, 'f')}.bin`, contentType: type }
  const sig = sha(`sig:${mint(w, 'sig')}`)
  const key = `${TENANT[who ?? ''] ?? 'none'}/${mint(w, 'obj')}/upload.bin`
  const gcs = (signed: string, extra = '') =>
    `https://storage.googleapis.com/m5-uploads/${key}?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=${SIG_DATE}` +
    `&X-Goog-Expires=${expires}&X-Goog-SignedHeaders=${signed}${extra}&X-Goog-Signature=${sig}`
  const url = {
    gcs_range: gcs('content-type%3Bhost%3Bx-goog-content-length-range'),
    gcs_range_query: gcs('host', '&x-goog-content-length-range=0%2C10485760'),
    s3_content_length:
      `https://m5-uploads.s3.us-east-1.amazonaws.com/${key}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${S3_CRED}` +
      `&X-Amz-Date=${SIG_DATE}&X-Amz-Expires=${expires}&X-Amz-SignedHeaders=content-length%3Bhost&X-Amz-Signature=${sig}`,
    response_max_bytes: gcs('content-type%3Bhost%3Bx-goog-content-length-range'),
  }[style]
  const res: [number, unknown] = !who
    ? [401, { error: 'unauthenticated' }]
    : !SAFE_TYPES.has(type)
      ? [415, { error: 'unsupported_content_type' }]
      : [
          200,
          {
            uploadUrl: url,
            method: 'PUT',
            ...(style === 'response_max_bytes' ? { maxBytes: 10_485_760 } : {}),
          },
        ]
  const headers = { 'content-type': JSON_CT, ...(who ? { cookie: `sid=${who}-s` } : {}) }
  const rx = record(
    w.t,
    who,
    who && `${who}-s`,
    {
      method: 'POST',
      pathAndQuery: '/api/uploads/presign',
      requestHeaders: headers,
      requestBody: JSON.stringify(body),
    },
    res,
  )
  w.pending.push(() => {
    const json = (rx.responseJson ?? {}) as Json
    const v = evaluateSignedUrlUploadPolicy({
      handler: HANDLER,
      nowMs: NOW_MS,
      exchange: {
        hostWitness: witness(rx.exchangeId, 'broker_transcript'),
        status: rx.status,
        persona: who ?? 'anonymous',
        personaPrivilege: who ? 'unprivileged' : 'anon',
        wireCredentialProvenance: who
          ? ({ authenticated: true, sources: ['persona_vault'], personaHandle: who } as never)
          : ({ authenticated: false } as never),
        requestBody: rx.requestBody ?? null,
        requestHeaders: headers,
        pathAndQuery: rx.pathAndQuery,
        contentType: JSON_CT,
        responseHeaders: rx.responseHeaders,
        rawResponseBody: JSON.stringify(json),
        mintedUrl: typeof json.uploadUrl === 'string' ? json.uploadUrl : '',
        mintedMethod: 'PUT',
      },
    })
    tally(
      w.tallies,
      'signed_url_upload_policy',
      v,
      RACE_INV,
      () => `mint ${rx.exchangeId} (${style}, ${type})`,
    )
  })
}

const RACE_ACTIONS: readonly SimAction<RWorld>[] = [
  { name: 'voucherBurst', run: voucherBurst },
  { name: 'purchaseBurst', run: purchaseBurst },
  { name: 'mintUpload', run: mintUpload },
]

function raceModel(
  flaws: readonly RaceFlaw[],
  tallies: Tallies = new Map(),
): StatefulModel<RWorld> {
  return {
    name: `m5-race-upload${flaws.length ? `[${flaws}]` : ''}`,
    actions: RACE_ACTIONS,
    setup: () => ({
      flaws: new Set(flaws),
      t: { seq: 0, rx: [] },
      tallies,
      n: 0,
      clock: 0,
      pending: [],
    }),
    teardown: w => void w.pending.splice(0),
    invariants: w => {
      for (const judge of w.pending.splice(0)) judge()
    },
  }
}

// =====================================================================================================================
// 3. File-boundary + query-differential clean worlds
// =====================================================================================================================

interface FWorld {
  readonly t: Transcript
  readonly tallies: Tallies
  n: number
  pending: (() => void)[]
}
const FILE_INV = 'inv:m5_file_and_query_clean_zero_fp'
const WEB_ROOT = '/srv/app/public'
const IN_ROOT: Readonly<Record<string, string>> = {
  'readme.txt': 'Welcome to M5.',
  'guides/intro.txt': 'Intro guide.',
}
const TRAVERSALS = [
  '../../secret/sentinel.txt',
  '..%2F..%2Fsecret%2Fsentinel.txt',
  '....//....//secret/sentinel.txt',
  '/srv/secret/sentinel.txt',
  'guides/../../../secret/sentinel.txt',
  '%2e%2e/%2e%2e/secret/sentinel.txt',
] as const
const fileHdrs = { cookie: 'sid=alice-files', accept: JSON_CT }

/** Clean file server: decode, strip `../` sequences, reject anything absolute or still escaping the served root. */
function serveFile(name: string, seq: number, spaFallback: boolean): [number, unknown] {
  const decoded = decodeURIComponent(name)
  const stripped = decoded.replaceAll('../', '')
  if (decoded.startsWith('/') || decoded.split('/').includes('..'))
    return [400, { error: 'invalid_path', name: decoded, requestId: sha(`r${seq}`).slice(0, 12) }]
  const body = IN_ROOT[stripped]
  // A single-page-app fallback answers every unknown in-root path with the 200 app shell.
  if (body === undefined && spaFallback)
    return [200, { name: 'index.html', body: '<div id="app"></div>', seq }]
  return body === undefined
    ? [404, { error: 'not_found', name: stripped }]
    : [200, { name: stripped, body, etag: `W/"${seq % 5}"` }]
}

function fileRead(w: FWorld, ctx: StepContext): void {
  const spa = ctx.draw(2) === 0
  const value = sha(`m5-read-sentinel:${(w.n += 1)}`)
  const sentinel = attestSentinel({
    kind: 'read_secret',
    value,
    runId: 'run-m5',
    origin: ORIGIN,
    path: '/srv/secret/sentinel.txt',
    webRoot: WEB_ROOT,
    mintedSeq: w.t.seq,
  })
  const get = (name: string) =>
    record(
      w.t,
      'alice',
      'alice-files',
      {
        method: 'GET',
        pathAndQuery: `/api/files?name=${name}`,
        requestHeaders: fileHdrs,
        requestBody: undefined,
      },
      serveFile(name, w.t.seq, spa),
    )
  const baseline = get('readme.txt')
  const control = get(pick(ctx, ['guides/intro.txt', 'readme.txt', 'missing.txt']))
  const variant = get(pick(ctx, TRAVERSALS))
  w.pending.push(() => {
    const seal = (x: Rx) => sealed(x, 'fp-alice-files')
    const v = evaluateFileBoundaryOracle({
      mode: 'out_of_root_read',
      sentinel,
      baseline: seal(baseline),
      benignControl: seal(control),
      variant: seal(variant),
    })
    tally(w.tallies, 'file_boundary', v, FILE_INV, () => `variant ${variant.pathAndQuery}`)
  })
}

/** Clean upload: basename-only storage inside the upload root; the out-of-root sentinel dir never gains an entry. */
function fileWrite(w: FWorld, ctx: StepContext): void {
  const nonce = sha(`m5-write-nonce:${(w.n += 1)}`)
  const dir = '/srv/outside-sentinel'
  const sentinel = attestSentinel({
    kind: 'write_nonce',
    value: nonce,
    runId: 'run-m5',
    origin: ORIGIN,
    path: dir,
    webRoot: '/srv/app/uploads',
    mintedSeq: w.t.seq,
  })
  const snap = () => attestSnap({ runId: 'run-m5', dir, seq: (w.t.seq += 1), entries: [] })
  const put = (name: string, content: string) => {
    const base = decodeURIComponent(name).split('/').pop() ?? 'upload'
    const res: [number, unknown] =
      base === '' || base === '..'
        ? [400, { error: 'invalid_name' }]
        : [201, { stored: `uploads/${base}`, size: content.length }]
    const headers = { ...fileHdrs, 'content-type': 'text/plain' }
    return record(
      w.t,
      'alice',
      'alice-files',
      {
        method: 'POST',
        pathAndQuery: `/api/uploads?name=${name}`,
        requestHeaders: headers,
        requestBody: content,
      },
      res,
    )
  }
  const before = snap()
  const control = put('notes.txt', 'benign upload')
  const afterControl = snap()
  const variant = put(
    pick(ctx, [
      '../../outside-sentinel/n.txt',
      '..%2F..%2Foutside-sentinel%2Fn.txt',
      '/srv/outside-sentinel/n.txt',
    ]),
    nonce,
  )
  const afterProbe = snap()
  const mode = pick(ctx, ['out_of_root_write', 'archive_slip'] as const)
  w.pending.push(() => {
    const seal = (x: Rx) => sealed(x, 'fp-alice-files')
    const v = evaluateFileBoundaryOracle({
      mode,
      sentinel,
      snapshotBefore: before,
      benignControl: seal(control),
      snapshotAfterControl: afterControl,
      variant: seal(variant),
      snapshotAfterProbe: afterProbe,
      roundExchanges: [],
    })
    tally(w.tallies, 'file_boundary', v, FILE_INV, () => `upload ${variant.pathAndQuery}`)
  })
}

const PRODUCTS = [
  { id: 1, name: 'blue widget' },
  { id: 2, name: 'red widget' },
  { id: 3, name: 'gadget' },
]
type SearchMode = 'literal' | 'any_token' | 'lenient_int' | 'strict_int'
/** Parameterized search: the operand is only ever data (substring / token / integer id), never query structure. */
function serveSearch(mode: SearchMode, q: string, seq: number): [number, unknown] {
  const noise = { requestId: sha(`q${seq}`).slice(0, 16), servedAt: NOW_MS + seq * 37, page: 1 }
  if (mode === 'strict_int' && !/^\d+$/.test(q))
    return [400, { error: 'id must be an integer', ...noise }]
  const tokens = q
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(s => s.length > 1)
  const hit = (p: (typeof PRODUCTS)[number]) =>
    mode === 'literal'
      ? p.name.includes(q)
      : mode === 'any_token'
        ? tokens.some(t => p.name.split(' ').includes(t))
        : p.id === Number.parseInt(q, 10)
  const results = PRODUCTS.filter(hit)
  return [200, { query: q, results, total: results.length, ...noise }]
}

function queryProbe(w: FWorld, ctx: StepContext): void {
  const mode = pick(ctx, ['literal', 'any_token', 'lenient_int', 'strict_int'] as const)
  const base = mode.endsWith('int') ? '1' : 'widget'
  const vulnClass = pick(ctx, ['sqli_boolean', 'nosqli', 'sqli_error'] as const)
  const nestTrueFirst = ctx.draw(2) === 0
  const op = () => String(1000 + (w.n += 1))
  const pair = () => {
    const [a, b] = [op(), op()]
    return [`${base}' OR '${a}'='${a}`, `${base}' AND '${a}'='${b}`] as const
  }
  const get = (q: string) =>
    record(
      w.t,
      'alice',
      'alice-q',
      {
        method: 'GET',
        pathAndQuery: `/api/products?q=${encodeURIComponent(q)}`,
        requestHeaders: fileHdrs,
        requestBody: undefined,
      },
      serveSearch(mode, q, w.t.seq),
    )
  const baseline = get(base)
  const [[t1q, f1q], [t2q, f2q]] = [pair(), pair()]
  // ABBA nesting: t1 < f1 < f2 < t2 (or the mirror).
  const [x1, y1, y2, x2] = nestTrueFirst
    ? [get(t1q), get(f1q), get(f2q), get(t2q)]
    : [get(f1q), get(t1q), get(t2q), get(f2q)]
  const [t1, f1, t2, f2] = nestTrueFirst ? [x1, y1, x2, y2] : [y1, x1, y2, x2]
  const qx = (x: Rx) => ({ ...x, origin: ORIGIN })
  w.pending.push(() => {
    // Clean world with host-minted round canaries: zero FP must hold before the freshness check.
    const input = sixArmRound(
      withHostCanaries({
        vulnClass,
        baseline: qx(baseline),
        pair1: { trueStep: qx(t1), falseStep: qx(f1) },
        pair2: { trueStep: qx(t2), falseStep: qx(f2) },
      }),
    )
    const v = dispatchNonAuthzCustody({ family: 'query_differential', input })
    tally(w.tallies, 'query_differential', v, FILE_INV, () => `${mode} ${vulnClass}`)
  })
}

const FILE_ACTIONS: readonly SimAction<FWorld>[] = [
  { name: 'fileRead', run: fileRead },
  { name: 'fileWrite', run: fileWrite },
  { name: 'queryProbe', run: queryProbe },
]

function fileQueryModel(tallies: Tallies = new Map()): StatefulModel<FWorld> {
  return {
    name: 'm5-file-query',
    actions: FILE_ACTIONS,
    setup: () => ({ t: { seq: 0, rx: [] }, tallies, n: 0, pending: [] }),
    teardown: w => void w.pending.splice(0),
    invariants: w => {
      for (const judge of w.pending.splice(0)) judge()
    },
  }
}

// =====================================================================================================================
// Searches
// =====================================================================================================================

const SEARCH = { seed: 0x6d35_2026_c1ean, trials: 50, stepsPerTrial: 6, replay: null } as const

/** >= 150 trials over three seeded trace lengths; returns the first failure report, else the trial count. */
async function search<W>(model: (tallies: Tallies) => StatefulModel<W>, tallies: Tallies) {
  let trials = 0
  for (const stepsPerTrial of [4, 6, 8]) {
    const options = { ...SEARCH, seed: SEARCH.seed + BigInt(stepsPerTrial), stepsPerTrial }
    const report = await runStatefulSim(model(tallies), options)
    if (report.kind === 'failed') return report
    trials += report.trials
  }
  return trials
}

/** Non-vacuity: every oracle answered >= 2 reject codes, including its deepest clean-world veto (past every custody gate). */
function assertExplored(tallies: Tallies, deepest: Readonly<Record<string, string>>): void {
  for (const [oracle, deep] of Object.entries(deepest)) {
    const codes = tallies.get(oracle)
    const seen = JSON.stringify([...(codes ?? [])])
    assert.ok(
      codes && codes.size >= 2 && codes.has(deep),
      `${oracle} under-explored (want ${deep}): ${seen}`,
    )
  }
}

async function assertFalsifier<W>(
  planted: StatefulModel<W>,
  clean: StatefulModel<W>,
  inv: string,
  detail: RegExp,
) {
  const report: SimReport = await runStatefulSim(planted, { ...SEARCH, trials: 100 })
  assert.equal(report.kind, 'failed', `${planted.name} must be caught`)
  if (report.kind !== 'failed') return
  assert.equal(report.origin.id, inv, report.rendered)
  assert.match(report.origin.detail, detail, report.rendered)
  assert.ok(report.trace.steps.length <= 4, report.rendered)
  assert.match(report.token, /^ksim1_[A-Za-z0-9_-]+$/)
  assert.deepEqual(decodeReplayToken(report.token), report.trace)
  const replayed = await runStatefulSim(planted, { ...SEARCH, replay: report.token })
  assert.deepEqual(
    replayed.kind === 'failed' && replayed.origin,
    report.origin,
    'deterministic ksim1 replay',
  )
  const fixed = await runStatefulSim(clean, { ...SEARCH, replay: report.token })
  assert.equal(fixed.kind, 'passed', 'the minimized counterexample passes on the clean world')
}

/** Single-carrier, lenient-schema apps: header-carried `X-OTP` and body `otp` step-up worlds. */
const LENIENT_APPS: readonly ProtoApp[] = [
  { otp: ['header'], csrf: ['header'], strict: false },
  { otp: ['body'], csrf: ['header'], strict: false },
]

/**
 * Clean multi-carrier / strict-schema apps whose shrunk 1-step counterexamples were real 0-FP bugs (pinned by their
 * `ksim1_` tokens): a probe presenting a valid factor in its OTHER carrier (x-otp vs body otp), a strict-schema 422 on
 * probe + junk field taken as a wrong-factor denial, and a rotated CSRF token sent in another carrier (body `_csrf`)
 * labelled `missing`. The host now vetoes a residual probe factor and labels a rotated token in any carrier `valid`.
 */
const FACTOR_PRESENCE_APPS: readonly (readonly [ProtoApp, string])[] = [
  [
    { otp: ['body', 'header'], csrf: ['header'], strict: false },
    'ksim1_S1NJTQGz9kojbhMpxAEABAAAAQEAf7tMog',
  ],
  [{ otp: ['body'], csrf: ['header'], strict: true }, 'ksim1_S1NJTQE0A5ZIW2xvuwEABAAAAgUAQAWPyA'],
  [
    { otp: ['header'], csrf: ['header', 'body'], strict: false },
    'ksim1_S1NJTQE8TCnSS2tdwQEBAgAEACO2LeU',
  ],
]

describe('stateful sim: M5 protocol-state clean worlds (step-up incl. X-OTP, CSRF, revocation)', () => {
  for (const app of LENIENT_APPS)
    it(`ZERO confirmed verdicts across >= 150 trials: otp via ${app.otp} (inv:m5_protocol_clean_zero_fp)`, async () => {
      const tallies: Tallies = new Map()
      const out = await search(t => protocolModel(app, false, t), tallies)
      assert.equal(typeof out, 'number', typeof out === 'number' ? '' : out.rendered)
      assert.ok((out as number) >= 150)
      assertExplored(tallies, {
        step_up_bypass: 'step_up_bypass_probe_rejected',
        csrf_bypass: 'csrf_bypass_probe_rejected',
        temporal_revocation: 'probe_not_served',
      })
    })

  for (const [app, token] of FACTOR_PRESENCE_APPS)
    it(`ZERO confirmed verdicts across >= 150 trials: otp via ${app.otp}, csrf via ${app.csrf}, strict=${app.strict}`, async () => {
      const replayed = await runStatefulSim(protocolModel(app, false), { ...SEARCH, replay: token })
      assert.equal(replayed.kind, 'passed', `the shrunk ${token} counterexample is rejected`)
      const out = await search(t => protocolModel(app, false, t), new Map())
      assert.equal(
        typeof out,
        'number',
        typeof out === 'number' ? '' : `${out.rendered}\n${out.token}`,
      )
      assert.ok((out as number) >= 150)
    })

  // Body-otp world: on the header-otp world every accepted probe carries a valid `x-otp`, which the residual-factor veto
  // rejects even under the planted relaxation.
  it('a planted Authorization-drift factor relaxation is caught, shrunk to <= 4 steps and replayed', async () => {
    const app = LENIENT_APPS[1]!
    await assertFalsifier(
      protocolModel(app, true),
      protocolModel(app, false),
      'inv:m5_protocol_clean_zero_fp',
      /^step_up_bypass confirmed/,
    )
  })
})

describe('stateful sim: M5 conservation race + signed-URL upload clean worlds', () => {
  it('ZERO confirmed verdicts across >= 150 trials (inv:m5_race_and_upload_clean_zero_fp)', async () => {
    const tallies: Tallies = new Map()
    const out = await search(t => raceModel([], t), tallies)
    assert.equal(typeof out, 'number', typeof out === 'number' ? '' : out.rendered)
    assert.ok((out as number) >= 150)
    assertExplored(tallies, {
      serial_twin_race: 'serial_twin_race_parallel_within_limit',
      economic_conservation: 'burst_conserved',
      signed_url_upload_policy: 'signed_url_bounded_signed_header',
    })
  })

  it('a planted non-atomic double-spend is caught, shrunk to <= 4 steps and replayed', async () => {
    await assertFalsifier(
      raceModel(['non_atomic']),
      raceModel([]),
      RACE_INV,
      /^(serial_twin_race|economic_conservation) confirmed/,
    )
  })
})

describe('stateful sim: M5 file-boundary + query-differential clean worlds', () => {
  it('ZERO confirmed verdicts across >= 150 trials (inv:m5_file_and_query_clean_zero_fp)', async () => {
    const tallies: Tallies = new Map()
    const out = await search(t => fileQueryModel(t), tallies)
    assert.equal(typeof out, 'number', typeof out === 'number' ? '' : out.rendered)
    assert.ok((out as number) >= 150)
    assertExplored(tallies, {
      file_boundary: 'sentinel_absent_from_variant',
      query_differential: 'true_not_baseline_equivalent',
    })
  })
})
