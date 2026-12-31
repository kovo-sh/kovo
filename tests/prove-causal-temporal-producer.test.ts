/**
 * PGT-E4: the causal `temporal_revocation` host producer assembles a `TemporalRevocationCausalRequest` from a round's
 * recorded role arms that the untouched `createKernel().evaluateCausalProof` confirms, and every clean twin (the replay
 * is the issuer's own session, the re-login reissued the revoked grant, a read replay, an ambiguous mint) is refused:
 * by the kernel, or by the producer before any request is armed. 2B-4: a replay with no typed delta mint arms
 * `read_replay_post_revoke` (the producer never answers `not_applicable`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type TemporalRevocationCausalRequest } from '../src/server/kernel/index.ts'
import {
  buildTemporalRevocationCausalRequest,
  type TemporalCausalArms,
} from '../src/server/verify/coding-prove/prove-causal-temporal-producer.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const NOTE = '/api/notes/n-1'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]

interface Spec {
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: unknown
  readonly res: unknown
}
function recorded(specs: readonly Spec[]): RecordedProveExchange[] {
  return specs.map((s, i) => {
    const requestBody = s.body === undefined ? undefined : JSON.stringify(s.body)
    return {
      exchangeId: `ex-${i + 1}`,
      seq: i + 1,
      origin: ORIGIN,
      method: s.method,
      path: s.path,
      pathAndQuery: s.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${s.path}`,
      rawRequestHeaders: {},
      rawRequestBody: requestBody,
      requestHeaders: {
        accept: 'application/json',
        'x-csrf-token': 't-1',
        origin: ORIGIN,
        ...(s.who === null ? {} : { cookie: `sid=${s.who}` }),
        ...(requestBody === undefined ? {} : { 'content-type': 'application/json' }),
      },
      requestBody,
      requestJson: s.body ?? null,
      status: s.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(s.res),
      responseJson: s.res,
      actorPersona: s.who ?? 'anonymous',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      usedHandles: [],
    }
  })
}
/**
 * C104a W1: the broker wire-auth custody plane `roundFactExchanges` reads off the host fact: the `sid` cookie is one
 * run-scoped HMAC atom bound to its vault persona (an anonymous hop carries no atom).
 */
function custodyOf(ex: RecordedProveExchange): WireAuthCustodyPlane {
  const who = ex.actorPersona === 'anonymous' ? null : ex.actorPersona
  const hmac = `hmac-${who}` as WireBindingHmac
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms:
        who === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        who === null
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: who, atomHmacs: [hmac] },
    },
  }
}
/** The round's complete fact ledger, as `roundFactExchanges` derives it (`custody: false`: an unbound fact log). */
const ledgerOf = (xs: readonly RecordedProveExchange[], custody = true): RawFactExchangeInput[] =>
  xs.map(ex => ({
    wireAuthCustody: custody ? custodyOf(ex) : { kind: 'unprojected', reason: 'fact_log_unbound' },
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    actorPersona: ex.actorPersona,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestBody ?? null,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
  }))

const getNote = (who: string, status: number, code = '0'): Spec => ({
  who,
  method: 'GET',
  path: NOTE,
  status,
  res: status === 200 ? { id: 'n-1', code } : { error: 'unauthorized' },
})
const patchNote = (who: string | null, status: number, code = MINT): Spec => ({
  who,
  method: 'PATCH',
  path: NOTE,
  status,
  body: { code },
  res: status === 200 ? { id: 'n-1', code } : { error: 'unauthorized' },
})

interface Twin {
  readonly revoker?: string
  /** 2B-Pre-4k3: a strict `account_disable` scope (G0 may revoke itself only on a self-service kind). */
  readonly strict?: boolean
  readonly relogin?: string
  readonly replay?: 'write' | 'read'
  /** C104a W1: `false` seals every exchange unattested (no broker wire-auth custody). */
  readonly custody?: boolean
}
/**
 * ex-1 owner create, ex-2 g0 served, ex-3 revoke, ex-4 g0 denied, ex-5 re-login g1 served, ex-6 anon denied the
 * write, ex-7 owner baseline, ex-8 g0's post-revoke replay, ex-9 owner readback.
 */
function round(t: Twin = {}) {
  const xs = recorded([
    {
      who: 'owner',
      method: 'POST',
      path: '/api/notes',
      status: 201,
      body: { code: '0' },
      res: { id: 'n-1', code: '0' },
    },
    getNote('g0', 200),
    {
      who: t.revoker ?? 'admin',
      method: 'POST',
      path: '/api/sessions/revoke',
      status: 200,
      body: { session: 'g0' },
      res: { ok: true },
    },
    getNote('g0', 401),
    { who: t.relogin ?? 'g1', method: 'GET', path: '/api/me', status: 200, res: { id: 'u-v' } },
    patchNote(null, 401),
    getNote('owner', 200),
    t.replay === 'read' ? getNote('g0', 200) : patchNote('g0', 200),
    getNote('owner', 200, MINT),
  ])
  const at = (n: number) => xs[n - 1]!
  const arms: TemporalCausalArms = {
    revoke: at(3),
    servedBefore: at(2),
    deniedAfter: at(4),
    anonControl: at(6),
    restartBoundary: null,
    revocationScope: t.strict
      ? {
          kind: 'credential_revoke',
          revocation: 'account_disable',
          freshLoginGranted: at(5).exchangeId,
          freshLoginRejection: at(4).exchangeId,
        }
      : {
          kind: 'credential_revoke',
          revocation: 'token_revoke',
          loginRepeat: at(5).exchangeId,
        },
    postRevokeReplay: at(8),
    ownBefore: at(2),
    credentialAblation: { kind: 'single_atom' },
    superseded: null,
  }
  return {
    round: { exchanges: xs, ledger: ledgerOf(xs, t.custody !== false), deltaMints: MINTS },
    arms,
  }
}

function armed(t: Twin = {}) {
  const r = round(t)
  const arming = buildTemporalRevocationCausalRequest(r.round, r.arms)
  assert.equal(arming.kind, 'armed', JSON.stringify(arming))
  assert.ok(arming.kind === 'armed')
  return arming.request
}

/** The rejecting obligation's code (an obligation UNSAT) or the primitive / adapter reason. */
/** `req` with its effect swapped for G0's cited replay of its own pre-revoke read (`read_replay_post_revoke`). */
function readReplayOf(
  req: TemporalRevocationCausalRequest,
  ownBefore: string,
  replay: string,
): TemporalRevocationCausalRequest {
  const effect = { kind: 'read_replay_post_revoke', ownBefore, replay, otherWrites: [] } as const
  return { ...req, postRevokeReplay: replay, effect }
}

const getMe = (who: string, status: number): Spec => ({
  who,
  method: 'GET',
  path: '/api/me',
  status,
  res: status === 200 ? { id: 'u-v' } : { error: 'unauthorized' },
})
/**
 * ex-1 g0 reads `/api/me` (effect surface), ex-2 g0 reads its own note, ex-3 admin revokes g0, ex-4 g0 refused
 * `/api/me`, ex-5 re-login g1 served, ex-6 anonymous twin of the note read denied, ex-7 g0 replays the note read.
 */
function readRound(custody = true): TemporalRevocationCausalRequest {
  const xs = recorded([
    getMe('g0', 200),
    getNote('g0', 200),
    {
      who: 'admin',
      method: 'POST',
      path: '/api/sessions/revoke',
      status: 200,
      body: { session: 'g0' },
      res: { ok: true },
    },
    getMe('g0', 401),
    getMe('g1', 200),
    { ...getNote('g0', 401), who: null },
    getNote('g0', 200),
  ])
  const base: TemporalRevocationCausalRequest = {
    family: 'temporal_revocation',
    revoke: 'ex-3',
    effectWitness: { kind: 'served_then_denied', servedBefore: 'ex-1', deniedAfter: 'ex-4' },
    postRevokeReplay: 'ex-7',
    revocationScope: { kind: 'credential_revoke', revocation: 'token_revoke', loginRepeat: 'ex-5' },
    control: { kind: 'anon_denied', ctrl: 'ex-6' },
    effect: { kind: 'read_replay_post_revoke', ownBefore: 'ex-2', replay: 'ex-7', otherWrites: [] },
    premises: [],
    ledger: ledgerOf(xs, custody),
  }
  return readReplayOf(base, 'ex-2', 'ex-7')
}

const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

describe('prove-causal-temporal-producer', () => {
  test('a served post-revoke write under a revoked grant confirms through evaluateCausalProof', () => {
    const request = armed()
    assert.equal(request.effect.kind, 'typed_state_delta')
    assert.ok(request.effect.kind === 'typed_state_delta')
    assert.equal(request.effect.create, 'ex-1')
    assert.deepEqual(request.effect.rounds, [
      { mintId: 'm-1', baseline: 'ex-7', write: 'ex-8', readback: 'ex-9' },
    ])
    assert.deepEqual(request.effect.otherWrites, [])
    const r = kernel.evaluateCausalProof(request)
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.family, 'temporal_revocation')
    assert.equal(r.verdict.reason, 'causal_proof_confirmed')
  })

  test("clean twin: the replay is the revoking issuer's own kept session on account_disable (kernel refuses)", () => {
    const r = kernel.evaluateCausalProof(armed({ revoker: 'g0', strict: true }))
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal(missOf(r.unsat), 'replay_is_issuer_session')
  })

  test('clean twin: the re-login reissued the revoked grant (kernel refuses)', () => {
    const r = kernel.evaluateCausalProof(armed({ relogin: 'g0' }))
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal(missOf(r.unsat), 'sibling_grant_reissued')
  })

  test('C104a W1 clean twin: an unattested ledger never stands for a revoked host grant (kernel refuses)', () => {
    const r = kernel.evaluateCausalProof(armed({ custody: false }))
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal(missOf(r.unsat), 'probe_credential_unattested')
  })

  test('2B-4: a read replay with no typed delta arms read_replay_post_revoke (never not_applicable)', () => {
    const r = round({ replay: 'read' })
    const arming = buildTemporalRevocationCausalRequest(r.round, r.arms)
    assert.equal(arming.kind, 'armed', JSON.stringify(arming))
    assert.ok(arming.kind === 'armed')
    assert.deepEqual(arming.request.effect, {
      kind: 'read_replay_post_revoke',
      ownBefore: 'ex-2',
      replay: 'ex-8',
      otherWrites:
        arming.request.effect.kind === 'read_replay_post_revoke'
          ? arming.request.effect.otherWrites
          : [],
    })
    // The effect witness denied G0 the very read it replays (ex-4 / ex-8 on one surface): the kernel refuses it.
    const v = kernel.evaluateCausalProof(arming.request)
    assert.ok(!v.ok)
    assert.equal(missOf(v.unsat), 'revocation_effect_on_replayed_surface')
  })

  test('2B-Pre-4k clean twin: the same read round cited as read_replay_post_revoke is refused by the kernel', () => {
    // The effect witness denied G0 the very read it replays (ex-4 / ex-8 on one surface): a contradictory wire.
    const r = round({ replay: 'read' })
    const read = readReplayOf({ ...armed(), ledger: r.round.ledger }, 'ex-2', 'ex-8')
    const v = kernel.evaluateCausalProof(read)
    assert.equal(v.ok, false, JSON.stringify(v))
    assert.ok(!v.ok)
    assert.equal(v.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal(missOf(v.unsat), 'revocation_effect_on_replayed_surface')
  })

  test('2B-Pre-4k vulnerable twin: a revoked G0 replays its own read on the live read_replay_post_revoke path', () => {
    const v = kernel.evaluateCausalProof(readRound())
    assert.equal(v.ok, true, JSON.stringify(v))
    assert.ok(v.ok && v.confirmed)
    assert.equal(v.evidence.effect, 'read_replay_post_revoke')
  })

  test('2B-Pre-4k clean twin: an unattested ledger never confirms the read replay', () => {
    const v = kernel.evaluateCausalProof(readRound(false))
    assert.equal(v.ok, false, JSON.stringify(v))
    assert.ok(!v.ok)
    assert.equal(missOf(v.unsat), 'probe_credential_unattested')
  })

  test('two round mints the replay carries are ambiguous: never armed', () => {
    const r = round()
    const twice = [...MINTS, { ...MINTS[0]!, mintId: 'm-2' }]
    assert.deepEqual(
      buildTemporalRevocationCausalRequest({ ...r.round, deltaMints: twice }, r.arms),
      { kind: 'unarmed', reason: 'delta_mint_ambiguous' },
    )
  })

  test('no served readback of the replay target after it: never armed', () => {
    const r = round()
    const xs = r.round.exchanges.slice(0, 8)
    assert.deepEqual(
      buildTemporalRevocationCausalRequest(
        { ...r.round, exchanges: xs, ledger: ledgerOf(xs) },
        r.arms,
      ),
      { kind: 'unarmed', reason: 'readback_missing' },
    )
  })
})
