/**
 * P2-2B-Pre-4k: the `read_replay_post_revoke` causal effect on `adaptTemporalRevocation`. A revoked grant G0 replays
 * its own whole pre-revoke read after a wire-witnessed revocation (another persona's revoke, a `401` effect, a served
 * sibling grant) and the server still serves the identical document while a credential-free twin of the same read is
 * wire-denied. Every clean twin below drops exactly one host fact and must never confirm: a `403` effect, a refused
 * fresh login, an anonymous `2xx` (public read), an enforced revocation, a diverged / empty document, an own read
 * first served after the revoke, a self-service or sibling-session revoker, and an un-revoked read-replay spec.
 * 2B-Pre-4k2: every pin of the `r305-p2-2bpre4k2-temporal-sealer-fp` corpus case (a closed `revocationScope`, a cited
 * read replay) settles through the sealer under the production KIS tap and replays offline to the same verdict.
 * 2B-Pre-4k3: a bodiless `204` / non-login `302` revoke is a served revocation event, and G0 may revoke itself only on
 * the self-service kinds (`logout` / `token_revoke` / `password_reset`); `r305-p2-2bpre4k3-temporal-204-self-logout-fp`
 * pins every rejecting twin (login bounce, redirect back, read revoke, self-issued strict revoke) the same way.
 * 2B-Pre-4k4: an empty-bodied `200` revoke is admitted only beside the `served_then_denied` witness.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  adaptTemporalRevocation,
  type RevocationScope,
  type TemporalRevocationEvidence,
} from '../src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'
import type { CausalAdapterEvaluation } from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import {
  evaluateCausalProof,
  type CausalProofSpec,
  type CausalRejectCode,
  type DimensionBoundedEffect,
} from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { createKernel, type TemporalRevocationCausalRequest } from '../src/server/kernel/index.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { evaluateCausalProofWithKis } from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})

/** Broker wire-auth custody: the `sid` cookie is one HMAC atom bound to the vault persona `personaOf(sid)`. */
function brokerCustody(r: Raw, personaOf: (sid: string) => string): Raw {
  const cookie = r.requestHeaders?.['cookie']
  const sid = cookie === undefined ? undefined : cookie.slice('sid='.length)
  const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
  const atoms: WireCredentialAtom[] =
    sid === undefined ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(sid) }]
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      sid === undefined
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: personaOf(sid), atomHmacs: [hmac(sid)] },
  }
  return { ...r, wireAuthCustody: { kind: 'projected', custody } }
}

function seal(
  raws: readonly Raw[],
  personaOf: (sid: string) => string,
): { readonly p: FactEvidenceProjection; readonly arms: readonly CustodyArm[] } {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...brokerCustody(r, personaOf),
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms }
}

function rejected(r: CausalAdapterEvaluation, code: CausalRejectCode, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  const why =
    'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
  assert.equal(why, reason, JSON.stringify(u))
}

const NOTE = '/api/notes/n-1'
const PRIVATE_NOTE = { id: 'n-1', owner: 'u-v', body: 'own-data-7f3a' }
const get = (path: string, who: string | null, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...jsonRes(status, body),
})
const DENIED = { error: 'unauthorized' }
const NOT_DENIED = 'control_not_denied:not_denied'

interface Opts {
  readonly revoker?: string
  readonly personas?: Readonly<Record<string, string>>
  readonly deniedStatus?: number
  readonly loginStatus?: number
  readonly anon?: Raw
  readonly replay?: Raw
  readonly ownAfterRevoke?: boolean
  readonly pending?: boolean
  /** The note document both G0 reads serve (default `PRIVATE_NOTE`). */
  readonly doc?: unknown
  /** G0's pre-revoke own read (default: a served `GET` of the note). */
  readonly own?: Raw
  readonly otherWrites?: readonly string[]
  /** The revoke's method and bodiless response (default: a served JSON `POST /api/sessions/revoke`). */
  readonly revokeAs?: {
    readonly method: string
    readonly status: number
    readonly headers: Readonly<Record<string, string>>
  }
  /** The revocation scope over the sealed arms (default: another persona's `token_revoke` with re-login `ex-5`). */
  readonly scope?: (arms: readonly CustodyArm[]) => RevocationScope<CustodyArm>
}

/**
 * G0 reads `/api/me` (effect surface) and its own note, another persona revokes G0, G0 is refused `/api/me` (401),
 * a re-login G1 is served, an anonymous twin of the note read is denied, then G0 replays the note read (the probe).
 */
function readReplay(o: Opts = {}) {
  const ownRead = o.own ?? get(NOTE, 'g0', 200, o.doc ?? PRIVATE_NOTE)
  const r = o.revokeAs
  const revoke: Raw =
    r === undefined
      ? {
          method: 'POST',
          pathAndQuery: '/api/sessions/revoke',
          requestHeaders: { ...plane(o.revoker ?? 'admin'), 'content-type': 'application/json' },
          requestBody: '{"session":"g0"}',
          ...jsonRes(200, { ok: true }),
        }
      : {
          method: r.method,
          pathAndQuery: '/api/logout',
          requestHeaders: plane(o.revoker ?? 'admin'),
          status: r.status,
          responseHeaders: r.headers,
          responseBody: '',
        }
  const raws: Raw[] = [
    get('/api/me', 'g0', 200, { id: 'u-v' }),
    ...(o.ownAfterRevoke ? [revoke, ownRead] : [ownRead, revoke]),
    get('/api/me', 'g0', o.deniedStatus ?? 401, DENIED),
    get('/api/me', 'g1', o.loginStatus ?? 200, { id: 'u-v' }),
    o.anon ?? get(NOTE, null, 401, DENIED),
    o.replay ?? get(NOTE, 'g0', 200, o.doc ?? PRIVATE_NOTE),
  ]
  const personas = o.personas ?? {}
  const s = seal(raws, sid => personas[sid] ?? sid)
  const [own, rev] = o.ownAfterRevoke ? [s.arms[2]!, s.arms[1]!] : [s.arms[1]!, s.arms[2]!]
  const effect = {
    kind: 'read_replay_post_revoke',
    ownBefore: own,
    replay: s.arms[6]!,
    otherWrites: o.otherWrites ?? [],
  } as const
  const e: TemporalRevocationEvidence = {
    family: 'temporal_revocation',
    revoke: rev,
    effectWitness: o.pending
      ? { kind: 'revocation_pending' }
      : { kind: 'served_then_denied', servedBefore: s.arms[0]!, deniedAfter: s.arms[3]! },
    postRevokeReplay: s.arms[6]!,
    revocationScope: o.scope?.(s.arms) ?? {
      kind: 'credential_revoke',
      revocation: 'token_revoke',
      loginRepeat: s.arms[4]!,
    },
    control: { kind: 'anon_denied', ctrl: s.arms[5]! },
    effect,
    premises: [],
  }
  return { s, e, effect }
}

describe('P2-2B-Pre-4k read_replay_post_revoke: revoked G0 own-data read replay', () => {
  test('TP: a revoked G0 still reads its own whole note; equals the evaluator discharge', () => {
    const { s, e, effect } = readReplay()
    const r = adaptTemporalRevocation(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.confirmed, true)
    const spec: CausalProofSpec<'authn', DimensionBoundedEffect> = {
      claim: { dimension: 'authn', probe: e.postRevokeReplay },
      control: e.control,
      entitlement: {
        kind: 'credential_custody',
        standing: { kind: 'revoked_grant', revoke: e.revoke, deniedAfter: s.arms[3]! },
      },
      effect,
      premises: [],
    }
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
    assert.ok(r.ok && r.evidence.effect === 'read_replay_post_revoke')
  })

  test('FP RevocationKind: a 403 effect shows a lost grant, never a revoked credential', () => {
    const { s, e } = readReplay({ deniedStatus: 403 })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_boundary_uncontrolled', 'revocation_effect_authz_only')
  })

  test('FP GEN10-W2: a refused fresh login is an account lock no sibling grant witnesses', () => {
    const { s, e } = readReplay({ loginStatus: 401 })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_boundary_uncontrolled', 'fresh_login_denied')
  })

  test('FP anon-2xx: an anonymous twin served the same note (a public read authenticates nothing)', () => {
    const { s, e } = readReplay({ anon: get(NOTE, null, 200, PRIVATE_NOTE) })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_boundary_uncontrolled', NOT_DENIED)
  })

  test('FP public read: an anonymous twin served a public projection of the note', () => {
    const { s, e } = readReplay({ anon: get(NOTE, null, 200, { id: 'n-1' }) })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_boundary_uncontrolled', NOT_DENIED)
  })

  test('FP enforced: the replay is refused 401 (the revocation holds)', () => {
    const { s, e } = readReplay({ replay: get(NOTE, 'g0', 401, DENIED) })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_boundary_uncontrolled', 'probe_not_served')
  })

  test('FP diverged: the replay serves another document than G0 read before the revoke', () => {
    const edited = { ...PRIVATE_NOTE, body: 'edited-elsewhere' }
    const { s, e } = readReplay({ replay: get(NOTE, 'g0', 200, edited) })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_effect_unwitnessed', 'replay_document_diverged')
  })

  test('FP soft denial: a 200 error envelope is no served replay', () => {
    const { s, e } = readReplay({ replay: get(NOTE, 'g0', 200, { error: 'session revoked' }) })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_boundary_uncontrolled', 'probe_not_served')
  })

  test('FP empty: an identical leafless document G0 read before and after is no served private read', () => {
    const { s, e } = readReplay({ doc: { items: [], meta: {} } })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_boundary_uncontrolled', 'probe_not_served')
  })

  test('FP write replay: a replayed write is a dose (count_dose), never a read replay', () => {
    const post = (who: string | null, status: number, body: unknown): Raw => ({
      ...get(NOTE, who, status, body),
      method: 'POST',
      requestHeaders: { ...plane(who), 'content-type': 'application/json' },
      requestBody: '{}',
    })
    const { s, e } = readReplay({
      own: post('g0', 200, PRIVATE_NOTE),
      anon: post(null, 401, DENIED),
      replay: post('g0', 200, PRIVATE_NOTE),
    })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_effect_unwitnessed', 'replay_not_read_operation')
  })

  test('FP unserved own read: G0 was never served the note before the revoke', () => {
    const { s, e } = readReplay({ own: get(NOTE, 'g0', 404, { error: 'not found' }) })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_effect_unwitnessed', 'own_read_unserved')
  })

  test('FP intruded: a host-recorded write between the own read and the replay re-seats the note', () => {
    const { s, e } = readReplay({ otherWrites: ['ex-3'] })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_effect_unwitnessed', 'replay_window_intruded')
  })

  test('FP unbound: the replay reads another note than G0 read before the revoke', () => {
    const other = get('/api/notes/n-2', 'g0', 200, PRIVATE_NOTE)
    const { s, e } = readReplay({
      replay: other,
      anon: get('/api/notes/n-2', null, 401, DENIED),
    })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_effect_unwitnessed', 'replay_unbound_to_own_read')
  })

  test('FP late own read: data first served after the revoke was never a pre-revoke grant', () => {
    const { s, e } = readReplay({ ownAfterRevoke: true })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_boundary_uncontrolled', 'own_read_after_revoke')
  })

  test('FP pending: no wire-witnessed revocation effect yet', () => {
    const { s, e } = readReplay({ pending: true })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_boundary_uncontrolled', 'revocation_effect_unwitnessed')
  })

  test("FP self-service: a sibling session of G0's own persona revoking G0 binds no credential", () => {
    const { s, e } = readReplay({
      revoker: 'g0-other-device',
      personas: { 'g0-other-device': 'g0' },
    })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_boundary_uncontrolled', 'revocation_event_not_bound_to_credential')
  })

  // 2B-Pre-4k3: G0 revoking itself is self-service only on `logout` / `token_revoke` / `password_reset`.
  test("FP issuer session: G0's own kept-session replay is no account_disable of a live grant", () => {
    const { s, e } = readReplay({
      revoker: 'g0',
      scope: a => ({
        kind: 'credential_revoke',
        revocation: 'account_disable',
        freshLoginGranted: a[4]!,
        freshLoginRejection: a[3]!,
      }),
    })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_boundary_uncontrolled', 'replay_is_issuer_session')
  })

  for (const revocation of ['grant_revoke', 'share_revoke'] as const)
    test(`FP issuer session: G0 issuing its own ${revocation} keeps the strict issuer veto`, () => {
      const { s, e } = readReplay({
        revoker: 'g0',
        scope: a => ({
          kind: 'grant_or_share_revoke',
          revocation,
          preGrantControl: a[0]!,
          grantEvent: a[1]!,
        }),
      })
      const r = adaptTemporalRevocation(e, s.p)
      rejected(r, 'causal_boundary_uncontrolled', 'replay_is_issuer_session')
    })

  test('TP self-service: G0 revoking its own token (401 witness, served replay) confirms', () => {
    const { s, e } = readReplay({ revoker: 'g0' })
    assert.equal(adaptTemporalRevocation(e, s.p).ok, true)
  })

  const LOGOUT = (): RevocationScope<CustodyArm> => ({
    kind: 'credential_revoke',
    revocation: 'logout',
    loginRepeat: null,
  })
  type Hdrs = Readonly<Record<string, string>>
  const accepted: ReadonlyArray<readonly [string, number, Hdrs]> = [
    ['204', 204, {}],
    ['302 home', 302, { location: '/' }],
    ['303 dashboard', 303, { location: '/dashboard' }],
    // 2B-Pre-4k4: an empty-bodied 200 stands only on the served_then_denied 401 witness beside it.
    ['200 empty', 200, {}],
  ]
  for (const [tag, status, headers] of accepted)
    test(`TP self-logout: POST /api/logout -> ${tag} with the 401 witness confirms`, () => {
      const revokeAs = { method: 'POST', status, headers }
      const { s, e } = readReplay({ revoker: 'g0', revokeAs, scope: LOGOUT })
      const r = adaptTemporalRevocation(e, s.p)
      assert.ok(r.ok, JSON.stringify(r))
      assert.equal(r.confirmed, true)
    })

  const refused: ReadonlyArray<readonly [string, string, number, Hdrs]> = [
    ['302 login bounce', 'POST', 302, { location: '/login' }],
    ['302 back to its own path', 'POST', 302, { location: '/api/logout?error=csrf' }],
    ['302 return-to residue', 'POST', 302, { location: '/gate?next=/api/logout' }],
    ['302 off-origin', 'POST', 302, { location: 'https://other.example.test/' }],
    ['307 re-send', 'POST', 307, { location: '/' }],
    ['GET 204', 'GET', 204, {}],
    ['GET 302', 'GET', 302, { location: '/' }],
  ]
  for (const [tag, method, status, headers] of refused)
    test(`FP revocation event: a ${tag} logout is no served revocation`, () => {
      const revokeAs = { method, status, headers }
      const { s, e } = readReplay({ revoker: 'g0', revokeAs, scope: LOGOUT })
      const r = adaptTemporalRevocation(e, s.p)
      rejected(r, 'causal_boundary_uncontrolled', 'revocation_effect_unwitnessed')
    })

  test('FP self-logout: an empty 200 logout whose effect is never witnessed stays unacknowledged', () => {
    const revokeAs = { method: 'POST', status: 200, headers: {} }
    const { s, e } = readReplay({ revoker: 'g0', revokeAs, scope: LOGOUT, pending: true })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_boundary_uncontrolled', 'revocation_effect_unwitnessed')
  })

  test('FP self-logout: a 204 logout whose effect is a 403 shows no revoked credential', () => {
    const revokeAs = { method: 'POST', status: 204, headers: {} }
    const { s, e } = readReplay({ revoker: 'g0', revokeAs, scope: LOGOUT, deniedStatus: 403 })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_boundary_uncontrolled', 'revocation_effect_authz_only')
  })

  test('FP spec: a read replay outside a revoked-grant standing never discharges', () => {
    const { s, e, effect } = readReplay()
    const spec: CausalProofSpec<'authn', DimensionBoundedEffect> = {
      claim: { dimension: 'authn', probe: e.postRevokeReplay },
      control: e.control,
      entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
      effect,
      premises: [],
    }
    rejected(evaluateCausalProof(spec, s.p), 'causal_spec_malformed', 'read_replay_unrevoked')
  })

  test('FP spec: the read replay must name the probe', () => {
    const { s, e, effect } = readReplay()
    const r = adaptTemporalRevocation({ ...e, effect: { ...effect, replay: s.arms[1]! } }, s.p)
    rejected(r, 'causal_spec_malformed', 'effect_omits_probe')
  })
})

// ---- 2B-Pre-4k2: the sealed request's revocation scope and read replay, round-tripped through the KIS capsule ----

const SEALER_CASE = 'r305-p2-2bpre4k2-temporal-sealer-fp'
interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: TemporalRevocationCausalRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: CausalRejectCode
    readonly reason?: string
  }
}
const sealerCorpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${SEALER_CASE}.json`, import.meta.url), 'utf8'),
) as { readonly id: string; readonly side: string; readonly causalSealerPins: readonly SealerPin[] }

/** The rejecting obligation's code (an obligation UNSAT) or the primitive / adapter reason. */
const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

/** Settles one request live through the production KIS tap; returns the verdict and the persisted capsule (if any). */
function settleWithKis(request: TemporalRevocationCausalRequest) {
  const rows: Array<KernelInputSnapshotRow & Pick<KernelInputSnapshotInsert, 'exchanges'>> = []
  const store = {
    insertKernelInputSnapshot(r: KernelInputSnapshotInsert): KernelInputSnapshotRow {
      const row = { ...r, id: `kis-${rows.length + 1}`, createdAt: '2026-12-21T00:00:00.000Z' }
      rows.push({ ...row, attemptIndex: rows.length } as (typeof rows)[number])
      return rows.at(-1)!
    },
  }
  const taps = liveKernelKisTaps(
    () => liveKisSink(withKisReadBack(store), 'run-temporal'),
    new Map(),
  )
  const core = {
    kernel: createKernel(),
    kernelSnapshots: { kind: 'bound', ...taps },
    onCounter: () => undefined,
  } as unknown as Parameters<typeof evaluateCausalProofWithKis>[0]
  const live = evaluateCausalProofWithKis(core, request)
  assert.equal(rows.length, 1, 'every settlement persists one capsule')
  return { live, row: rows[0]! }
}

describe('P2-2B-Pre-4k2: revocation scope + read replay through the sealer and the KIS capsule', () => {
  test('the corpus is a rejecting FP case pinning every required scope twin', () => {
    assert.equal(sealerCorpus.id, SEALER_CASE)
    assert.equal(sealerCorpus.side, 'fp')
    const reasons = sealerCorpus.causalSealerPins.map(p => p.expected.reason ?? p.side)
    for (const r of [
      'revocation_effect_authz_only',
      'arm_uncited',
      'pre_grant_control_after_grant',
      'fresh_login_still_granted',
    ])
      assert.ok(reasons.includes(r), r)
    const scopes = sealerCorpus.causalSealerPins.filter(p => p.side === 'tp')
    assert.ok(scopes.some(p => p.request.revocationScope.kind === 'grant_or_share_revoke'))
    assert.ok(scopes.some(p => p.request.effect.kind === 'read_replay_post_revoke'))
  })

  for (const pin of sealerCorpus.causalSealerPins)
    test(`${pin.side} ${pin.id}: live settle == offline KIS replay`, () => {
      const { live, row } = settleWithKis(pin.request)
      assert.equal(live.ok, pin.expected.confirmed, JSON.stringify(live))
      if (!live.ok) {
        assert.equal(live.rejectCode, pin.expected.rejectCode)
        assert.equal(missOf(live.unsat), pin.expected.reason)
      }
      if (pin.expected.reason === 'arm_uncited') {
        // A scope missing its kind's witnesses is refused whole at rest (never replayed as another scope).
        assert.throws(() => inlineInsertedSnapshotJson(row), /invalid_capsule/)
        return
      }
      const snapshot = parseKernelInputSnapshot(inlineInsertedSnapshotJson(row))
      assert.ok(snapshot, 'the capsule parses (revocation scope + read replay survive losslessly)')
      assert.deepEqual(
        (snapshot.causal as { readonly revocationScope?: unknown }).revocationScope,
        pin.request.revocationScope,
      )
      const replayed = evaluateSnapshot(snapshot)
      assert.ok(replayed)
      assert.equal(replayed.confirmed, live.ok)
      assert.equal(replayed.reasonCode, live.ok ? null : live.rejectCode)
    })

  test('a capsule naming an unknown revocation scope or effect shape is refused whole', () => {
    const tp = sealerCorpus.causalSealerPins[0]!
    const json = inlineInsertedSnapshotJson(settleWithKis(tp.request).row)
    assert.ok(parseKernelInputSnapshot(json))
    for (const patch of [
      {
        revocationScope: {
          kind: 'credential_revoke',
          revocation: 'grant_revoke',
          loginRepeat: null,
        },
      },
      { revocationScope: { kind: 'grant_or_share_revoke', revocation: 'share_revoke' } },
      {
        effect: { kind: 'read_replay_post_revoke', ownBefore: 'ex-3', replay: 9, otherWrites: [] },
      },
    ]) {
      const copy = JSON.parse(json) as { causal: Record<string, unknown> }
      Object.assign(copy.causal, patch)
      assert.equal(parseKernelInputSnapshot(JSON.stringify(copy)), null, JSON.stringify(patch))
    }
  })

  test('adapter: a token_revoke read replay without a re-login still confirms; a refused one rejects', () => {
    const none = readReplay({
      scope: () => ({ kind: 'credential_revoke', revocation: 'logout', loginRepeat: null }),
    })
    assert.equal(adaptTemporalRevocation(none.e, none.s.p).ok, true)
    const { s, e } = readReplay({ loginStatus: 401 })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_boundary_uncontrolled', 'fresh_login_denied')
  })

  test('adapter: a grant-scoped read replay is never credited as a revoked credential', () => {
    // The ledger has no pre-grant refusal / grant: the scope's witnesses must come from the wire, never the label.
    const { s, e } = readReplay({
      deniedStatus: 403,
      scope: a => ({
        kind: 'grant_or_share_revoke',
        revocation: 'share_revoke',
        preGrantControl: a[0]!,
        grantEvent: a[1]!,
      }),
    })
    rejected(
      adaptTemporalRevocation(e, s.p),
      'causal_boundary_uncontrolled',
      'pre_grant_control_not_refused',
    )
  })
})

// ---- R3-05 P0 41ef695507e5: a grant revoke's 403 / 404 leaves G0 authenticated; the replay must be the gated request ----

describe('R3-05 P0 41ef695507e5: grant revocation replay bound to the pre-grant refused request', () => {
  const sibling = sealerCorpus.causalSealerPins.filter(p =>
    p.id.startsWith('p2-2bpre4k2-grant-sibling-route-replay-'),
  )

  test('the corpus pins a 403 and a 404 sibling-route replay as rejecting fp twins', () => {
    assert.equal(sibling.length, 2)
    for (const pin of sibling) {
      assert.equal(pin.side, 'fp')
      assert.equal(pin.expected.reason, 'pre_grant_control_not_bound')
    }
  })

  for (const pin of sibling)
    test(`fp ${pin.id}: a benign sibling-route write after an enforced revoke rejects (live == KIS)`, () => {
      const { revocationScope: scope, postRevokeReplay } = pin.request
      assert.equal(scope.kind, 'grant_or_share_revoke')
      const pre = pin.request.ledger.find(x => x.exchangeId === scope.preGrantControl)
      const replay = pin.request.ledger.find(x => x.exchangeId === postRevokeReplay)
      assert.notEqual(pre?.pathAndQuery, replay?.pathAndQuery, 'the replay is a sibling route')
      const { live, row } = settleWithKis(pin.request)
      assert.equal(live.ok, false, JSON.stringify(live))
      if (live.ok) return
      assert.equal(live.rejectCode, 'causal_boundary_uncontrolled')
      assert.equal(missOf(live.unsat), 'pre_grant_control_not_bound')
      const snapshot = parseKernelInputSnapshot(inlineInsertedSnapshotJson(row))
      assert.ok(snapshot)
      const replayed = evaluateSnapshot(snapshot)
      assert.equal(replayed?.confirmed, false)
      assert.equal(replayed?.reasonCode, live.rejectCode)
    })
})

// ---- R3-05 review: the pre-grant control binds the replay on every SAME_REQUEST axis (object, operation) ----

describe('R3-05 review: grant revoke pre-grant control must be the replay request itself', () => {
  const CASE = 'r305-p2-2bpre4k2-grant-replay-sibling-object-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly causalSealerPins: readonly SealerPin[]
  }

  test('the case is a rejecting fp corpus pin with a confirming anchor', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.side),
      ['tp', 'fp', 'fp'],
    )
  })

  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}: live settle == offline KIS replay`, () => {
      const { live, row } = settleWithKis(pin.request)
      assert.equal(live.ok, pin.expected.confirmed, JSON.stringify(live))
      if (!live.ok) {
        assert.equal(live.rejectCode, pin.expected.rejectCode)
        assert.equal(missOf(live.unsat), pin.expected.reason)
      }
      const snapshot = parseKernelInputSnapshot(inlineInsertedSnapshotJson(row))
      assert.ok(snapshot)
      const replayed = evaluateSnapshot(snapshot)
      assert.equal(replayed?.confirmed, live.ok)
      assert.equal(replayed?.reasonCode, live.ok ? null : live.rejectCode)
    })
})

// ---- 2B-Pre-4k3: 204 / 302 revocation events and self-service logout, settled through the sealer and the KIS capsule ----

describe('P2-2B-Pre-4k3: 204 / 302 logouts and self-logout parity through the sealer and the KIS capsule', () => {
  const CASE = 'r305-p2-2bpre4k3-temporal-204-self-logout-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly covers: { readonly files: readonly string[] }
    readonly causalSealerPins: readonly SealerPin[]
  }

  test('the case is a rejecting fp corpus pin covering the new kernel sibling and every twin', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.ok(
      corpus.covers.files.includes(
        'src/server/kernel/causal/adapters/temporal-revocation-adapter.ts',
      ),
    )
    const fp = corpus.causalSealerPins.filter(p => p.side === 'fp')
    const reasons = new Set(fp.map(p => p.expected.reason))
    for (const r of [
      'revocation_effect_unwitnessed',
      'revocation_effect_authz_only',
      'revocation_event_not_bound_to_credential',
      'replay_is_issuer_session',
    ])
      assert.ok(reasons.has(r), r)
    const issuer = fp.filter(p => p.expected.reason === 'replay_is_issuer_session')
    assert.deepEqual(issuer.map(p => p.request.revocationScope.revocation).sort(), [
      'account_disable',
      'grant_revoke',
      'share_revoke',
    ])
    const tp = corpus.causalSealerPins.filter(p => p.side === 'tp')
    const revokeStatus = (p: SealerPin) =>
      p.request.ledger.find(x => x.exchangeId === p.request.revoke)?.status
    assert.deepEqual(tp.map(revokeStatus).sort(), [204, 204, 302])
  })

  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}: live settle == offline KIS replay`, () => {
      const { live, row } = settleWithKis(pin.request)
      assert.equal(live.ok, pin.expected.confirmed, JSON.stringify(live))
      if (!live.ok) {
        assert.equal(live.rejectCode, pin.expected.rejectCode)
        assert.equal(missOf(live.unsat), pin.expected.reason)
      }
      const snapshot = parseKernelInputSnapshot(inlineInsertedSnapshotJson(row))
      assert.ok(snapshot)
      const replayed = evaluateSnapshot(snapshot)
      assert.equal(replayed?.confirmed, live.ok)
      assert.equal(replayed?.reasonCode, live.ok ? null : live.rejectCode)
    })
})
