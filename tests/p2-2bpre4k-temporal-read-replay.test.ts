/**
 * P2-2B-Pre-4k: the `read_replay_post_revoke` causal effect on `adaptTemporalRevocation`. A revoked grant G0 replays
 * its own whole pre-revoke read after a wire-witnessed revocation (another persona's revoke, a `401` effect, a served
 * sibling grant) and the server still serves the identical document while a credential-free twin of the same read is
 * wire-denied. Every clean twin below drops exactly one host fact and must never confirm: a `403` effect, a refused
 * fresh login, an anonymous `2xx` (public read), an enforced revocation, a diverged / empty document, an own read
 * first served after the revoke, a self-service or sibling-session revoker, and an un-revoked read-replay spec.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  adaptTemporalRevocation,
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
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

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
}

/**
 * G0 reads `/api/me` (effect surface) and its own note, another persona revokes G0, G0 is refused `/api/me` (401),
 * a re-login G1 is served, an anonymous twin of the note read is denied, then G0 replays the note read (the probe).
 */
function readReplay(o: Opts = {}) {
  const ownRead = o.own ?? get(NOTE, 'g0', 200, o.doc ?? PRIVATE_NOTE)
  const revoke: Raw = {
    method: 'POST',
    pathAndQuery: '/api/sessions/revoke',
    requestHeaders: { ...plane(o.revoker ?? 'admin'), 'content-type': 'application/json' },
    requestBody: '{"session":"g0"}',
    ...jsonRes(200, { ok: true }),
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
    loginRepeat: s.arms[4]!,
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

  test("FP issuer session: G0's own logout kept-session replay is no revocation of a live grant", () => {
    const { s, e } = readReplay({ revoker: 'g0' })
    const r = adaptTemporalRevocation(e, s.p)
    rejected(r, 'causal_boundary_uncontrolled', 'replay_is_issuer_session')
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
