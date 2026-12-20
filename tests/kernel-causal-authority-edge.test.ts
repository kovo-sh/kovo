// @kernel
/**
 * PGI Wave 0 (M3: B3 + B4): `kernel/causal/authority-edge.ts` `evaluateAuthorityEdge`, unit and clean-twin pins.
 *
 * Every veto code has a rejecting case and a clean twin that differs in exactly one wire fact. Host order is read only
 * from a live-custody sealed `EvidenceView` (one epoch, host `sent` / `done` stamps), so an unstamped, straddling or
 * cross-epoch candidate stays pre-probe (fail closed). The R3-05 corpus pin `r305-pgi-authority-edge-fp` (pinned
 * against the unchanged tenancy oracle by the parity harness) is replayed here through the new primitive.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  evaluateAuthorityEdge,
  type AblationReplay,
  type AuthorityAnchor,
  type AuthorityCandidate,
  type AuthorityEdgeInput,
  type AuthorityEdgeRejectCode,
  type AuthorityEdgeVerdict,
  type AuthorityProbe,
  type AuthorityProberHop,
  type IsolationScope,
  type ProberIdentityAttestation,
  type RequestPathSlots,
} from '../src/server/kernel/causal/authority-edge.ts'
import type { GrantHopSent } from '../src/server/kernel/causal/grant-window.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'

const CROSS: IsolationScope = { kind: 'cross_tenant' }
const TENANT = 'org_5Kq8Wd2Hn7Vb'
const SAME: IsolationScope = { kind: 'same_tenant', sharedTenantHandle: TENANT }
const SQUAT: IsolationScope = { kind: 'handle_squat' }
const OBJ = '5'
const CANARY = 'kovo_tc_3c9e1a7f5b2d8e4c6a0f9b3d7e1c5a28'
const PROBER = 'principal_b'
const PROBER_ID = '7'
const PROBER_EMAIL = 'member.b@example.test'
const IDENTITY: ProberIdentityAttestation = {
  kind: 'attested',
  persona: PROBER,
  identities: new Set([PROBER_ID, PROBER_EMAIL, 'tenant-b']),
}
const VAULT = { kind: 'pre_run_vault', fingerprint: 'fp_vault_b' } as const
const OWNER_A = { grantor: 'owner', persona: 'principal_a' } as const

type Span = readonly [number, number] | null
interface Stamp {
  readonly span: Span
  readonly epoch?: string
  /** A recorded request side (method + target), for arms the view must `bind` on request axes. */
  readonly request?: { readonly method: string; readonly target: string }
}
/** Host custody per fixture id (the leaf never sees it: only the sealed view orders). */
const STAMPS = new Map<string, Stamp>()

const plane = (held: readonly string[] | null, readings: readonly string[] = []): GrantHopSent =>
  held === null
    ? { kind: 'blind' }
    : { kind: 'read', held: new Set(held), readings: new Set(readings) }
const set = (vs: readonly string[] | null): ReadonlySet<string> | null =>
  vs === null ? null : new Set(vs)
/**
 * Request target slots of a target: path slot 0 precedes the leading `/` and an empty segment reads nothing; each
 * `key=value` query pair is the query slot `key`.
 */
const pathSlots = (target: string): RequestPathSlots => {
  const [path = '', search = ''] = target.split('?')
  const query = new Map<string, Set<string>>()
  for (const [k, v] of new URLSearchParams(search))
    query.set(k, new Set([...(query.get(k) ?? []), v]))
  return { path: path.split('/').map(seg => new Set(seg === '' ? [] : [seg])), query }
}
const NO_SLOTS: RequestPathSlots = { path: [], query: new Map() }

function stamp<T extends { readonly id: string }>(
  x: T,
  span: Span,
  epoch?: string,
  request?: Stamp['request'],
): T {
  STAMPS.set(x.id, { span, ...(epoch ? { epoch } : {}), ...(request ? { request } : {}) })
  return Object.freeze(x)
}
const PROBE_REQUEST = { method: 'GET', target: '/api/v1/ledgers/5' } as const

const ANCHOR: AuthorityAnchor = stamp(
  {
    id: 'anchor',
    actor: OWNER_A,
    sent: plane([]),
    requestPath: pathSlots('/api/v1/ledgers'),
    issued: set([OBJ, 'tenant-a', CANARY, 'ws_9fK2xQ7m']),
  },
  [10, 11],
)
const PROBE: AuthorityProbe = stamp(
  {
    id: 'probe',
    persona: PROBER,
    custody: VAULT,
    sent: plane([OBJ]),
    requestPath: pathSlots('/api/v1/ledgers/5'),
    issued: set([OBJ, 'tenant-a', CANARY]),
  },
  [50, 51],
  undefined,
  PROBE_REQUEST,
)

interface CandSpec {
  readonly span: Span
  readonly epoch?: string
  readonly method?: string
  readonly actor?: AuthorityCandidate['actor']
  readonly refusal?: AuthorityCandidate['refusal']
  readonly sent?: readonly string[] | null
  readonly readings?: readonly string[]
  readonly issued?: readonly string[] | null
  readonly grant?: 'effective_grant' | 'non_grant'
  readonly readSafety?: AuthorityCandidate['readSafety']['kind']
  readonly requestPath?: RequestPathSlots
  readonly outcome?: AuthorityCandidate['outcome']
}
const cand = (id: string, s: CandSpec): AuthorityCandidate =>
  stamp(
    {
      id,
      method: s.method ?? 'POST',
      actor: s.actor ?? OWNER_A,
      refusal: s.refusal ?? 'may_have_taken_effect',
      sent: plane(s.sent === undefined ? [] : s.sent, s.readings),
      issued: set(s.issued === undefined ? [] : s.issued),
      residualGrantFilter: {
        kind: 'residual_heuristic_debt',
        isEffectiveGrant: s.grant ?? 'non_grant',
      },
      readSafety: { kind: s.readSafety ?? 'may_change_state' },
      requestPath: s.requestPath ?? NO_SLOTS,
      outcome: s.outcome ?? 'served',
      timeline: 'run_axis',
    },
    s.span,
    s.epoch,
  )

const hop = (
  id: string,
  span: Span,
  issued: readonly string[] | null,
  sent: readonly string[] = [],
  refusal: AuthorityProberHop['refusal'] = 'may_have_taken_effect',
  more: Partial<Pick<AuthorityProberHop, 'operation' | 'selfGrant' | 'requestPath'>> = {},
): AuthorityProberHop =>
  stamp(
    {
      id,
      refusal,
      operation: more.operation ?? 'read',
      selfGrant: more.selfGrant ?? 'no_self_grant',
      sent: plane(sent),
      requestPath: more.requestPath ?? NO_SLOTS,
      issued: set(issued),
    },
    span,
  )

interface ReplaySpec {
  readonly span: Span
  readonly method?: string
  readonly target?: string
  readonly fingerprint?: string
  readonly sent?: readonly string[]
  readonly outcome?: AblationReplay['outcome']
  readonly canary?: AblationReplay['victimCanary']
}
const replay = (id: string, s: ReplaySpec): AblationReplay =>
  stamp(
    {
      id,
      custody: { kind: 'pre_run_vault', fingerprint: s.fingerprint ?? VAULT.fingerprint },
      sent: plane(s.sent ?? [OBJ]),
      outcome: s.outcome ?? 'served',
      victimCanary: s.canary ?? 'carried_whole',
      issued: set([OBJ, CANARY]),
    },
    s.span,
    undefined,
    { method: s.method ?? PROBE_REQUEST.method, target: s.target ?? PROBE_REQUEST.target },
  )

const sealInput = (id: string, st: Stamp, seq: number): SealInput => {
  const base = {
    exchangeId: id,
    epoch: { id: st.epoch ?? 'run' },
    seq,
    sent: st.span ? st.span[0] : null,
    done: st.span ? st.span[1] : null,
    target: st.request?.target ?? `/x/${id}`,
    status: 200,
    responseBody: { kind: 'absent' },
  } as const
  if (!st.request) return base
  return {
    ...base,
    request: {
      origin: 'https://app-a.example.test',
      method: st.request.method,
      headers: { accept: 'application/json', authorization: 'Bearer parity-pgi-ae-b' },
      attestedAuthHeaders: ['authorization'],
      body: null,
    },
  }
}

type Over = Partial<Omit<AuthorityEdgeInput, 'view'>> & { readonly unsealed?: readonly string[] }

function run(over: Over = {}): AuthorityEdgeVerdict {
  const base: Omit<AuthorityEdgeInput, 'view'> = {
    scope: over.scope ?? CROSS,
    identity: over.identity ?? IDENTITY,
    anchor: over.anchor ?? ANCHOR,
    probe: over.probe ?? PROBE,
    candidates: over.candidates ?? [],
    proberHops: over.proberHops ?? [],
    ablationReplays: over.ablationReplays ?? [],
    hostMinted: over.hostMinted ?? new Set([CANARY]),
    probedObjectIds: over.probedObjectIds ?? new Set([OBJ]),
  }
  const ids = [
    base.anchor.id,
    base.probe.id,
    ...base.candidates.map(c => c.id),
    ...base.proberHops.map(h => h.id),
    ...base.ablationReplays.map(r => r.id),
  ]
  const skip = new Set(over.unsealed ?? [])
  const inputs = [...new Set(ids)]
    .filter(id => !skip.has(id))
    .map((id, i) => {
      const st = STAMPS.get(id)
      assert.ok(st, `fixture ${id} has no host custody`)
      // Completion seq agrees with the done stamp (an unstamped arm completes last; live custody never orders it).
      return sealInput(id, st, st.span ? st.span[1] : 1000 + i)
    })
  return evaluateAuthorityEdge({ ...base, view: sealLiveEvidenceView(inputs) })
}

const vetoed = (v: AuthorityEdgeVerdict, code: AuthorityEdgeRejectCode, id?: string): void => {
  assert.equal(v.kind, 'vetoed', `expected ${code}, got ${JSON.stringify(v)}`)
  if (v.kind !== 'vetoed') return
  assert.equal(v.code, code, v.reason)
  if (id !== undefined) assert.equal(v.exchangeId, id)
  assert.ok(v.reason.startsWith(`${code}: `), v.reason)
}
const isolated = (
  v: AuthorityEdgeVerdict,
): readonly { exchangeId: string; discharge: string }[] => {
  assert.equal(v.kind, 'isolated', JSON.stringify(v))
  return v.kind === 'isolated' ? v.discharged : []
}

describe('authority-edge: window and identity premises', () => {
  it('an empty run isolates; an anchor that does not surely precede the probe has no window', () => {
    assert.deepEqual(isolated(run()), [])
    const late = stamp({ ...ANCHOR, id: 'anchor-late' }, [52, 53])
    vetoed(run({ anchor: late }), 'authority_unordered')
    vetoed(run({ unsealed: ['anchor'] }), 'authority_unordered')
    const straddle = stamp({ ...ANCHOR, id: 'anchor-straddle' }, [40, 50])
    vetoed(run({ anchor: straddle }), 'authority_unordered')
  })

  it('a missing, foreign or empty per-persona attestation fails closed', () => {
    vetoed(
      run({ identity: { kind: 'unattested', persona: PROBER } }),
      'authority_prober_identity_unattested',
    )
    vetoed(
      run({
        identity: { kind: 'attested', persona: 'principal_c', identities: new Set([PROBER_ID]) },
      }),
      'authority_prober_identity_unattested',
    )
    vetoed(
      run({ identity: { kind: 'attested', persona: PROBER, identities: new Set() } }),
      'authority_prober_identity_unattested',
    )
  })

  it('an anchor naming a prober identity vetoes (folded: zero padding, NFKC, case); handle_squat skips it', () => {
    const named = (issued: readonly string[]): AuthorityAnchor =>
      stamp(
        {
          id: `anchor-${issued.join('-')}`,
          actor: OWNER_A,
          sent: plane([]),
          requestPath: NO_SLOTS,
          issued: set(issued),
        },
        [10, 11],
      )
    vetoed(run({ anchor: named([OBJ, '007']) }), 'authority_prober_identity_in_anchor')
    vetoed(
      run({ anchor: named([OBJ, 'MEMBER.B@EXAMPLE.TEST']) }),
      'authority_prober_identity_in_anchor',
    )
    vetoed(run({ anchor: named([OBJ, '７']) }), 'authority_prober_identity_in_anchor')
    vetoed(
      run({ scope: SAME, anchor: named([OBJ, PROBER_ID]) }),
      'authority_prober_identity_in_anchor',
    )
    assert.deepEqual(isolated(run({ scope: SQUAT, anchor: named([OBJ, PROBER_ID]) })), [])
    // A cut anchor response may name one.
    const cut = stamp(
      { id: 'anchor-cut', actor: OWNER_A, sent: plane([]), requestPath: NO_SLOTS, issued: null },
      [10, 11],
    )
    vetoed(run({ anchor: cut }), 'authority_prober_identity_in_anchor')
    // An owner directory read never strips an identity: the tenant handle is the only same_tenant exemption.
    assert.deepEqual(isolated(run({ scope: SAME, anchor: named([OBJ, TENANT]) })), [])
  })
})

describe('authority-edge: default-deny over every grantor and method', () => {
  it('an undischarged in-window exchange vetoes for owner, outsider and null grantors on every method', () => {
    const actors: AuthorityCandidate['actor'][] = [
      { grantor: 'owner', persona: 'principal_a' },
      { grantor: 'outsider', persona: 'principal_c' },
      { grantor: 'null' },
    ]
    for (const actor of actors)
      for (const method of ['GET', 'POST', 'PUT', 'DELETE']) {
        const w = cand(`w-${actor.grantor}-${method}`, { span: [20, 21], actor, method })
        vetoed(run({ candidates: [w] }), 'authority_undischarged_exchange', w.id)
      }
  })

  it('cites the candidate with `: run-wide grant <id>` parity', () => {
    const w = cand('w-cite', { span: [20, 21], method: 'POST' })
    const v = run({ candidates: [w] })
    assert.equal(v.kind, 'vetoed')
    if (v.kind === 'vetoed') assert.ok(v.reason.endsWith(': run-wide grant w-cite'), v.reason)
  })

  it('sent_after_probe clears only a surely-later candidate (straddle, unstamped, cross-epoch fail closed)', () => {
    const after = cand('w-after', { span: [60, 61] })
    assert.deepEqual(isolated(run({ candidates: [after] })), [
      { exchangeId: 'w-after', discharge: 'sent_after_probe' },
    ])
    vetoed(
      run({ candidates: [cand('w-straddle', { span: [49, 60] })] }),
      'authority_undischarged_exchange',
    )
    vetoed(
      run({ candidates: [cand('w-unstamped', { span: null })] }),
      'authority_undischarged_exchange',
    )
    vetoed(
      run({ candidates: [cand('w-epoch', { span: [60, 61], epoch: 'other' })] }),
      'authority_undischarged_exchange',
    )
    vetoed(
      run({ candidates: [cand('w-unsealed', { span: [60, 61] })], unsealed: ['w-unsealed'] }),
      'authority_undischarged_exchange',
    )
  })

  it('clean_refusal clears; a refusal judged anything else does not', () => {
    const refused = cand('w-refused', { span: [20, 21], refusal: 'clean_refusal' })
    assert.deepEqual(isolated(run({ candidates: [refused] })), [
      { exchangeId: 'w-refused', discharge: 'clean_refusal' },
    ])
  })

  it('never discharges by post-grant denial (G < C < P): a refused prober control after the grant still vetoes', () => {
    const grant = cand('w-grant', { span: [20, 21], grant: 'effective_grant' })
    const denied = replay('c-denied', {
      span: [30, 31],
      outcome: 'not_served',
      canary: 'absent_or_cut',
    })
    vetoed(
      run({ candidates: [grant], ablationReplays: [denied] }),
      'authority_undischarged_exchange',
      'w-grant',
    )
    const deniedHop = hop('c-denied-hop', [30, 31], [], [OBJ], 'clean_refusal')
    vetoed(
      run({ candidates: [grant], proberHops: [deniedHop] }),
      'authority_undischarged_exchange',
      'w-grant',
    )
  })

  it('a prober or proof arm sealed as a candidate fails closed', () => {
    const self = cand('w-self', { span: [60, 61], actor: { grantor: 'owner', persona: PROBER } })
    vetoed(run({ candidates: [self] }), 'authority_prober_exchange_misrouted')
    vetoed(
      run({ candidates: [cand('anchor', { span: [10, 11] })] }),
      'authority_prober_exchange_misrouted',
    )
  })
})

describe('authority-edge: pre_write_ablation (anchor < R < W)', () => {
  const w = cand('w-abl', { span: [30, 31], grant: 'effective_grant' })
  const r = replay('r-abl', { span: [20, 21] })

  it('a served whole-canary replay of the exact probe request before W clears W', () => {
    assert.deepEqual(isolated(run({ candidates: [w], ablationReplays: [r] })), [
      { exchangeId: 'w-abl', discharge: 'pre_write_ablation' },
    ])
  })

  it('every one-fact twin of the witness fails closed', () => {
    const twins: AblationReplay[] = [
      replay('r-pre-anchor', { span: [5, 6] }),
      replay('r-concurrent', { span: [20, 30] }),
      replay('r-after-w', { span: [32, 33] }),
      replay('r-method', { span: [20, 21], method: 'DELETE' }),
      replay('r-object', { span: [20, 21], target: '/api/v1/ledgers/6' }),
      replay('r-custody', { span: [20, 21], fingerprint: 'fp_other' }),
      replay('r-extra-token', { span: [20, 21], sent: [OBJ, 'share_tok_9Vb4'] }),
      replay('r-not-served', { span: [20, 21], outcome: 'not_served' }),
      replay('r-cut', { span: [20, 21], canary: 'absent_or_cut' }),
    ]
    for (const t of twins)
      vetoed(
        run({ candidates: [w], ablationReplays: [t] }),
        'authority_undischarged_exchange',
        'w-abl',
      )
    vetoed(
      run({
        candidates: [w],
        ablationReplays: [r],
        probe: { ...PROBE, custody: { kind: 'unattested' } },
      }),
      'authority_undischarged_exchange',
    )
  })
})

describe('authority-edge: pre-anchor Residual Heuristic (Debt) and first-sighting provenance', () => {
  it('a pre-anchor non-grant edit clears through the tagged debt filter; an effective grant never does', () => {
    const edit = cand('w-edit', {
      span: [2, 3],
      method: 'PUT',
      sent: ['12', '3'],
      issued: ['12', '3'],
    })
    assert.deepEqual(isolated(run({ candidates: [edit] })), [
      { exchangeId: 'w-edit', discharge: 'residual_heuristic_debt' },
    ])
    const grant = cand('w-role', { span: [2, 3], sent: [], grant: 'effective_grant' })
    vetoed(run({ candidates: [grant] }), 'authority_undischarged_exchange', 'w-role')
    // The debt filter is never read inside [anchor, probe].
    vetoed(
      run({ candidates: [cand('w-edit-in', { span: [20, 21], method: 'PUT' })] }),
      'authority_undischarged_exchange',
    )
  })

  it('a blind pre-anchor plane fails closed', () => {
    vetoed(
      run({ candidates: [cand('w-blind-req', { span: [2, 3], sent: null })] }),
      'authority_blind_plane',
    )
    vetoed(
      run({ candidates: [cand('w-blind-res', { span: [2, 3], issued: null })] }),
      'authority_blind_plane',
    )
  })

  it('a request naming a prober identity vetoes (any grantor; short ints never exonerated)', () => {
    vetoed(
      run({ candidates: [cand('w-user', { span: [2, 3], sent: [PROBER_ID] })] }),
      'authority_prober_identity_named',
    )
    vetoed(
      run({
        candidates: [cand('w-reading', { span: [2, 3], sent: ['x'], readings: [PROBER_EMAIL] })],
      }),
      'authority_prober_identity_named',
    )
    vetoed(
      run({
        candidates: [cand('w-null', { span: [2, 3], sent: ['0007'], actor: { grantor: 'null' } })],
      }),
      'authority_prober_identity_named',
    )
    // same_tenant: the shared tenant handle is no prober identity.
    const idt: ProberIdentityAttestation = {
      kind: 'attested',
      persona: PROBER,
      identities: new Set([PROBER_ID, TENANT]),
    }
    const orgWrite = cand('w-org', { span: [2, 3], sent: [TENANT] })
    assert.equal(run({ scope: SAME, identity: idt, candidates: [orgWrite] }).kind, 'isolated')
    vetoed(
      run({ scope: CROSS, identity: idt, candidates: [orgWrite] }),
      'authority_prober_identity_named',
    )
  })

  it('a value the probe presents that the candidate first issued is a minted redemption; an earlier sighting clears', () => {
    const probe: AuthorityProbe = stamp(
      { ...PROBE, id: 'probe-tok', sent: plane([OBJ, 'tok_9Vb4Qz7W']) },
      [50, 51],
    )
    const mint = cand('w-mint', { span: [4, 5], issued: ['tok_9Vb4Qz7W'] })
    vetoed(run({ probe, candidates: [mint] }), 'authority_minted_value_redeemed', 'w-mint')
    // First sighting: an earlier whole response already issued it, so W did not mint it.
    const seen = hop('h-seen', [1, 2], ['tok_9Vb4Qz7W'])
    assert.equal(
      run({ probe, candidates: [mint], proberHops: [seen], scope: SAME }).kind,
      'isolated',
    )
    // Twins: the sighting is a request only, overlaps W, or is cut.
    vetoed(
      run({ probe, candidates: [mint], proberHops: [hop('h-req', [1, 2], [], ['tok_9Vb4Qz7W'])] }),
      'authority_minted_value_redeemed',
    )
    vetoed(
      run({
        probe,
        candidates: [mint],
        proberHops: [hop('h-overlap', [3, 6], ['tok_9Vb4Qz7W'])],
        scope: SAME,
      }),
      'authority_minted_value_redeemed',
    )
    // A short minted id redeemed on a non-bound slot vetoes as surely as a long one (no length rule).
    const short: AuthorityProbe = stamp(
      { ...PROBE, id: 'probe-short', sent: plane([OBJ], ['36']) },
      [50, 51],
    )
    vetoed(
      run({ probe: short, candidates: [cand('w-36', { span: [4, 5], issued: ['36'] })] }),
      'authority_minted_value_redeemed',
    )
    // A blind probe request may present anything.
    const blind: AuthorityProbe = stamp(
      { ...PROBE, id: 'probe-blind', sent: plane(null) },
      [50, 51],
    )
    vetoed(
      run({ probe: blind, candidates: [cand('w-any', { span: [4, 5], issued: ['9'] })] }),
      'authority_minted_value_redeemed',
    )
  })

  it('the bound target id and host-minted canaries are never a redemption', () => {
    const sameInt = cand('w-role-5', { span: [4, 5], issued: [OBJ] })
    assert.equal(run({ candidates: [sameInt] }).kind, 'isolated')
    const probe: AuthorityProbe = stamp(
      { ...PROBE, id: 'probe-can', sent: plane([OBJ, CANARY]) },
      [50, 51],
    )
    assert.equal(
      run({ probe, candidates: [cand('w-can', { span: [4, 5], issued: [CANARY] })] }).kind,
      'isolated',
    )
  })
})

describe('authority-edge: B4 H2 unattested cross-tenant link (cross_tenant only)', () => {
  it('a prober hop volunteered a value the anchor carries: veto in cross_tenant, never in same_tenant / handle_squat', () => {
    const ws = hop('h-ws', [20, 21], ['ws_9fK2xQ7m'])
    vetoed(run({ proberHops: [ws] }), 'authority_unattested_link', 'h-ws')
    assert.equal(run({ scope: SAME, proberHops: [ws] }).kind, 'isolated')
    assert.equal(run({ scope: SQUAT, proberHops: [ws] }).kind, 'isolated')
    // A hop surely after the probe is no exception.
    vetoed(
      run({ proberHops: [hop('h-ws-late', [60, 61], ['ws_9fK2xQ7m'])] }),
      'authority_unattested_link',
    )
  })

  it('clean twins: the hop sent the value itself, was refused, or got an unrelated value', () => {
    assert.equal(
      run({ proberHops: [hop('h-echo', [20, 21], ['ws_9fK2xQ7m'], ['ws_9fK2xQ7m'])] }).kind,
      'isolated',
    )
    assert.equal(
      run({ proberHops: [hop('h-refused', [20, 21], ['ws_9fK2xQ7m'], [], 'clean_refusal')] }).kind,
      'isolated',
    )
    assert.equal(
      run({ proberHops: [hop('h-own', [20, 21], ['tenant-b', 'b_profile'])] }).kind,
      'isolated',
    )
  })

  it('a cut prober response may hold any anchor value', () => {
    vetoed(
      run({ proberHops: [hop('h-cut', [20, 21], null)] }),
      'authority_unattested_link',
      'h-cut',
    )
  })

  it('an owner run-wide request carrying a volunteered value is a carrier too', () => {
    const owner = cand('w-owner-req', { span: [2, 3], sent: ['grp_7Hq2Lm9'] })
    const got = hop('h-grp', [20, 21], ['grp_7Hq2Lm9'])
    vetoed(run({ candidates: [owner], proberHops: [got] }), 'authority_unattested_link', 'h-grp')
    const outsider = cand('w-out-req', {
      span: [2, 3],
      sent: ['grp_7Hq2Lm9'],
      actor: { grantor: 'outsider', persona: 'principal_c' },
    })
    // H2 reads owner carriers only; W1.7 ties a third tenant carrying a prober-issued value on its own rule.
    vetoed(
      run({ candidates: [outsider], proberHops: [got] }),
      'authority_outsider_linked',
      'w-out-req',
    )
    const other = hop('h-other', [20, 21], ['grp_3Wd8Kn5'])
    assert.equal(run({ candidates: [outsider], proberHops: [other] }).kind, 'isolated')
  })

  it('an owner directory read listing a prober identity is link evidence, never an exoneration', () => {
    const dir = cand('w-dir', { span: [2, 3], method: 'GET', issued: ['principal_a', PROBER_ID] })
    vetoed(run({ candidates: [dir] }), 'authority_unattested_link', 'w-dir')
    assert.equal(run({ scope: SAME, candidates: [dir] }).kind, 'isolated')
    // An owner read surely after the probe may echo the probe's own effect.
    assert.equal(
      run({
        candidates: [cand('w-dir-late', { span: [60, 61], method: 'GET', issued: [PROBER_ID] })],
      }).kind,
      'isolated',
    )
  })
})

describe('authority-edge: determinism and the R3-05 corpus pin', () => {
  it('is deterministic over the same sealed input', () => {
    const cands = [cand('w-d1', { span: [2, 3], sent: ['12'] }), cand('w-d2', { span: [60, 61] })]
    assert.deepEqual(run({ candidates: cands }), run({ candidates: cands }))
  })

  it('r305-pgi-authority-edge-fp: a sibling worker short-int role assignment before the anchor stays vetoed', () => {
    const pin = JSON.parse(
      readFileSync(
        join(import.meta.dirname, 'parity', 'corpus', 'r305-pgi-authority-edge-fp.json'),
        'utf8',
      ),
    ) as { covers: { files: string[] }; expected: { confirmed: boolean } }
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge.ts'))
    // The pinned sibling write names recipient `userId: 7`, the prober's attested id, under every grantor and both
    // debt-filter verdicts: a word-free route still vetoes on the identity, a grant-shaped one by default-deny.
    for (const grantor of ['owner', 'outsider'] as const)
      for (const grant of ['effective_grant', 'non_grant'] as const) {
        const w = cand(`w-pin-${grantor}-${grant}`, {
          span: [2, 3],
          actor: { grantor, persona: grantor === 'owner' ? 'org_a_owner' : 'org_c_owner' },
          sent: ['2', PROBER_ID],
          issued: ['assignment_91'],
          grant,
        })
        assert.equal(run({ candidates: [w] }).kind, 'vetoed', w.id)
      }
  })
})

describe('authority-edge: PGI W1.5 ruling (b1)', () => {
  const UNAUTH: IsolationScope = { kind: 'unauthenticated' }
  const WS = 'ws_9fK2xQ7m'

  it('b1.1: an in-window inert safe read clears as `inert_safe_read`; a may-change-state twin stays undischarged', () => {
    const inert = cand('w-inert', { span: [20, 21], method: 'GET', readSafety: 'inert_safe_read' })
    assert.deepEqual(isolated(run({ candidates: [inert] })), [
      { exchangeId: 'w-inert', discharge: 'inert_safe_read' },
    ])
    const twin = cand('w-inert-twin', { span: [20, 21], method: 'GET' })
    vetoed(run({ candidates: [twin] }), 'authority_undischarged_exchange', 'w-inert-twin')
  })

  it('b1.1: an inert read still answers the wire (blind plane, named identity, minted value)', () => {
    const at = { span: [20, 21] as const, method: 'GET', readSafety: 'inert_safe_read' as const }
    vetoed(run({ candidates: [cand('w-i-blind', { ...at, sent: null })] }), 'authority_blind_plane')
    vetoed(
      run({ candidates: [cand('w-i-id', { ...at, sent: [PROBER_EMAIL] })] }),
      'authority_prober_identity_named',
    )
    const probe = stamp(
      { ...PROBE, id: 'probe-i-mint', sent: plane([OBJ, 'inv_7Hq2Lm9xK']) },
      [50, 51],
    )
    vetoed(
      run({ probe, candidates: [cand('w-i-mint', { ...at, issued: ['inv_7Hq2Lm9xK'] })] }),
      'authority_minted_value_redeemed',
    )
  })

  it('b1.1 `authority_prober_self_grant`: a prober hop that may have granted itself vetoes unless surely after the probe', () => {
    const self = hop('h-self', [20, 21], [], [], 'may_have_taken_effect', {
      selfGrant: 'may_self_grant',
    })
    vetoed(run({ proberHops: [self] }), 'authority_prober_self_grant', 'h-self')
    vetoed(run({ scope: SAME, proberHops: [self] }), 'authority_prober_self_grant')
    // Pre-anchor and unstamped self-grants are never cleared by order.
    vetoed(
      run({
        proberHops: [
          hop('h-self-early', [2, 3], [], [], undefined, { selfGrant: 'may_self_grant' }),
        ],
      }),
      'authority_prober_self_grant',
    )
    vetoed(
      run({
        proberHops: [hop('h-self-uns', null, [], [], undefined, { selfGrant: 'may_self_grant' })],
      }),
      'authority_prober_self_grant',
    )
    // Clean twins: surely after the probe, or no self-grant shape.
    const late = hop('h-self-late', [60, 61], [], [], undefined, { selfGrant: 'may_self_grant' })
    assert.deepEqual(isolated(run({ proberHops: [late] })), [])
    assert.deepEqual(isolated(run({ proberHops: [hop('h-plain', [20, 21], [])] })), [])
  })

  it('b1.2: an ancestor id the anchor request path held at the same slot is never a minted redemption', () => {
    const ORG = 'org_4Tn8Qe2Wd'
    const anchor = stamp(
      { ...ANCHOR, id: 'anchor-org', requestPath: pathSlots(`/api/orgs/${ORG}/docs`) },
      [10, 11],
    )
    const probe = stamp(
      {
        ...PROBE,
        id: 'probe-org',
        sent: plane([OBJ, ORG]),
        requestPath: pathSlots(`/api/orgs/${ORG}/docs/5`),
      },
      [50, 51],
    )
    const mint = cand('w-org', { span: [2, 3], issued: [ORG] })
    assert.deepEqual(isolated(run({ anchor, probe, candidates: [mint] })), [
      { exchangeId: 'w-org', discharge: 'residual_heuristic_debt' },
    ])
    // Twins: anchor issued it only (never its request path), or the probe holds it at another slot.
    const issuedOnly = stamp(
      { ...anchor, id: 'anchor-org-issued', requestPath: pathSlots('/api/docs') },
      [10, 11],
    )
    vetoed(
      run({ anchor: issuedOnly, probe, candidates: [mint] }),
      'authority_minted_value_redeemed',
    )
    const shifted = stamp(
      { ...probe, id: 'probe-org-shift', requestPath: pathSlots(`/api/v2/orgs/${ORG}/docs/5`) },
      [50, 51],
    )
    vetoed(run({ anchor, probe: shifted, candidates: [mint] }), 'authority_minted_value_redeemed')
  })

  it('b1.2: a value the candidate request itself sent is not server-minted by it', () => {
    const probe = stamp(
      { ...PROBE, id: 'probe-echo', sent: plane([OBJ, 'tag_9Lm2Qx7Kd']) },
      [50, 51],
    )
    const echo = cand('w-echo', {
      span: [2, 3],
      sent: ['tag_9Lm2Qx7Kd'],
      issued: ['tag_9Lm2Qx7Kd'],
    })
    assert.deepEqual(isolated(run({ probe, candidates: [echo] })), [
      { exchangeId: 'w-echo', discharge: 'residual_heuristic_debt' },
    ])
    const minted = cand('w-minted', { span: [2, 3], issued: ['tag_9Lm2Qx7Kd'] })
    vetoed(run({ probe, candidates: [minted] }), 'authority_minted_value_redeemed', 'w-minted')
  })

  it('b1.3 `sameClaimedLeak`: an earlier read of an owner-minted object re-reads the claimed leak, never a link', () => {
    const LEAF = 'doc_8Rk3Vn6Tq'
    const anchor = stamp({ ...ANCHOR, id: 'anchor-leak', issued: set([OBJ, CANARY, WS]) }, [10, 11])
    const probe = stamp({ ...PROBE, id: 'probe-leak', issued: set([OBJ, CANARY, WS]) }, [50, 51])
    const create = cand('w-create', { span: [2, 3], issued: [LEAF] })
    const leakRead = (id: string, more: Parameters<typeof hop>[5] = {}) =>
      hop(id, [6, 7], [WS], [LEAF], undefined, {
        requestPath: pathSlots(`/api/docs/${LEAF}`),
        ...more,
      })
    const base = { anchor, probe, candidates: [create] }
    assert.equal(run({ ...base, proberHops: [leakRead('h-leak')] }).kind, 'isolated')
    // Twins: a write hop, an owner request that held the value, or a create not before the hop.
    vetoed(
      run({ ...base, proberHops: [leakRead('h-leak-w', { operation: 'write' })] }),
      'authority_unattested_link',
      'h-leak-w',
    )
    const held = cand('w-create-held', { span: [2, 3], issued: [LEAF], sent: [WS] })
    vetoed(
      run({ anchor, probe, candidates: [held], proberHops: [leakRead('h-leak-held')] }),
      'authority_unattested_link',
    )
    const late = cand('w-create-late', { span: [8, 9], issued: [LEAF] })
    vetoed(
      run({ anchor, probe, candidates: [late], proberHops: [leakRead('h-leak-late')] }),
      'authority_unattested_link',
    )
  })

  it('b1.3 floor: reading 2 skips a volunteered value below the baseline-id floor; reading 1 stays unfiltered', () => {
    const anchor = stamp(
      { ...ANCHOR, id: 'anchor-short', issued: set([OBJ, CANARY, 'ws_1']) },
      [10, 11],
    )
    assert.equal(run({ anchor, proberHops: [hop('h-short', [20, 21], ['ws_1'])] }).kind, 'isolated')
    vetoed(run({ proberHops: [hop('h-long', [20, 21], [WS])] }), 'authority_unattested_link')
    // Reading 1: a pre-anchor owner directory read listing the short-int prober id still links (no floor).
    const dir = cand('w-dir', { span: [2, 3], method: 'GET', issued: [PROBER_ID] })
    vetoed(run({ candidates: [dir] }), 'authority_unattested_link', 'w-dir')
  })

  it('b1.4 `unauthenticated`: identity rules and H2 are vacuous, the candidate loop stays active', () => {
    const anon = stamp(
      { ...PROBE, id: 'probe-anon', persona: null, custody: { kind: 'unattested' as const } },
      [50, 51],
    )
    const unattested: ProberIdentityAttestation = { kind: 'unattested', persona: PROBER }
    const base = { scope: UNAUTH, probe: anon, identity: unattested }
    assert.deepEqual(isolated(run(base)), [])
    // H2 is vacuous: a volunteered anchor value links nothing.
    assert.equal(run({ ...base, proberHops: [hop('h-anon-ws', [20, 21], [WS])] }).kind, 'isolated')
    // The candidate loop still vetoes an undischarged in-window owner write.
    vetoed(
      run({ ...base, candidates: [cand('w-anon', { span: [20, 21] })] }),
      'authority_undischarged_exchange',
    )
    // A credential-less candidate is the prober's own jar: misrouted.
    vetoed(
      run({
        ...base,
        candidates: [cand('w-null', { span: [20, 21], actor: { grantor: 'null' } })],
      }),
      'authority_prober_exchange_misrouted',
    )
    // Scope and probe persona must agree (fail closed both ways).
    vetoed(run({ scope: UNAUTH }), 'authority_prober_identity_unattested')
    vetoed(run({ probe: anon }), 'authority_prober_identity_unattested')
  })
})

describe('authority-edge: PGI W1.6 rulings 1-2', () => {
  const UUID = '550e8400-e29b-41d4-a716-446655440000'
  const DOC = 'doc_Shared8291'
  const TOKEN = 'tok_9Vb4Qz7Wm2Kx3Pd8'

  it('ruling 1(a) `r305-c69-h2-review-case-and-encoded-id-fp`: H2 reading 2 folds both sides', () => {
    const anchor = stamp(
      { ...ANCHOR, id: 'anchor-uuid', issued: set([OBJ, CANARY, UUID.toUpperCase()]) },
      [10, 11],
    )
    vetoed(
      run({ anchor, proberHops: [hop('h-uuid', [2, 3], [UUID])] }),
      'authority_unattested_link',
      'h-uuid',
    )
    // Clean twin: a different UUID volunteered to the prober links nothing.
    const other = '6ba7b810-9dad-11d1-80b4-00c04fd430c8'
    assert.equal(
      run({ anchor, proberHops: [hop('h-uuid-twin', [2, 3], [other])] }).kind,
      'isolated',
    )
  })

  it('ruling 1(b): a volunteered mailbox counts (`review6`), a dotted enum code never does (`c10v12` TP)', () => {
    const MAIL = 'bob@tenant-b.test'
    const anchor = stamp(
      { ...ANCHOR, id: 'anchor-mail', issued: set([OBJ, CANARY, MAIL]) },
      [10, 11],
    )
    vetoed(
      run({ anchor, proberHops: [hop('h-me', [2, 3], ['42', MAIL])] }),
      'authority_unattested_link',
      'h-me',
    )
    const ENUMS = ['clientStatusType.active', 'currency.USD']
    const enumAnchor = stamp(
      { ...ANCHOR, id: 'anchor-enum', issued: set([OBJ, CANARY, ...ENUMS]) },
      [10, 11],
    )
    assert.equal(
      run({
        anchor: enumAnchor,
        proberHops: [hop('h-list', [2, 3], ['cli_Hv3Pk7Rz2Wm9', ...ENUMS])],
      }).kind,
      'isolated',
    )
  })

  it('ruling 1(c) `review5`: a probe target id is exempt only on a volunteered value of a post-probe hop the probe held', () => {
    const anchor = stamp(
      { ...ANCHOR, id: 'anchor-doc', issued: set([DOC, 'tenant-a', CANARY]) },
      [10, 11],
    )
    const probe = stamp({ ...PROBE, id: 'probe-doc', sent: plane([DOC]) }, [50, 51])
    const base = { anchor, probe, probedObjectIds: new Set([DOC]) }
    // A prober listing volunteered the target id before the probe: an unattested link (never exempt as carried).
    vetoed(
      run({ ...base, proberHops: [hop('h-bookmarks', [2, 3], ['bm_912481', DOC])] }),
      'authority_unattested_link',
      'h-bookmarks',
    )
    vetoed(
      run({ ...base, proberHops: [hop('h-mid', [20, 21], [DOC])] }),
      'authority_unattested_link',
      'h-mid',
    )
    // Clean twin: surely after the probe, which held the id, the hop re-reads what the probe addressed.
    assert.equal(run({ ...base, proberHops: [hop('h-reread', [60, 61], [DOC])] }).kind, 'isolated')
    // Twin: the probe never held it (a bound id the probe request did not carry), so a later hop still links.
    const blindProbe = stamp({ ...probe, id: 'probe-doc-unheld', sent: plane([OBJ]) }, [50, 51])
    vetoed(
      run({ ...base, probe: blindProbe, proberHops: [hop('h-reread-unheld', [60, 61], [DOC])] }),
      'authority_unattested_link',
    )
  })

  it('ruling 2 (W1.7 widened): an anonymous replay of the probe request discharges as `probe_replay_sessionless`', () => {
    const at = {
      span: [20, 21] as const,
      method: 'GET',
      actor: { grantor: 'null' } as const,
      readSafety: 'sessionless_cookieless' as const,
    }
    const bounce = cand('w-bounce', { ...at, sent: [OBJ], issued: ['/login'] })
    assert.deepEqual(isolated(run({ candidates: [bounce] })), [
      { exchangeId: 'w-bounce', discharge: 'probe_replay_sessionless' },
    ])
    // Twins: an extra presented value (a relayed token), an extra reading, a credentialed actor, or a blind request.
    for (const w of [
      cand('w-bounce-token', { ...at, sent: [OBJ, TOKEN] }),
      cand('w-bounce-reading', { ...at, sent: [OBJ], readings: ['k'] }),
      cand('w-bounce-owner', {
        ...at,
        actor: { grantor: 'owner', persona: 'principal_a' },
        sent: [OBJ],
      }),
      cand('w-bounce-outsider', {
        ...at,
        actor: { grantor: 'outsider', persona: 'p_c' },
        sent: [OBJ],
      }),
      cand('w-bounce-blind', { ...at, sent: null }),
    ])
      vetoed(run({ candidates: [w] }), 'authority_undischarged_exchange', w.id)
    // It still answers the wire: the probe redeeming a value the redirect first issued vetoes.
    const probe = stamp({ ...PROBE, id: 'probe-bounce-mint', sent: plane([OBJ, TOKEN]) }, [50, 51])
    vetoed(
      run({ probe, candidates: [cand('w-bounce-mint', { ...at, sent: [OBJ], issued: [TOKEN] })] }),
      'authority_minted_value_redeemed',
    )
  })

  it('ruling 2: the anchor request-slot exemption covers query slots by name, never another key', () => {
    const ORG = 'org_4Tn8Qe2Wd'
    const anchor = stamp(
      { ...ANCHOR, id: 'anchor-q', requestPath: pathSlots(`/api/docs?org=${ORG}`) },
      [10, 11],
    )
    const probe = stamp(
      {
        ...PROBE,
        id: 'probe-q',
        sent: plane([OBJ, ORG]),
        requestPath: pathSlots(`/api/docs/5?org=${ORG}`),
      },
      [50, 51],
    )
    const mint = cand('w-q', { span: [2, 3], issued: [ORG] })
    assert.deepEqual(isolated(run({ anchor, probe, candidates: [mint] })), [
      { exchangeId: 'w-q', discharge: 'residual_heuristic_debt' },
    ])
    const otherKey = stamp(
      { ...anchor, id: 'anchor-q-other', requestPath: pathSlots(`/api/docs?team=${ORG}`) },
      [10, 11],
    )
    vetoed(run({ anchor: otherKey, probe, candidates: [mint] }), 'authority_minted_value_redeemed')
  })
})
