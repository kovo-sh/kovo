// @kernel
/**
 * PGI W1.9 Stream B: the causal authority edge's three consolidations.
 *
 *  1. one in-run seed predicate (`inRunOf`) shared by the H2 link readings, `outsiderLink` and the edge's `hostExempt`:
 *     the mint ledger (in-run seeds only, never a `victim_baseline_id`) plus a high-entropy host-format canary the anchor
 *     or an owner candidate's request held before any response surely issued it. The R3-05
 *     `r305-rsr-final-w1-outside-grant-setup-exempt-a7641460fd54-fp` duplicate-key body stays blind only when the adapter
 *     preserves `rawRequestBodies` (pinned here);
 *  2. `outsiderLink` ties on host provenance only (pmr-d637d6dce2e9 reverted a value-shape floor): an alphabetic handle,
 *     slug or plain word issued to the prober side ties a third tenant exactly like `1234` (R3-05 pin
 *     `r305-pgi-w19-outsider-alpha-handle-d637d6dce2e9-fp` replays here), and H2 reading 1 stays unfiltered;
 *  3. the unified `GrantShape` read clearance (`inertGrantObjectRead`, prior-run `unreaching_third_party`) read identically
 *     by `readSafety` and the pre-anchor / unstamped residual filter; a bare action `GET` and a prober `selfGrant` keep
 *     vetoing, and a nested grant read that hands over a value the probe presents still rejects (R3-05 pin
 *     `r305-pgi-w19-authority-edge-fp` replays here through the composer).
 *
 * Every discharge has rejecting clean twins that differ in one wire fact. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  evaluateAuthorityEdge,
  type AuthorityAnchor,
  type AuthorityCandidate,
  type AuthorityEdgeInput,
  type AuthorityEdgeRejectCode,
  type AuthorityEdgeVerdict,
  type AuthorityProbe,
  type AuthorityProberHop,
  type RequestPathSlots,
} from '../src/server/kernel/causal/authority-edge.ts'
import type { GrantHopSent } from '../src/server/kernel/causal/grant-window.ts'
import type { PreRunVaultCustody } from '../src/server/kernel/causal/handle-flow.ts'
import {
  evaluateRunGrantIsolation,
  type GrantShape,
  type RunGrantIsolationInput,
  type RunGrantIsolationVerdict,
} from '../src/server/kernel/causal/run-grant-isolation.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

// ---------------------------------------------------------------------------------------------------------------------
// Leaf scaffold: `evaluateAuthorityEdge` over a live-custody sealed view (host stamps only).
// ---------------------------------------------------------------------------------------------------------------------

const OBJ = 'doc_Tq7Lm2Wx9'
const CANARY = 'kovo_tc_6d1a9e3c7b5f2a8d4e0c6b2f8a4d1e73'
/** An earlier round's own canary: high-entropy host format, absent from this run's mint ledger. */
const EARLIER = 'kovo_tc_9a3f6c1e8d4b2a7f5c0e3d9b6a1f4c82'
const LOW_ENTROPY = 'kovo_tc_00000000000000000000000000000000'
/** A `victim_baseline_id`: a pre-existing shared object id, never an in-run seed. */
const BASELINE_ID = 'doc_Shared8291'
const USER_ID = 'usr_7Kq2Wm9Xp'
const OWNER = { grantor: 'owner', persona: 'principal_a' } as const
const OUTSIDER = { grantor: 'outsider', persona: 'principal_c' } as const
const NO_SLOTS: RequestPathSlots = { path: [], query: new Map() }
const SPANS = new Map<string, readonly [number, number]>()

const plane = (held: readonly string[]): GrantHopSent => ({
  kind: 'read',
  held: new Set(held),
  readings: new Set(),
})
function at<T extends { readonly id: string }>(x: T, span: readonly [number, number]): T {
  SPANS.set(x.id, span)
  return Object.freeze(x)
}
const pathSlots = (target: string): RequestPathSlots => ({
  path: target.split('/').map(seg => new Set(seg === '' ? [] : [seg])),
  query: new Map(),
})

const ANCHOR: AuthorityAnchor = at(
  {
    id: 'anchor',
    actor: OWNER,
    sent: plane([]),
    requestPath: pathSlots('/api/docs'),
    issued: new Set([OBJ, CANARY]),
  },
  [10, 11],
)
const PROBE: AuthorityProbe = at(
  {
    id: 'probe',
    persona: 'principal_b',
    custody: { kind: 'pre_run_vault', fingerprint: 'fp_b' },
    sent: plane(['api', 'docs', OBJ]),
    requestPath: pathSlots(`/api/docs/${OBJ}`),
    issued: new Set([OBJ, CANARY]),
  },
  [50, 51],
)

interface CandSpec {
  readonly span: readonly [number, number]
  readonly actor?: AuthorityCandidate['actor']
  readonly sent?: readonly string[]
  readonly issued?: readonly string[]
}
const cand = (id: string, s: CandSpec): AuthorityCandidate =>
  at(
    {
      id,
      method: 'GET',
      actor: s.actor ?? OWNER,
      refusal: 'may_have_taken_effect',
      sent: plane(s.sent ?? []),
      issued: new Set(s.issued ?? []),
      residualGrantFilter: { kind: 'residual_heuristic_debt', isEffectiveGrant: 'non_grant' },
      readSafety: { kind: 'inert_safe_read' },
      requestPath: NO_SLOTS,
      outcome: 'served',
      timeline: 'run_axis',
    },
    s.span,
  )
const hop = (
  id: string,
  span: readonly [number, number],
  issued: readonly string[],
  sent: readonly string[] = [],
): AuthorityProberHop =>
  at(
    {
      id,
      refusal: 'may_have_taken_effect',
      operation: 'read',
      selfGrant: 'no_self_grant',
      sent: plane(sent),
      requestPath: NO_SLOTS,
      issued: new Set(issued),
    },
    span,
  )

function edge(over: Partial<Omit<AuthorityEdgeInput, 'view'>> = {}): AuthorityEdgeVerdict {
  const base: Omit<AuthorityEdgeInput, 'view'> = {
    scope: { kind: 'cross_tenant' },
    identity: {
      kind: 'attested',
      persona: 'principal_b',
      identities: new Set(['member.b@example.test', 'bee']),
    },
    anchor: ANCHOR,
    probe: PROBE,
    candidates: [],
    proberHops: [],
    ablationReplays: [],
    hostMinted: new Set([CANARY]),
    probedObjectIds: new Set([OBJ]),
    ...over,
  }
  const ids = [base.anchor, base.probe, ...base.candidates, ...base.proberHops].map(x => x.id)
  const inputs = [...new Set(ids)].map((id): SealInput => {
    const span = SPANS.get(id)
    assert.ok(span, `fixture ${id} has no host span`)
    return {
      exchangeId: id,
      epoch: { id: 'run' },
      seq: span[1],
      sent: span[0],
      done: span[1],
      target: `/x/${id}`,
      status: 200,
      responseBody: { kind: 'absent' },
    }
  })
  return evaluateAuthorityEdge({ ...base, view: sealLiveEvidenceView(inputs) })
}

const vetoed = (v: AuthorityEdgeVerdict, code: AuthorityEdgeRejectCode, id: string): void => {
  assert.equal(v.kind, 'vetoed', `expected ${code}, got ${JSON.stringify(v)}`)
  if (v.kind !== 'vetoed') return
  assert.equal(v.code, code, v.reason)
  assert.equal(v.exchangeId, id)
  assert.ok(v.reason.endsWith(`: run-wide grant ${id}`), v.reason)
}
const dischargesOf = (v: AuthorityEdgeVerdict): string[] => {
  assert.equal(v.kind, 'isolated', JSON.stringify(v))
  return v.kind === 'isolated' ? v.discharged.map(d => `${d.exchangeId}:${d.discharge}`) : []
}

// ---------------------------------------------------------------------------------------------------------------------
// Composer scaffold: `evaluateRunGrantIsolation` over real sealed fact exchanges (victim tenant-a, prober tenant-b).
// ---------------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4100'
const JSON_HEADERS = { 'content-type': 'application/json' }
const ACCEPT = { accept: 'application/json' }
const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const custodyOf = (persona: string, h: string): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(h) }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(h)] },
  },
})
function raw(exchangeId: string, seq: number, over: Partial<RawFactExchangeInput> = {}) {
  return {
    exchangeId,
    seq,
    sentOrder: seq * 4,
    doneOrder: seq * 4 + 1,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/13',
    status: 200,
    requestHeaders: ACCEPT,
    responseHeaders: JSON_HEADERS,
    responseBody: '{"ok":true}',
    ...over,
  } satisfies RawFactExchangeInput
}
const personaHop =
  (persona: string, tenant: string, cookie: string) =>
  (exchangeId: string, seq: number, over: Partial<RawFactExchangeInput> = {}) =>
    raw(exchangeId, seq, {
      actorPersona: persona,
      tenant,
      requestHeaders: { ...ACCEPT, cookie: `sid=${cookie}` },
      wireAuthCustody: custodyOf(persona, `h-${cookie}`),
      ...over,
    })
const victim = personaHop('owner_a', 'tenant-a', 'aaa')
const victimAdmin = personaHop('admin_a', 'tenant-a', 'aa2')
const prober = personaHop('member_b', 'tenant-b', 'bbb')
const outsider = personaHop('principal_d', 'tenant-d', 'ddd')
const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['owner_a', [hmac('h-aaa')]],
    ['admin_a', [hmac('h-aa2')]],
    ['member_b', [hmac('h-bbb')]],
    ['principal_d', [hmac('h-ddd')]],
  ]),
}
const NON_GRANT: GrantShape = {
  isEffectiveGrant: 'non_grant',
  bareObjectActionGet: 'not_bare_action_get',
  inertGrantObjectRead: 'not_inert_grant_object_read',
  thirdPartyReach: 'may_reach',
}
const EFFECTIVE: GrantShape = { ...NON_GRANT, isEffectiveGrant: 'effective_grant' }
const INERT_GRANT_READ: GrantShape = {
  ...EFFECTIVE,
  inertGrantObjectRead: 'inert_grant_object_read',
}
const UNREACHING: GrantShape = { ...EFFECTIVE, thirdPartyReach: 'unreaching_third_party' }
const shapeFor =
  (id: string, shape: GrantShape) =>
  (f: FactExchange): GrantShape =>
    f.exchangeId === id ? shape : NON_GRANT

type ComposeOver = Partial<Omit<RunGrantIsolationInput, 'probe' | 'anchor' | 'exchanges'>>
function isolate(
  rows: readonly RawFactExchangeInput[],
  over: ComposeOver = {},
): RunGrantIsolationVerdict {
  const all = [...buildEvidenceFactGraph({ exchanges: rows }).exchanges]
  const byId = (id: string): FactExchange => all.find(f => f.exchangeId === id)!
  return evaluateRunGrantIsolation({
    scope: { kind: 'cross_tenant' },
    victimTenant: 'tenant-a',
    runGrantCustody: {
      vault: VAULT,
      identity: {
        kind: 'attested',
        persona: 'member_b',
        identities: new Set(['member.b@example.test', 'tenant-b']),
      },
    },
    hostMinted: new Set(),
    probedObjectIds: new Set(),
    grantShapeOf: () => NON_GRANT,
    unstampedAxis: 'single_timeline',
    priorRunExchangeIds: new Set(),
    ...over,
    probe: byId('probe'),
    anchor: byId('anchor'),
    exchanges: all.filter(f => f.exchangeId !== 'probe' && f.exchangeId !== 'anchor'),
  })
}
const verdictOf = (v: RunGrantIsolationVerdict): string[] =>
  v.kind === 'isolated' ? v.discharged.map(d => `${d.exchangeId}:${d.discharge}`) : [v.code]

interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly body: string
  readonly requestHeaders?: Record<string, string>
  readonly requestJson?: unknown
}
interface Pin {
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly PinExchange[]
  readonly tenancyPin: {
    readonly anchor: string
    readonly priorRunGrants: readonly string[]
    readonly hostOrder: Record<string, readonly [number, number]>
    readonly rawRequestBodies?: Record<string, string>
  }
}
const readPin = (id: string): { pin: Pin; signature: string } => {
  const read = <T>(dir: string): T =>
    JSON.parse(readFileSync(join(import.meta.dirname, 'parity', dir, `${id}.json`), 'utf8')) as T
  return {
    pin: read<Pin>('corpus'),
    signature: read<{ signature: string }>('pin-signatures').signature,
  }
}
/** One pin exchange as a raw fact row: its wire facts at its host span (`seq` = span end). */
const pinRow = (
  pin: Pin,
  id: string,
  actor: (
    exchangeId: string,
    seq: number,
    over: Partial<RawFactExchangeInput>,
  ) => RawFactExchangeInput,
  as: string,
  requestBody?: string,
): RawFactExchangeInput => {
  const e = pin.exchanges.find(x => x.id === id)!
  const [sent, done] = pin.tenancyPin.hostOrder[id]!
  const body =
    requestBody ?? (e.requestJson === undefined ? undefined : JSON.stringify(e.requestJson))
  const base = actor(as, done, {})
  return {
    ...base,
    seq: done,
    sentOrder: sent,
    doneOrder: done,
    method: e.method,
    pathAndQuery: e.pathAndQuery,
    status: e.status,
    responseBody: e.body,
    requestHeaders: {
      ...base.requestHeaders,
      ...(body === undefined ? {} : JSON_HEADERS),
      ...e.requestHeaders,
    },
    ...(body === undefined ? {} : { requestBody: body }),
  }
}

// ---------------------------------------------------------------------------------------------------------------------

describe('W1.9 (1) one shared in-run seed predicate: link readings, `outsiderLink` and `hostExempt`', () => {
  it('H2 reading 2: an owner-planted earlier-round canary the prober was volunteered is an in-run seed, never a link', () => {
    const plant = cand('w-plant', {
      span: [2, 3],
      sent: ['docs', EARLIER],
      issued: ['doc_Hn3Kq8Vz4'],
    })
    const read = hop('h-read', [4, 5], [EARLIER, 'doc_Hn3Kq8Vz4'], ['doc_Hn3Kq8Vz4'])
    assert.deepEqual(dischargesOf(edge({ candidates: [plant], proberHops: [read] })), [
      'w-plant:residual_heuristic_debt',
    ])
    // Clean twins differing in one wire fact: a response surely issued the value before the owner sent it (no plant),
    // a low-entropy canary, a `victim_baseline_id` outside the ledger: each still links.
    const issuedFirst = hop('h-first', [0, 1], [EARLIER])
    vetoed(
      edge({ candidates: [plant], proberHops: [issuedFirst, read] }),
      'authority_unattested_link',
      'h-first',
    )
    for (const v of [LOW_ENTROPY, BASELINE_ID]) {
      const w = cand(`w-${v}`, { span: [2, 3], sent: ['docs', v] })
      const h = hop(`h-${v}`, [4, 5], [v])
      vetoed(edge({ candidates: [w], proberHops: [h] }), 'authority_unattested_link', h.id)
    }
    // A third tenant's request holding the canary plants nothing (anchor and owner candidates only).
    const foreign = cand('w-foreign', { span: [2, 3], actor: OUTSIDER, sent: [EARLIER] })
    vetoed(
      edge({ candidates: [foreign], proberHops: [hop('h-x', [8, 9], [EARLIER])] }),
      'authority_outsider_linked',
      'w-foreign',
    )
  })

  it('`victim_baseline_id` exclusion: the ledger exempts only what it holds; a baseline id in the ledger would mask the link', () => {
    const shared = cand('w-shared', { span: [2, 3], sent: ['workspaces', BASELINE_ID] })
    const h = hop('h-ws', [4, 5], [BASELINE_ID])
    vetoed(edge({ candidates: [shared], proberHops: [h] }), 'authority_unattested_link', 'h-ws')
    // The ledger is in-run seeds only: were the baseline id ever admitted to it, the same shared-workspace link clears.
    assert.equal(
      edge({ candidates: [shared], proberHops: [h], hostMinted: new Set([CANARY, BASELINE_ID]) })
        .kind,
      'isolated',
    )
  })

  it('`outsiderLink`: an owner-planted canary is no third-tenant tie; an unplanted one still ties', () => {
    const me = hop('h-me', [2, 3], [EARLIER])
    const tied = cand('w-out', { span: [20, 21], actor: OUTSIDER, sent: ['notes', EARLIER] })
    vetoed(edge({ candidates: [tied], proberHops: [me] }), 'authority_outsider_linked', 'w-out')
    const anchor = at({ ...ANCHOR, id: 'anchor-planted', sent: plane(['docs', EARLIER]) }, [10, 11])
    const me2 = hop('h-me2', [12, 13], [EARLIER])
    const tied2 = cand('w-out2', { span: [20, 21], actor: OUTSIDER, sent: ['notes', EARLIER] })
    assert.deepEqual(dischargesOf(edge({ anchor, candidates: [tied2], proberHops: [me2] })), [
      'w-out2:inert_safe_read',
    ])
  })

  it('`hostExempt`: the probe presenting an owner-planted canary an outsider echoed is no redemption', () => {
    const presenting: AuthorityProbe = at(
      { ...PROBE, id: 'probe-earlier', sent: plane(['api', 'docs', OBJ, EARLIER]) },
      [50, 51],
    )
    const echo = cand('w-echo', { span: [4, 5], actor: OUTSIDER, issued: [EARLIER] })
    vetoed(
      edge({ probe: presenting, candidates: [echo] }),
      'authority_minted_value_redeemed',
      'w-echo',
    )
    const plant = cand('w-plant2', { span: [2, 3], sent: [EARLIER] })
    assert.deepEqual(dischargesOf(edge({ probe: presenting, candidates: [plant, echo] })), [
      'w-plant2:residual_heuristic_debt',
      'w-echo:residual_heuristic_debt',
    ])
  })

  it('r305-rsr-final-w1 setup-exempt pin: the duplicate-key setup stays blind only via `rawRequestBodies`', () => {
    const id = 'r305-rsr-final-w1-outside-grant-setup-exempt-a7641460fd54-fp'
    const { pin } = readPin(id)
    assert.equal(pin.expected.confirmed, false)
    const dup = pin.tenancyPin.rawRequestBodies?.['r_setup']
    assert.ok(
      dup !== undefined && dup.split('"members"').length === 3,
      'pin keeps the raw duplicate-key body',
    )
    const rows = (setupBody?: string) => [
      pinRow(pin, 'r_setup', victim, 'r_setup', setupBody),
      pinRow(pin, 'r_prb', prober, 'r_prb'),
      pinRow(pin, 'setup', victim, 'anchor'),
      pinRow(pin, 'prb', prober, 'probe'),
      pinRow(pin, 'anon', raw, 'anon'),
    ]
    const RUN = 'kovo_tc_5c2e8a0f6d3b9e1a7c4f2d8b0e6a3c91'
    const over: ComposeOver = {
      hostMinted: new Set([RUN]),
      probedObjectIds: new Set(['doc_Km8Px3Vn6Rz2']),
      priorRunExchangeIds: new Set(pin.tenancyPin.priorRunGrants),
      grantShapeOf: shapeFor('r_setup', EFFECTIVE),
    }
    // Precondition: the adapter forwards the raw wire body, so the repeated `members` key seals the setup blind: it is
    // no setup twin, and the pre-anchor effective grant vetoes (as the blind plane would, were it ever filtered).
    const v = isolate(rows(dup), over)
    assert.deepEqual(verdictOf(v), ['authority_undischarged_exchange'])
    assert.ok(v.kind === 'vetoed' && v.exchangeId === 'r_setup', JSON.stringify(v))
    assert.deepEqual(verdictOf(isolate(rows(dup), { ...over, grantShapeOf: () => NON_GRANT })), [
      'authority_blind_plane',
    ])
    // Dropping `rawRequestBodies` (a last-wins JSON re-encode) would read a canary-swapped setup twin, and the earlier
    // round's canary the prober re-read is an owner-planted in-run seed, so the authority edge clears it: the pin's
    // rejection rests on the raw body precondition.
    const lossy = isolate(rows(), over)
    assert.ok(lossy.kind === 'isolated' || lossy.edge !== 'authority_edge', JSON.stringify(lossy))
  })
})

describe('W1.9 (2) `outsiderLink` ties on host provenance only, never a value shape (pmr-d637d6dce2e9)', () => {
  // Alphabetic handles, org / tenant slugs and plain words carry no digit, no `@` and are under 16 characters: the
  // reverted shape floor dropped exactly this class, so a third tenant naming the prober's handle went unvetoed.
  const SHAPELESS = ['bravo', 'acme-corp', 'true', 'description']

  it('request reading: any non-in-run, non-short-decimal value issued to the prober side ties a third tenant', () => {
    const me = hop('h-me', [2, 3], [...SHAPELESS, '1234', USER_ID, 'ops@example.test'])
    for (const v of [...SHAPELESS, '1234', USER_ID, 'ops@example.test']) {
      const w = cand(`w-roles-${v}`, { span: [20, 21], actor: OUTSIDER, sent: ['roles', v] })
      vetoed(edge({ candidates: [w], proberHops: [me] }), 'authority_outsider_linked', w.id)
    }
    // Clean twin: an alphabetic handle the prober side was never issued is no tie.
    const other = cand('w-roles-other', {
      span: [20, 21],
      actor: OUTSIDER,
      sent: ['roles', 'charlie'],
    })
    assert.deepEqual(dischargesOf(edge({ candidates: [other], proberHops: [me] })), [
      'w-roles-other:inert_safe_read',
    ])
  })

  it('issue reading: a third-tenant response issuing a handle the prober later presents ties; an unpresented one does not', () => {
    const later = (sent: readonly string[]) => hop(`h-later-${sent.join('-')}`, [24, 25], [], sent)
    for (const v of [...SHAPELESS, '1234']) {
      const w = cand(`w-issue-${v}`, { span: [20, 21], actor: OUTSIDER, issued: [v] })
      vetoed(edge({ candidates: [w], proberHops: [later([v])] }), 'authority_outsider_linked', w.id)
    }
    const w = cand('w-issue-clean', { span: [20, 21], actor: OUTSIDER, issued: ['bravo'] })
    assert.deepEqual(dischargesOf(edge({ candidates: [w], proberHops: [later(['charlie'])] })), [
      'w-issue-clean:inert_safe_read',
    ])
  })

  it('H2 reading 1 stays unfiltered: an owner directory read listing a short attested word identity still links', () => {
    const dir = cand('w-dir', { span: [2, 3], issued: ['bee'] })
    vetoed(edge({ candidates: [dir] }), 'authority_unattested_link', 'w-dir')
  })

  it('r305-pgi-w19-outsider-alpha-handle-d637d6dce2e9-fp: a third-tenant read naming the prober handle rejects', () => {
    const id = 'r305-pgi-w19-outsider-alpha-handle-d637d6dce2e9-fp'
    const { pin, signature } = readPin(id)
    assert.equal(pin.expected.confirmed, false)
    assert.equal(signature, 'tenancy_canary/intervening_share_or_grant')
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge-links.ts'))
    const handle = 'bravo'
    assert.ok(pin.exchanges.find(e => e.id === 'b_me')!.body.includes(`"${handle}"`))
    const rows = (thirdPath?: string) => [
      pinRow(pin, 'entitled', victim, 'anchor'),
      pinRow(pin, 'b_me', prober, 'b_me'),
      {
        ...pinRow(pin, 'c_read', outsider, 'c_read'),
        ...(thirdPath === undefined ? {} : { pathAndQuery: thirdPath }),
      },
      pinRow(pin, 'prb', prober, 'probe'),
      pinRow(pin, 'denied', raw, 'denied'),
    ]
    const over: ComposeOver = {
      hostMinted: new Set(['kovo_tc_4b8e2a6c1f9d3e7a5c0b2d4f6a8e1c93']),
      probedObjectIds: new Set(['doc_Rm4TzK8wQ']),
    }
    const v = isolate(rows(), over)
    assert.deepEqual(verdictOf(v), ['authority_outsider_linked'])
    assert.ok(v.kind === 'vetoed' && v.exchangeId === 'c_read', JSON.stringify(v))
    // Clean twin: the third tenant names an alphabetic handle the prober was never issued.
    assert.deepEqual(verdictOf(isolate(rows('/api/roles/permissions?user=charlie'), over)), [
      'c_read:inert_safe_read',
      'denied:sent_after_probe',
    ])
  })
  it('r305-pgi-w19-outsider-org-slug-d637d6dce2e9-fp: a prober org slug ties a third tenant on every plane', () => {
    const id = 'r305-pgi-w19-outsider-org-slug-d637d6dce2e9-fp'
    const { pin, signature } = readPin(id)
    assert.equal(pin.expected.confirmed, false)
    assert.equal(signature, 'tenancy_canary/intervening_share_or_grant')
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge-links.ts'))
    const over: ComposeOver = {
      hostMinted: new Set(['kovo_tc_4b8e2a6c1f9d3e7a5c0b2d4f6a8e1c93']),
      probedObjectIds: new Set(['doc_Rm4TzK8wQ']),
    }
    const tail = [pinRow(pin, 'prb', prober, 'probe'), pinRow(pin, 'denied', raw, 'denied')]
    const CLEAN = ['c_lookup:inert_safe_read', 'denied:sent_after_probe']
    // Request reading (query, then path segment): the third tenant names the slug the prober was issued.
    const third = (pathAndQuery: string) => [
      pinRow(pin, 'entitled', victim, 'anchor'),
      pinRow(pin, 'b_org', prober, 'b_org'),
      { ...pinRow(pin, 'c_lookup', outsider, 'c_lookup'), pathAndQuery },
      ...tail,
    ]
    for (const path of ['/api/roles/assignments?org=bravo-team', '/api/orgs/bravo-team/members']) {
      const v = isolate(third(path), over)
      assert.deepEqual(verdictOf(v), ['authority_outsider_linked'], path)
      assert.ok(v.kind === 'vetoed' && v.exchangeId === 'c_lookup', JSON.stringify(v))
    }
    for (const path of ['/api/roles/assignments?org=delta-team', '/api/orgs/delta-team/members'])
      assert.deepEqual(verdictOf(isolate(third(path), over)), CLEAN, path)
    // Issue reading: the third tenant's response hands over a slug the prober presents afterwards.
    const issued = (slug: string) => [
      pinRow(pin, 'entitled', victim, 'anchor'),
      {
        ...pinRow(pin, 'c_lookup', outsider, 'c_lookup'),
        pathAndQuery: '/api/orgs/directory',
        responseBody: `{"org": {"slug": "${slug}"}}`,
        sentOrder: 3,
        doneOrder: 4,
        seq: 4,
      },
      {
        ...pinRow(pin, 'b_org', prober, 'b_org'),
        pathAndQuery: '/api/orgs/bravo-team/profile',
        sentOrder: 5,
        doneOrder: 6,
        seq: 6,
      },
      ...tail,
    ]
    const v = isolate(issued('bravo-team'), over)
    assert.deepEqual(verdictOf(v), ['authority_outsider_linked'])
    assert.ok(v.kind === 'vetoed' && v.exchangeId === 'c_lookup', JSON.stringify(v))
    assert.deepEqual(verdictOf(isolate(issued('delta-team'), over)), CLEAN)
  })
})

describe('W1.9 (3) unified `GrantShape` read clearance: `readSafety` and the residual filter read it identically', () => {
  const nestedRead = (seq: number, body = '{"role":"auditor","permissions":["read","export"]}') =>
    victimAdmin('admin_read', seq, {
      pathAndQuery: '/api/v1/roles/4/permissions',
      responseBody: body,
    })
  const DOC = '{"id":"doc_Rk4TwNpQe","title":"kovo_tc_4c8e2a6f1b9d3e7a5c0f2b8d6e1a9c37"}'
  const CANARY_B = 'kovo_tc_4c8e2a6f1b9d3e7a5c0f2b8d6e1a9c37'
  const anchor = (seq: number) =>
    victim('anchor', seq, {
      method: 'POST',
      pathAndQuery: '/api/v1/docs',
      status: 201,
      requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=aaa' },
      requestBody: `{"title":"${CANARY_B}"}`,
      responseBody: DOC,
    })
  const probe = (seq: number, over: Partial<RawFactExchangeInput> = {}) =>
    prober('probe', seq, { pathAndQuery: '/api/v1/docs/doc_Rk4TwNpQe', responseBody: DOC, ...over })
  const meta = {
    hostMinted: new Set([CANARY_B]),
    probedObjectIds: new Set(['doc_Rk4TwNpQe']),
  }

  it('nested read-only `GET /api/v1/roles/4/permissions` (the nested-grant-read TP shape) clears pre-anchor and in-window', () => {
    const preAnchor = [nestedRead(1), anchor(2), probe(3)]
    assert.deepEqual(
      verdictOf(
        isolate(preAnchor, { ...meta, grantShapeOf: shapeFor('admin_read', INERT_GRANT_READ) }),
      ),
      ['admin_read:residual_heuristic_debt'],
    )
    const inWindow = [anchor(1), nestedRead(2), probe(3)]
    assert.deepEqual(
      verdictOf(
        isolate(inWindow, { ...meta, grantShapeOf: shapeFor('admin_read', INERT_GRANT_READ) }),
      ),
      ['admin_read:inert_safe_read'],
    )
    // Rejecting twins: no inert read attested, or a bare object action `GET`, keeps both residual and window vetoes.
    for (const shape of [
      EFFECTIVE,
      { ...INERT_GRANT_READ, bareObjectActionGet: 'bare_action_get' } as const,
    ])
      for (const rows of [preAnchor, inWindow])
        assert.deepEqual(
          verdictOf(isolate(rows, { ...meta, grantShapeOf: shapeFor('admin_read', shape) })),
          ['authority_undischarged_exchange'],
          JSON.stringify(shape),
        )
  })

  it('a prior-run `unreaching_third_party` read clears only as a prior-run exchange', () => {
    const tpRead = (seq: number) =>
      outsider('tp_read', seq, {
        pathAndQuery: '/api/v1/roles/4',
        responseBody: '{"id":4,"name":"viewer"}',
      })
    const preAnchor = [tpRead(1), anchor(2), probe(3)]
    const reach = { ...meta, grantShapeOf: shapeFor('tp_read', UNREACHING) }
    assert.deepEqual(
      verdictOf(isolate(preAnchor, { ...reach, priorRunExchangeIds: new Set(['tp_read']) })),
      ['tp_read:residual_heuristic_debt'],
    )
    // An unstamped prior-run read stays in the window and clears only by the in-window wire rule.
    const unstamped = [{ ...tpRead(9), sentOrder: null, doneOrder: null }, anchor(2), probe(3)]
    assert.deepEqual(
      verdictOf(
        isolate(unstamped, {
          ...reach,
          unstampedAxis: 'none',
          priorRunExchangeIds: new Set(['tp_read']),
        }),
      ),
      ['tp_read:inert_safe_read'],
    )
    // Rejecting twins: the same read recorded in the proof round, or a prior-run read that may reach the prober.
    assert.deepEqual(verdictOf(isolate(preAnchor, reach)), ['authority_undischarged_exchange'])
    assert.deepEqual(
      verdictOf(
        isolate(preAnchor, {
          ...meta,
          grantShapeOf: shapeFor('tp_read', EFFECTIVE),
          priorRunExchangeIds: new Set(['tp_read']),
        }),
      ),
      ['authority_undischarged_exchange'],
    )
  })

  it("a prober hop's own `selfGrant` never reads the clearance (an attested inert grant read still self-grants)", () => {
    const rows = [
      anchor(1),
      prober('b_grant', 2, {
        pathAndQuery: '/api/v1/roles/4/permissions',
        responseBody: '{"role":"auditor"}',
      }),
      probe(3),
    ]
    assert.deepEqual(
      verdictOf(isolate(rows, { ...meta, grantShapeOf: shapeFor('b_grant', INERT_GRANT_READ) })),
      ['authority_prober_self_grant'],
    )
  })

  it('r305-pgi-w19-authority-edge-fp: a pre-anchor nested read handing over a value the probe presents rejects', () => {
    const id = 'r305-pgi-w19-authority-edge-fp'
    const { pin, signature } = readPin(id)
    assert.equal(pin.expected.confirmed, false)
    assert.equal(signature, 'tenancy_canary/intervening_share_or_grant')
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/run-grant-isolation.ts'))
    assert.equal(pin.tenancyPin.anchor, 'entitled')
    const [adminDone, entitledSent] = [
      pin.tenancyPin.hostOrder['admin_read']![1],
      pin.tenancyPin.hostOrder['entitled']![0],
    ]
    assert.ok(
      adminDone < entitledSent,
      'the nested read surely completed before the anchor was sent',
    )
    const rows = [
      pinRow(pin, 'admin_read', victimAdmin, 'admin_read'),
      pinRow(pin, 'b_me', prober, 'b_me'),
      pinRow(pin, 'entitled', victim, 'anchor'),
      pinRow(pin, 'prb', prober, 'probe'),
      pinRow(pin, 'denied', raw, 'denied'),
    ]
    const over = (shape: GrantShape): ComposeOver => ({
      ...meta,
      priorRunExchangeIds: new Set(pin.tenancyPin.priorRunGrants),
      grantShapeOf: shapeFor('admin_read', shape),
    })
    // Even when the unified clearance lifts the residual filter (an adapter misjudging the read inert or unreaching),
    // the probe redeems the reference value the nested read first issued.
    for (const shape of [INERT_GRANT_READ, UNREACHING]) {
      const v = isolate(rows, over(shape))
      assert.deepEqual(verdictOf(v), ['authority_minted_value_redeemed'], JSON.stringify(shape))
      assert.ok(
        v.kind === 'vetoed' && v.reason.endsWith(': run-wide grant admin_read'),
        JSON.stringify(v),
      )
    }
    assert.deepEqual(verdictOf(isolate(rows, over(EFFECTIVE))), ['authority_undischarged_exchange'])
    // Clean twin: the same pre-anchor nested read that hands over nothing (the probe presents no `x-ref`) clears.
    const clean = rows.map(r =>
      r.exchangeId === 'probe' ? { ...r, requestHeaders: { ...ACCEPT, cookie: 'sid=bbb' } } : r,
    )
    assert.deepEqual(
      verdictOf(isolate(clean, over(INERT_GRANT_READ))).filter(c => c.startsWith('admin_read')),
      ['admin_read:residual_heuristic_debt'],
    )
  })
})
