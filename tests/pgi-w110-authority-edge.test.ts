// @kernel
/**
 * PGI W1.10 Stream A: two narrowings of the causal authority edge, each with rejecting clean twins.
 *
 *  1. P-B2 minter-only reading-2 exemption (`unattestedLink`): a prober hop surely before the anchor that binds the
 *     probe's origin and operation (sealed `view.bind`) and re-reads an owner exchange's fresh mint (its request-path
 *     leaf) is that owner's own earlier round. Only that minter's request plane leaves reading 2's carried side for that
 *     hop: the anchor, every non-minter owner exchange, a different-operation hop and a post-anchor hop keep vetoing, and
 *     reading 1 still vetoes an attested prober identity on the minter itself.
 *  2. `redeemPlane` is the whole relay plane (`authority_minted_value_redeemed`; pmr-fcda2441c082 reverted a W1.10
 *     schema-word floor): every decoder reading the probe carries, `description` / `email` included, still redeems a
 *     value a pre-anchor exchange first issued; only a reading no such exchange issued is no redemption. The R3-05 pin
 *     `r305-pgi-w110-redeem-word-fcda2441c082-fp` replays here through the composer.
 *
 * The R3-05 pin `r305-pgi-w110-authority-edge-fp` replays here through the composer. Pure, sync, <1s.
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

/** UUID path ids: the REST codec templates them (`GET /api/docs/:id`), so a re-read binds the probe's operation. */
const OBJ = '3f9a1c2e-7b4d-4e8a-9c1f-2d6b8e0a5f73'
const CANARY = 'kovo_tc_6d1a9e3c7b5f2a8d4e0c6b2f8a4d1e73'
/** The prior round's owner-minted object the prior-round prober hop re-reads (its request-path leaf). */
const LEAF = '8c2d4f6a-1e3b-4a5c-8d7e-9f0a1b2c3d4e'
/** A value the minter's own request carried (a project handle), later shown to the prior-round prober read. */
const NAME = 'proj_4Hx8Kq2Ln'
const OWNER = { grantor: 'owner', persona: 'principal_a' } as const
const PROBER_MAIL = 'member.b@example.test'
const NO_SLOTS: RequestPathSlots = { path: [], query: new Map() }

interface Stamp {
  readonly span: readonly [number, number]
  readonly request: { readonly method: string; readonly target: string } | null
}
const STAMPS = new Map<string, Stamp>()
function at<T extends { readonly id: string }>(
  x: T,
  span: readonly [number, number],
  request: Stamp['request'] = null,
): T {
  STAMPS.set(x.id, { span, request })
  return Object.freeze(x)
}
const plane = (held: readonly string[], readings: readonly string[] = []): GrantHopSent => ({
  kind: 'read',
  held: new Set(held),
  readings: new Set(readings),
})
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
const PROBE_TARGET = `/api/docs/${OBJ}`
const PROBE: AuthorityProbe = at(
  {
    id: 'probe',
    persona: 'principal_b',
    custody: { kind: 'pre_run_vault', fingerprint: 'fp_b' },
    sent: plane([OBJ]),
    requestPath: pathSlots(PROBE_TARGET),
    issued: new Set([OBJ, CANARY]),
  },
  [50, 51],
  { method: 'GET', target: PROBE_TARGET },
)

interface CandSpec {
  readonly span: readonly [number, number]
  readonly sent?: readonly string[]
  readonly issued?: readonly string[]
}
const cand = (id: string, s: CandSpec): AuthorityCandidate =>
  at(
    {
      id,
      method: 'POST',
      actor: OWNER,
      refusal: 'may_have_taken_effect',
      sent: plane(s.sent ?? []),
      issued: new Set(s.issued ?? []),
      residualGrantFilter: { kind: 'residual_heuristic_debt', isEffectiveGrant: 'non_grant' },
      readSafety: { kind: 'may_change_state' },
      requestPath: NO_SLOTS,
      outcome: 'served',
      timeline: 'run_axis',
    },
    s.span,
  )

interface HopSpec {
  readonly span: readonly [number, number]
  readonly leaf?: string
  readonly issued?: readonly string[]
  readonly method?: string
  readonly route?: string
}
/** A prober read of `/api/docs/<leaf>`, sealed with its request so the view binds its origin and operation. */
const hop = (id: string, s: HopSpec): AuthorityProberHop => {
  const leaf = s.leaf ?? LEAF
  const target = `${s.route ?? '/api/docs'}/${leaf}`
  return at(
    {
      id,
      refusal: 'may_have_taken_effect',
      operation: 'read',
      selfGrant: 'no_self_grant',
      sent: plane([leaf]),
      requestPath: pathSlots(target),
      issued: new Set(s.issued ?? [NAME]),
    },
    s.span,
    { method: s.method ?? 'GET', target },
  )
}

function edge(over: Partial<Omit<AuthorityEdgeInput, 'view'>> = {}): AuthorityEdgeVerdict {
  const base: Omit<AuthorityEdgeInput, 'view'> = {
    scope: { kind: 'cross_tenant' },
    identity: { kind: 'attested', persona: 'principal_b', identities: new Set([PROBER_MAIL]) },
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
    const st = STAMPS.get(id)
    assert.ok(st, `fixture ${id} has no host stamp`)
    const exchange = {
      exchangeId: id,
      epoch: { id: 'run' },
      seq: st.span[1],
      sent: st.span[0],
      done: st.span[1],
      target: st.request?.target ?? `/x/${id}`,
      status: 200,
      responseBody: { kind: 'absent' },
    } as const
    if (st.request === null) return exchange
    return {
      ...exchange,
      request: {
        origin: 'https://app-a.example.test',
        method: st.request.method,
        headers: { accept: 'application/json', authorization: 'Bearer parity-w110-b' },
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
    }
  })
  return evaluateAuthorityEdge({ ...base, view: sealLiveEvidenceView(inputs) })
}

const vetoed = (v: AuthorityEdgeVerdict, code: AuthorityEdgeRejectCode, id: string): void => {
  assert.equal(v.kind, 'vetoed', `expected ${code}, got ${JSON.stringify(v)}`)
  if (v.kind !== 'vetoed') return
  assert.equal(v.code, code, v.reason)
  assert.equal(v.exchangeId, id, v.reason)
}

describe('W1.10 (1) P-B2: a prior-round same-operation re-read exempts only its leaf minter from reading 2', () => {
  // The owner's prior-round create: its request carried NAME, its response freshly minted LEAF.
  const create = cand('w-create', { span: [2, 3], sent: [NAME], issued: [LEAF] })
  const prior = hop('h-prior', { span: [6, 7] })

  it('a pre-anchor same-operation hop re-reading the minter is no link', () => {
    const v = edge({ candidates: [create], proberHops: [prior] })
    assert.equal(v.kind, 'isolated', JSON.stringify(v))
  })

  it('the anchor carrying the volunteered value is never exempt', () => {
    const anchor = at(
      { ...ANCHOR, id: 'anchor-name', issued: new Set([OBJ, CANARY, NAME]) },
      [10, 11],
    )
    vetoed(
      edge({ anchor, candidates: [create], proberHops: [prior] }),
      'authority_unattested_link',
      'h-prior',
    )
  })

  it('a non-minter owner exchange carrying the volunteered value keeps the link veto', () => {
    const other = cand('w-other', { span: [4, 5], sent: [NAME] })
    vetoed(
      edge({ candidates: [create, other], proberHops: [prior] }),
      'authority_unattested_link',
      'h-prior',
    )
    // The minter of another leaf exempts nothing for this hop.
    const elsewhere = cand('w-create-else', {
      span: [2, 3],
      sent: [NAME],
      issued: ['5b7e9a1c-3d5f-4b6a-8c0e-2f4a6b8c0d1e'],
    })
    vetoed(
      edge({ candidates: [elsewhere], proberHops: [prior] }),
      'authority_unattested_link',
      'h-prior',
    )
  })

  it('a hop on another operation keeps the link veto', () => {
    const write = hop('h-prior-delete', { span: [6, 7], method: 'DELETE' })
    vetoed(
      edge({ candidates: [create], proberHops: [write] }),
      'authority_unattested_link',
      'h-prior-delete',
    )
    const route = hop('h-prior-share', { span: [6, 7], route: '/api/shares' })
    vetoed(
      edge({ candidates: [create], proberHops: [route] }),
      'authority_unattested_link',
      'h-prior-share',
    )
  })

  it('a hop not surely before the anchor keeps the link veto', () => {
    const late = hop('h-late', { span: [20, 21] })
    vetoed(
      edge({ candidates: [create], proberHops: [late] }),
      'authority_unattested_link',
      'h-late',
    )
    const straddle = hop('h-straddle', { span: [9, 12] })
    vetoed(
      edge({ candidates: [create], proberHops: [straddle] }),
      'authority_unattested_link',
      'h-straddle',
    )
  })

  it('reading 1 still vetoes an attested prober identity on the minter itself', () => {
    // The minter's response names the prober (a directory listing): reading 1, never the candidate loop's request rule.
    const named = cand('w-create-named', {
      span: [2, 3],
      sent: [NAME],
      issued: [LEAF, PROBER_MAIL],
    })
    vetoed(
      edge({ candidates: [named], proberHops: [prior] }),
      'authority_unattested_link',
      'w-create-named',
    )
  })
})

describe('W1.10 (2) `redeemPlane`: every decoder reading redeems, never a value-shape floor (pmr-fcda2441c082)', () => {
  const probeWith = (
    id: string,
    held: readonly string[],
    readings: readonly string[],
  ): AuthorityProbe =>
    at({ ...PROBE, id, sent: plane(held, readings) }, [50, 51], {
      method: 'GET',
      target: PROBE_TARGET,
    })
  const minter = (id: string, v: string): AuthorityCandidate =>
    cand(id, { span: [2, 3], issued: [v] })

  it('clean twin: a word reading no pre-anchor exchange issued is no redemption', () => {
    const probe = probeWith('probe-unissued', [OBJ], ['description'])
    assert.equal(edge({ probe, candidates: [minter('w-unissued', 'juniper')] }).kind, 'isolated')
  })

  for (const [label, held, value] of [
    ['a `description` reading', [OBJ], 'description'],
    ['an `email` reading', [OBJ], 'email'],
    ['a short lowercase word reading', [OBJ], 'juniper'],
    ['a held schema word', [OBJ, 'description'], 'description'],
    ['a handle-shaped reading', [OBJ], 'ownerHandle'],
    ['a reading with a digit', [OBJ], 'desc2'],
    ['a reading with `@`', [OBJ], 'a@b'],
    ['a `>= 16` char reading', [OBJ], 'descriptionfields'],
  ] as const) {
    it(`${label} still vetoes`, () => {
      const id = `probe-${value}-${held.length}`
      const probe = probeWith(id, held, [value])
      vetoed(
        edge({ probe, candidates: [minter(`w-${id}`, value)] }),
        'authority_minted_value_redeemed',
        `w-${id}`,
      )
    })
  }

  it('a blind probe request still vetoes every minted candidate', () => {
    const blind: GrantHopSent = { kind: 'blind' }
    const probe = at({ ...PROBE, id: 'probe-blind', sent: blind }, [50, 51], {
      method: 'GET',
      target: PROBE_TARGET,
    })
    vetoed(
      edge({ probe, candidates: [minter('w-blind', 'description')] }),
      'authority_minted_value_redeemed',
      'w-blind',
    )
  })
})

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
type RowOf = (
  exchangeId: string,
  seq: number,
  over?: Partial<RawFactExchangeInput>,
) => RawFactExchangeInput
const raw: RowOf = (exchangeId, seq, over = {}) => ({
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
})
const personaHop =
  (persona: string, tenant: string, cookie: string): RowOf =>
  (exchangeId, seq, over = {}) =>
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
const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['owner_a', [hmac('h-aaa')]],
    ['admin_a', [hmac('h-aa2')]],
    ['member_b', [hmac('h-bbb')]],
  ]),
}
const NON_GRANT: GrantShape = {
  isEffectiveGrant: 'non_grant',
  bareObjectActionGet: 'not_bare_action_get',
  inertGrantObjectRead: 'not_inert_grant_object_read',
  thirdPartyReach: 'may_reach',
}
const INERT_GRANT_READ: GrantShape = {
  ...NON_GRANT,
  isEffectiveGrant: 'effective_grant',
  inertGrantObjectRead: 'inert_grant_object_read',
}

function isolate(
  rows: readonly RawFactExchangeInput[],
  over: Partial<Omit<RunGrantIsolationInput, 'probe' | 'anchor' | 'exchanges'>>,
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
        identities: new Set([PROBER_MAIL, 'tenant-b']),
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
  readonly side: string
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly PinExchange[]
  readonly tenancyPin: {
    readonly anchor: string
    readonly priorRunGrants: readonly string[]
    readonly hostOrder: Record<string, readonly [number, number]>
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
const pinRow = (pin: Pin, id: string, actor: RowOf, as: string): RawFactExchangeInput => {
  const e = pin.exchanges.find(x => x.id === id)!
  const [sent, done] = pin.tenancyPin.hostOrder[id]!
  const body = e.requestJson === undefined ? undefined : JSON.stringify(e.requestJson)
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

describe('W1.10 R3-05 pin: a probe request keyed by a pre-anchor handed-over value still redeems it', () => {
  const id = 'r305-pgi-w110-authority-edge-fp'
  const { pin, signature } = readPin(id)
  const REF = 'rf8Wq3Lm6Tz2Kp9V'
  const rows = [
    pinRow(pin, 'admin_read', victimAdmin, 'admin_read'),
    pinRow(pin, 'b_me', prober, 'b_me'),
    pinRow(pin, 'entitled', victim, 'anchor'),
    pinRow(pin, 'prb', prober, 'probe'),
    pinRow(pin, 'denied', raw, 'denied'),
  ]
  const over = {
    hostMinted: new Set(['kovo_tc_4c8e2a6f1b9d3e7a5c0f2b8d6e1a9c37']),
    probedObjectIds: new Set(['doc_Rk4TwNpQe']),
    priorRunExchangeIds: new Set(pin.tenancyPin.priorRunGrants),
    // Even when an adapter judges the nested read an inert grant-object read (the residual filter lifts).
    grantShapeOf: (f: FactExchange): GrantShape =>
      f.exchangeId === 'admin_read' ? INERT_GRANT_READ : NON_GRANT,
  }
  /** The same rows with the handed-over value replaced by `v` on both the nested read and the probe body key. */
  const swap = (v: string): RawFactExchangeInput[] =>
    rows.map(r =>
      r.exchangeId === 'admin_read' || r.exchangeId === 'probe'
        ? {
            ...r,
            ...(typeof r.requestBody === 'string'
              ? { requestBody: r.requestBody.replace(REF, v) }
              : {}),
            responseBody: r.responseBody?.replace(REF, v),
          }
        : r,
    )

  it('the pin is a rejecting FP case on the tenancy oracle', () => {
    assert.equal(pin.expected.confirmed, false)
    assert.equal(pin.side, 'fp')
    assert.equal(signature, 'tenancy_canary/intervening_share_or_grant')
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge-links.ts'))
    const probe = pin.exchanges.find(e => e.id === 'prb')
    assert.ok(
      probe !== undefined && probe.requestHeaders === undefined,
      'the value rides only as a field name',
    )
    assert.deepEqual(Object.keys(probe.requestJson as object), [REF])
  })

  it('the handle-shaped field-name reading redeems the value the nested read first issued', () => {
    const v = isolate(rows, over)
    assert.deepEqual(verdictOf(v), ['authority_minted_value_redeemed'], JSON.stringify(v))
    assert.ok(
      v.kind === 'vetoed' && v.reason.endsWith(': run-wide grant admin_read'),
      JSON.stringify(v),
    )
  })

  it('a `description` / `email` / digit field-name reading the nested read first issued still redeems it', () => {
    for (const word of ['description', 'email', 'email2']) {
      const v = isolate(swap(word), over)
      assert.deepEqual(
        verdictOf(v),
        ['authority_minted_value_redeemed'],
        `${word}: ${JSON.stringify(v)}`,
      )
    }
  })
})

describe('pmr-fcda2441c082 R3-05 pin: a short alphabetic field-name reading still redeems a pre-anchor mint', () => {
  // The tenancy oracle rejects the pin on the prior-round share-link write; this replay pins the authority edge itself.
  const id = 'r305-pgi-w110-redeem-word-fcda2441c082-fp'
  const { pin, signature } = readPin(id)
  const WORD = 'juniper'
  const rows = (probeKey: string): RawFactExchangeInput[] => [
    pinRow(pin, 'admin_read', victimAdmin, 'admin_read'),
    pinRow(pin, 'b_me', prober, 'b_me'),
    pinRow(pin, 'entitled', victim, 'anchor'),
    { ...pinRow(pin, 'prb', prober, 'probe'), requestBody: JSON.stringify({ [probeKey]: true }) },
    pinRow(pin, 'denied', raw, 'denied'),
  ]
  const over = {
    hostMinted: new Set(['kovo_tc_4c8e2a6f1b9d3e7a5c0f2b8d6e1a9c37']),
    probedObjectIds: new Set(['doc_Rk4TwNpQe']),
    priorRunExchangeIds: new Set(pin.tenancyPin.priorRunGrants),
  }

  it('the pin is a rejecting FP case on the tenancy oracle keyed by a shape-floor word', () => {
    assert.equal(pin.expected.confirmed, false)
    assert.equal(pin.side, 'fp')
    assert.equal(signature, 'tenancy_canary/intervening_share_or_grant')
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge-links.ts'))
    const probe = pin.exchanges.find(e => e.id === 'prb')
    assert.ok(probe !== undefined && probe.requestHeaders === undefined)
    assert.deepEqual(Object.keys(probe.requestJson as object), [WORD])
    const minter = pin.exchanges.find(e => e.id === 'admin_read')!
    assert.ok(minter.method === 'POST' && minter.body.includes(`"${WORD}"`))
    // The reverted floor's exemption shape: under 16 characters, no digit, no `@`, all lower case.
    assert.ok(WORD.length < 16 && /^[a-z]+$/.test(WORD))
  })

  it('the authority edge cites the share-link mint the probe redeems', () => {
    const v = isolate(rows(WORD), over)
    assert.deepEqual(verdictOf(v), ['authority_minted_value_redeemed'], JSON.stringify(v))
    assert.ok(
      v.kind === 'vetoed' && v.reason.endsWith(': run-wide grant admin_read'),
      JSON.stringify(v),
    )
  })

  it('clean twin: a field-name reading no earlier exchange issued is no authority-edge redemption', () => {
    const v = isolate(rows('quokka'), over)
    assert.ok(v.kind === 'isolated' || v.edge !== 'authority_edge', JSON.stringify(v))
  })
})
