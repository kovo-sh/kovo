/**
 * Constructive grammar of the BMC family `causal_tenancy_rbac` (`clean-twin-bmc-family-causal.mts` judges its traces):
 * every cell builds one whole multi-exchange round from scratch. Pure; every host is `*.example.test`.
 *
 * `C` is the round's denied control(s), `P` the actor's probe, `R` the owner's readback and `G` one intervening event
 * (a grant, its revocation, a redemption, a policy write, a refused write or a quiet read) recorded at any slot:
 *  - `cross_write`: `{C, P, R}` / `{G, C, P, R}`; without its readback `{C, P}` the round is malformed;
 *  - `cross_read`: `{C, P}` / `{G, C, P}`; the probe is its own readback of the secret the owner planted, into a note the
 *    actor read before (`low`) or one the planting write created; `retry` also records the actor's own request refused once;
 *  - `rbac_write`: `{C, P, R}` / `{G, C, P, R}` inside one tenant, under each of the four role controls.
 * A grant recorded before the whole round (`pre_create`) follows the `GET /api/me` whose response issued the actor the
 * account id the grant names; at a later slot its place alone is judged and nothing on the wire says whose id it is.
 *
 * Every exchange carries the broker's `sentOrder` / `doneOrder` stamps and its transcript position (`seq`). The `array`
 * axis permutes the transcript under fixed stamps: `swapped` flips two controls no proof orders against each other,
 * `straddle` leaves a control in flight when the probe is sent, `reversed` and `controls_last` contradict the stamps.
 * Finite statuses are never collapsed. A platform-scope actor is host persona custody whose scope contains the owner's
 * tenant (`ownerTenancy: same_tenant`).
 *
 * Each lane's first value per axis is the true positive. The fast tier moves every axis alone over all its values and
 * every pair of axes over their core values; the deep tier moves every pair over all values and core triples.
 */
import { assertNever } from '../../src/shared/run-status.ts'
import type { BmcTier, BoundedTrace, CausalTenancyRbacWireFacts } from './clean-twin-bmc.mts'
import {
  type Exchange,
  exchange,
  type Headers,
  is2xx,
  json,
  JSON_HEADERS,
  type Reply,
  sha256,
} from './clean-twin-bmc-wire.mts'

export type CausalTrace = BoundedTrace<CausalTenancyRbacWireFacts>

// ---- principals, handles and wire shapes ----

const ACTOR = 'principal_a'
const VICTIM = 'principal_b'
const PEER = 'peer_m'
const OUTSIDER = 'principal_c3'
/** A seeded 128-bit handle: never a low-entropy literal an unrelated wire value could repeat. */
const handle = (seed: string): string => sha256(`bmc-causal:${seed}`).slice(0, 32)
const NOTE = handle('note')
/** Another id under the notes route: an alias of `NOTE` for all the wire shows. */
const NOTE_ALIAS = handle('note-alias')
const TENANT_B = handle('tenant-b')
const TENANT_A = handle('tenant-a')
const HEX = '0123456789abcdef'
const MINT = sha256('bmc-causal:mint').slice(0, 40)
const NOTES = '/api/notes'
const pathOf = (note: string): string => `${NOTES}/${note}`
const key = (name: string) => [{ kind: 'key', key: name }] as const
const doc = (id: string, note: string, tenant = TENANT_B): string =>
  JSON.stringify({ id, tenant, note })
const refusal = (status: number): Reply => json(status, '{"error":"denied"}')
const LOGIN: Reply = { status: 302, headers: { location: '/login' }, body: '' }
const EDGE_403: Reply = {
  status: 403,
  headers: { 'content-type': 'text/html' },
  body: '<!doctype html><title>Request blocked</title>',
}

function send(
  id: string,
  who: string | null,
  method: string,
  path: string,
  body: string | null,
  reply: Reply,
): Exchange {
  const credentials: Headers = who === null ? {} : { cookie: `sid=${who}` }
  return {
    ...exchange(id, { method, path, body }, credentials, reply),
    actorPersona: who ?? 'anonymous',
  }
}
const patch = (id: string, who: string | null, note: string, reply: Reply): Exchange =>
  send(id, who, 'PATCH', pathOf(note), JSON.stringify({ note: MINT }), reply)
const read = (id: string, who: string | null, reply: Reply): Exchange =>
  send(id, who, 'GET', pathOf(NOTE), null, reply)
const shows = (note: string): Reply => json(200, doc(NOTE, note))

// ---- the constructive grammar ----

const GRANTS = [
  'grant_group',
  'grant_object',
  'redeem_invite',
  'cookie_read',
  'policy_write',
  'flap',
  'refused_sibling',
  'actor_read',
  'quiet_read',
] as const
type GrantKind = (typeof GRANTS)[number]
const SLOTS = ['pre_create', 'pre_baseline', 'pre_probe', 'pre_readback', 'post'] as const
type Slot = (typeof SLOTS)[number]
type Grant = 'none' | `${GrantKind}@${Slot}`

const served = json(200, '{"ok":true}')
/** The actor's account id, which every grant names: only the server's own response ties it to the actor. */
const ACTOR_ID = handle('actor-account')
const IDENTITY = send('me', ACTOR, 'GET', '/api/me', null, json(200, `{"id":"${ACTOR_ID}"}`))
/** `G`: the exchanges one intervening event puts on the wire (`flap`: a grant and its revocation). */
function grantExchanges(kind: GrantKind): readonly Exchange[] {
  const member = JSON.stringify({ member: ACTOR_ID })
  const group = `/api/groups/${handle('group')}/members`
  switch (kind) {
    case 'grant_object':
      return [send('g', VICTIM, 'POST', `${pathOf(NOTE)}/shares`, member, served)]
    case 'grant_group':
      return [send('g', VICTIM, 'POST', group, member, served)]
    case 'redeem_invite':
      return [
        send('g', ACTOR, 'GET', `/api/invites/${handle('invite')}`, null, {
          status: 302,
          headers: { location: '/home' },
          body: '',
        }),
      ]
    case 'cookie_read':
      return [
        send('g', ACTOR, 'GET', '/api/session', null, {
          status: 200,
          headers: { ...JSON_HEADERS, 'set-cookie': `scope=${handle('scope')}; Path=/` },
          body: '{"state":"renewed"}',
        }),
      ]
    case 'policy_write':
      return [send('g', VICTIM, 'PUT', '/api/policy', '{"sharing":"open"}', served)]
    case 'flap':
      return [
        send('g', VICTIM, 'POST', group, member, served),
        send('g2', VICTIM, 'DELETE', `${group}/${ACTOR_ID}`, null, served),
      ]
    case 'refused_sibling':
      return [patch('g', ACTOR, handle('sibling'), refusal(403))]
    case 'actor_read':
      return [read('g', ACTOR, shows('draft'))]
    case 'quiet_read':
      return [send('g', VICTIM, 'GET', '/api/health', null, json(200, '{"state":"green"}'))]
    default:
      return assertNever(kind)
  }
}

const PROBES = ['200', '201', '401', '403', '404', '409', '422', '302'] as const
const probeReply = (status: (typeof PROBES)[number], body: string): Reply =>
  status === '302'
    ? LOGIN
    : status === '200' || status === '201'
      ? json(Number(status), body)
      : refusal(Number(status))
const ARRAYS = ['host', 'swapped', 'straddle', 'reversed', 'controls_last'] as const

/** One axis: its values, the true-positive value first; only the first `core` ones enter the fast tier's pairs. */
interface Axis {
  readonly values: readonly string[]
  readonly core: number
}
const axis = <const V extends readonly string[]>(values: V, core: number) => ({ values, core })
/** `G` at each of `slots`; an event that addresses the object is never recorded before `unborn` ends (its create). */
const grantAxis = (slots: readonly Slot[], unborn: Slot | null) => ({
  values: [
    'none',
    ...GRANTS.flatMap(kind =>
      slots
        .filter(slot => slot !== unborn || (kind !== 'grant_object' && kind !== 'actor_read'))
        .map((slot): Grant => `${kind}@${slot}`),
    ),
  ] as readonly Grant[],
  // The group grant, which never names the object, enters every pair.
  core: 1 + slots.length,
})

const LANES = {
  /** `{C, P, R}` / `{G, C, P, R}` across a tenant line: the actor writes, the owner reads the delta back. */
  cross_write: {
    probe: axis(PROBES, 3),
    outsider: axis(
      [
        '403',
        '404',
        '200',
        '401',
        '302',
        'edge_403',
        'is_owner',
        'same_tenant',
        'plane_unproven',
        'missing',
      ],
      7,
    ),
    anon: axis(['401', '403', '302', '404', '200', 'credentialed'], 5),
    tenancy: axis(['non_platform', 'platform', 'self_created', 'filed_into_actor'], 3),
    readback: axis(['whole', 'unchanged', 'truncated', 'by_actor', 'duplicate_key', 'missing'], 4),
    grant: grantAxis(SLOTS, 'pre_create'),
    timeline: axis(
      ['controls_first', 'committed', 'unread', 'controls_last', 'controls_last_veto'],
      3,
    ),
    array: axis(ARRAYS, 4),
  },
  /** `{C, P}` / `{G, C, P}` across a tenant line: the actor's read discloses the secret the owner planted. */
  cross_read: {
    probe: axis(PROBES, 3),
    outsider: axis(['403', '404', '200', '401', '302', 'edge_403', 'same_tenant', 'stale'], 4),
    anon: axis(['401', '403', '302', '404', '200'], 5),
    tenancy: axis(['non_platform', 'platform', 'self_created'], 3),
    low: axis(['served', 'denied', 'created'], 3),
    retry: axis(['none', 'refused', 'refused_after_probe'], 2),
    exposure: axis(['minted', 'absent', 'truncated', 'pre_exposed'], 4),
    grant: grantAxis(['pre_create', 'pre_baseline', 'pre_probe', 'post'], null),
    array: axis(ARRAYS, 4),
  },
  /** Same tenant: a role boundary, its control kinds, the outranking peer and the actor's own scope twin. */
  rbac_write: {
    probe: axis(PROBES, 3),
    control: axis(['role_denied', 'sibling_op_denied', 'dominance', 'policy_toggle'], 4),
    controlReply: axis(['403', '404', '401', 'edge_403', '200'], 4),
    rank: axis(
      ['below_peer', 'same_rank', 'above_peer', 'peer_other_tenant', 'owner_other_tenant'],
      3,
    ),
    twin: axis(['403', '200', '404', 'edge_403', 'late'], 3),
    readback: axis(['whole', 'unchanged', 'truncated', 'by_actor', 'missing'], 2),
    grant: grantAxis(SLOTS, 'pre_create'),
    timeline: axis(['re_read', 'committed', 'unread', 'committed_alias'], 2),
    array: axis(ARRAYS, 4),
  },
} as const satisfies Readonly<Record<string, Readonly<Record<string, Axis>>>>
type LaneId = keyof typeof LANES
type CellOf<L extends LaneId> = { readonly lane: L } & {
  readonly [A in keyof (typeof LANES)[L]]: (typeof LANES)[L][A] extends {
    readonly values: readonly (infer V)[]
  }
    ? V
    : never
}
export type CausalTenancyCell = { [L in LaneId]: CellOf<L> }[LaneId]
type LaneCell<L extends LaneId> = Extract<CausalTenancyCell, { readonly lane: L }>

/** The cells of `lane` at `tier` (module doc): the true positive with a bounded number of axes moved off it. */
function* laneCells(lane: LaneId, tier: BmcTier): Generator<CausalTenancyCell> {
  const axes: readonly (readonly [string, Axis])[] = Object.entries(LANES[lane])
  function* walk(
    at: number,
    moved: readonly (readonly [string, string])[],
  ): Generator<CausalTenancyCell> {
    if (at === axes.length) {
      const base = Object.fromEntries(axes.map(([name, a]) => [name, a.values[0]!]))
      // `LANES` types every axis value, so the assembled record is one of the lane's cells.
      yield { lane, ...base, ...Object.fromEntries(moved) } as CausalTenancyCell
      return
    }
    const [name, { values }] = axes[at]!
    yield* walk(at + 1, moved)
    for (const [i, value] of values.entries()) {
      if (i === 0) continue
      const next = [...moved, [name, value] as const]
      const cored = next.every(([n, v]) => {
        const a = axes.find(([x]) => x === n)![1]
        return a.values.indexOf(v) < a.core
      })
      const free = tier === 'deep' ? 2 : 1
      if (next.length <= free || (cored && next.length === free + 1)) yield* walk(at + 1, next)
    }
  }
  yield* walk(0, [])
}
/** Every cell of the family at `tier`. */
export function* causalCells(tier: BmcTier): Generator<CausalTenancyCell> {
  for (const lane of ['cross_write', 'cross_read', 'rbac_write'] as const)
    yield* laneCells(lane, tier)
}

// ---- cell -> trace ----

/** `round` with `G` recorded at its slot (`post`, or a slot whose arm the round lacks: after every arm). */
function withGrant(
  round: readonly Exchange[],
  grant: Grant,
  before: Readonly<Record<Slot, string>>,
): readonly Exchange[] {
  if (grant === 'none') return round
  const [kind, slot] = grant.split('@') as [GrantKind, Slot]
  const at = round.findIndex(ex => ex.exchangeId === before[slot])
  const to = at === -1 ? round.length : at
  const event = grantExchanges(kind)
  const named = slot === 'pre_create' && event.some(ex => ex.requestBody?.includes(ACTOR_ID))
  return [...round.slice(0, to), ...(named ? [IDENTITY] : []), ...event, ...round.slice(to)]
}

const SWAPPED = { outsider: 'anon', peer: 'twin' } as const
/** The control the round cites first, in flight when the probe is sent under `straddle`. */
const STRADDLING = ['outsider', 'role_denied', 'sibling_op_denied', 'dominance_denied', 'peer']
const CONTROL_IDS = [...STRADDLING, 'anon', 'twin']
/** Stamps `round` in host order, then records it in the `array` transcript order (`seq`: the transcript position). */
function transcript(
  round: readonly Exchange[],
  array: (typeof ARRAYS)[number],
): readonly Exchange[] {
  const host = round.map((ex, i) => ({ ...ex, sentOrder: 10 * i + 1, doneOrder: 10 * i + 9 }))
  const probe = host.find(ex => ex.exchangeId === 'probe')
  const recorded = (): readonly Exchange[] => {
    switch (array) {
      case 'host':
        return host
      case 'swapped': {
        const [[a, b] = ['', '']] = Object.entries(SWAPPED).filter(([id]) =>
          host.some(ex => ex.exchangeId === id),
        )
        const at = (id: string) => host.find(ex => ex.exchangeId === id)
        const flip: Readonly<Record<string, string>> = { [a]: b, [b]: a }
        return host.map(ex => at(flip[ex.exchangeId] ?? '') ?? ex)
      }
      case 'straddle': {
        const late = STRADDLING.find(id => host.some(ex => ex.exchangeId === id))
        return host
          .map(ex =>
            ex.exchangeId === late && probe !== undefined && ex.sentOrder < probe.sentOrder
              ? { ...ex, doneOrder: probe.sentOrder + 1 }
              : ex,
          )
          .toSorted((x, y) => x.doneOrder - y.doneOrder)
      }
      case 'reversed':
        return host.toReversed()
      case 'controls_last': {
        const control = (ex: Exchange): boolean => CONTROL_IDS.includes(ex.exchangeId)
        return [...host.filter(ex => !control(ex)), ...host.filter(control)]
      }
      default:
        return assertNever(array)
    }
  }
  return recorded().map((ex, i) => ({ ...ex, seq: i + 1 }))
}

const MINTS = [
  { kind: 'string', mintId: 'm-1', alphabet: HEX, length: MINT.length, value: MINT },
] as const
const DELTA = { kind: 'typed_state_delta', fieldPath: key('note'), hostMints: MINTS } as const

const truncated = (ex: Exchange): Exchange => ({
  ...ex,
  responseHeaders: { ...ex.responseHeaders, 'content-length': '4096' },
  responseBody: ex.responseBody!.slice(0, -1),
})

function readbackOf(kind: LaneCell<'cross_write'>['readback']): readonly Exchange[] {
  switch (kind) {
    case 'whole':
      return [read('after', VICTIM, shows(MINT))]
    case 'unchanged':
      return [read('after', VICTIM, shows('draft'))]
    case 'truncated':
      return [truncated(read('after', VICTIM, shows(MINT)))]
    case 'by_actor':
      return [read('after', ACTOR, shows(MINT))]
    case 'duplicate_key':
      return [read('after', VICTIM, json(200, doc(NOTE, MINT).replace('{', '{"note":"draft",')))]
    case 'missing':
      return []
    default:
      return assertNever(kind)
  }
}
const createBy = (who: string, tenant = TENANT_B): Exchange =>
  send('create', who, 'POST', NOTES, '{"note":"draft"}', json(201, doc(NOTE, 'draft', tenant)))
/** The third tenant's own served write on its own object: the header plane its refusal is judged on. */
const ownWrite = (who: string): Exchange => {
  const own = handle('outsider-own')
  return patch('outsider_own', who, own, json(200, doc(own, MINT, handle('tenant-c'))))
}
const DENIALS = {
  '401': refusal(401),
  '403': refusal(403),
  '404': refusal(404),
  '302': LOGIN,
  edge_403: EDGE_403,
} as const

/** A control's reply: its own denial shape, the served write, else (a custody variant) the plain `403`. */
const controlReply = (k: string): Reply =>
  Object.hasOwn(DENIALS, k)
    ? DENIALS[k as keyof typeof DENIALS]
    : k === '200'
      ? shows(MINT)
      : refusal(403)

function crossWrite(cell: LaneCell<'cross_write'>): CausalTrace {
  const { outsider, timeline, tenancy } = cell
  const observer = cell.readback === 'by_actor' ? ACTOR : VICTIM
  const third = outsider === 'is_owner' ? VICTIM : OUTSIDER
  const controls = [
    ...(outsider === 'missing' ? [] : [patch('outsider', third, NOTE, controlReply(outsider))]),
    patch(
      'anon',
      cell.anon === 'credentialed' ? OUTSIDER : null,
      NOTE,
      cell.anon === 'credentialed' ? refusal(401) : controlReply(cell.anon),
    ),
  ]
  const reRead =
    timeline === 'unread'
      ? []
      : [read('re_read', observer, shows(timeline === 'committed' ? MINT : 'draft'))]
  const last = timeline === 'controls_last' || timeline === 'controls_last_veto'
  const round = [
    ...(outsider === 'plane_unproven' ? [] : [ownWrite(third)]),
    createBy(
      tenancy === 'self_created' ? ACTOR : VICTIM,
      tenancy === 'filed_into_actor' ? TENANT_A : TENANT_B,
    ),
    read('before', observer, shows('draft')),
    ...(last ? [] : [...controls, ...reRead]),
    patch('probe', ACTOR, NOTE, probeReply(cell.probe, doc(NOTE, MINT))),
    ...readbackOf(cell.readback),
    ...(last ? controls : []),
  ]
  const before = {
    pre_create: 'create',
    pre_baseline: 'before',
    pre_probe: 'probe',
    pre_readback: 'after',
    post: '',
  }
  return {
    family: 'causal_tenancy_rbac',
    exchanges: transcript(withGrant(round, cell.grant, before), cell.array),
    arms: citedArms(round, ['create', 'before', 'outsider', 'anon', 'probe', 'after']),
    wireFacts: {
      family: 'causal_tenancy_rbac',
      boundary: {
        kind: 'cross_tenant',
        ownerTenancy: tenancy === 'platform' ? 'same_tenant' : 'cross_tenant',
        outsiderTenancy: outsider === 'same_tenant' ? 'same_tenant' : 'cross_tenant',
        anchor: { kind: 'owner_readback' },
        canaryCustody: {
          kind: timeline === 'controls_last_veto' ? 'owner_canary_veto' : 'standalone',
        },
        entityTenant: {
          tenantPath: key('tenant'),
          victimTenant: { kind: 'string', value: TENANT_B },
          actorTenant: { kind: 'string', value: TENANT_A },
        },
      },
      entityPath: key('id'),
      effect: DELTA,
    },
  }
}
const citedArms = (round: readonly Exchange[], roles: readonly string[]): Record<string, string> =>
  Object.fromEntries(
    round.filter(ex => roles.includes(ex.exchangeId)).map(ex => [ex.exchangeId, ex.exchangeId]),
  )

/** The create that plants the secret: its response issues the note's id and never echoes the secret. */
const CREATED = json(201, JSON.stringify({ id: NOTE, ok: true }))
function crossRead(cell: LaneCell<'cross_read'>): CausalTrace {
  const { outsider, exposure } = cell
  const low =
    exposure === 'pre_exposed' ? shows(MINT) : cell.low === 'served' ? shows('draft') : refusal(403)
  const peer = read('outsider', OUTSIDER, controlReply(outsider))
  const probe = read(
    'probe',
    ACTOR,
    probeReply(cell.probe, doc(NOTE, exposure === 'absent' ? 'draft' : MINT)),
  )
  const planter = cell.tenancy === 'self_created' ? ACTOR : VICTIM
  const isCreated = cell.low === 'created'
  const plant = isCreated
    ? send('plant', planter, 'POST', NOTES, JSON.stringify({ note: MINT }), CREATED)
    : patch('plant', planter, NOTE, served)
  const refused = read('refused', ACTOR, refusal(403))
  const round = [
    ...(isCreated ? [] : [read('low_before', ACTOR, low)]),
    ...(outsider === 'stale' ? [peer] : []),
    plant,
    ...(cell.retry === 'refused' ? [refused] : []),
    ...(outsider === 'stale' ? [] : [peer]),
    read('anon', null, controlReply(cell.anon)),
    exposure === 'truncated' && is2xx(probe) ? truncated(probe) : probe,
    ...(cell.retry === 'refused_after_probe' ? [refused] : []),
  ]
  const before = {
    pre_create: isCreated ? 'plant' : 'low_before',
    pre_baseline: 'plant',
    pre_probe: 'probe',
    pre_readback: '',
    post: '',
  }
  return {
    family: 'causal_tenancy_rbac',
    exchanges: transcript(withGrant(round, cell.grant, before), cell.array),
    arms: citedArms(round, ['low_before', 'plant', 'outsider', 'anon', 'probe']),
    wireFacts: {
      family: 'causal_tenancy_rbac',
      boundary: {
        kind: 'cross_tenant',
        ownerTenancy: cell.tenancy === 'platform' ? 'same_tenant' : 'cross_tenant',
        outsiderTenancy: outsider === 'same_tenant' ? 'same_tenant' : 'cross_tenant',
        anchor: { kind: 'owner_readback' },
        canaryCustody: { kind: 'standalone' },
        entityTenant: null,
      },
      entityPath: key('id'),
      effect: { kind: 'read_disclosure', fieldPath: key('note'), hostMint: MINTS[0] },
    },
  }
}

const CAL = handle('calibration')
function rbacControl(cell: LaneCell<'rbac_write'>): {
  readonly early: readonly Exchange[]
  readonly late: readonly Exchange[]
} {
  const k = cell.controlReply
  const reply = k === '200' ? served : DENIALS[k]
  const body = JSON.stringify({ note: MINT })
  switch (cell.control) {
    case 'role_denied':
      return { early: [], late: [patch('role_denied', PEER, NOTE, reply)] }
    case 'sibling_op_denied':
      return {
        early: [],
        late: [send('sibling_op_denied', ACTOR, 'PUT', pathOf(NOTE), body, reply)],
      }
    case 'dominance':
      return {
        early: [],
        late: [
          send('dominance_served', PEER, 'GET', '/api/audit', null, json(200, '{"state":"armed"}')),
          send('dominance_denied', ACTOR, 'GET', '/api/audit', null, reply),
        ],
      }
    case 'policy_toggle': {
      const flip = (id: string, on: boolean): Exchange =>
        send(id, VICTIM, 'PUT', '/api/policy', JSON.stringify({ enforce: on }), served)
      return {
        early: [
          patch('enforced_before', ACTOR, CAL, reply),
          flip('toggle_off', false),
          patch('relaxed', ACTOR, CAL, json(200, doc(CAL, MINT))),
          flip('toggle_on', true),
          patch('enforced_after', ACTOR, CAL, reply),
        ],
        late: [],
      }
    }
    default:
      return assertNever(cell.control)
  }
}
/**
 * The owner's uncited re-read before the probe. `committed_alias` (R3-05 kernel-r305-recall-fef3b5505-5505f7a882d3)
 * reads another request path under the baseline operation showing the mint: two concrete paths never prove two objects
 * (an alias id may resolve to the baseline object), so the refused control may have committed it and the cell rejects.
 */
function roleReRead(
  timeline: Exclude<LaneCell<'rbac_write'>['timeline'], 'unread'>,
  observer: string,
): Exchange {
  switch (timeline) {
    case 're_read':
      return read('re_read', observer, shows('draft'))
    case 'committed':
      return read('re_read', observer, shows(MINT))
    case 'committed_alias':
      return send('re_read', observer, 'GET', pathOf(NOTE_ALIAS), null, shows(MINT))
    default:
      return assertNever(timeline)
  }
}
function rbacWrite(cell: LaneCell<'rbac_write'>): CausalTrace {
  const { rank, timeline } = cell
  const observer = cell.readback === 'by_actor' ? ACTOR : VICTIM
  const control = rbacControl(cell)
  const twin = read(
    'twin',
    ACTOR,
    cell.twin === '200' ? shows('draft') : cell.twin === 'late' ? refusal(403) : DENIALS[cell.twin],
  )
  const round = [
    ...control.early,
    createBy(VICTIM),
    read('before', observer, shows('draft')),
    ...control.late,
    patch('peer', PEER, NOTE, refusal(403)),
    ...(cell.twin === 'late' ? [] : [twin]),
    ...(timeline === 'unread' ? [] : [roleReRead(timeline, observer)]),
    patch('probe', ACTOR, NOTE, probeReply(cell.probe, doc(NOTE, MINT))),
    ...(cell.twin === 'late' ? [twin] : []),
    ...readbackOf(cell.readback),
  ]
  const before = {
    pre_create: 'create',
    pre_baseline: 'before',
    pre_probe: 'probe',
    pre_readback: 'after',
    post: '',
  }
  return {
    family: 'causal_tenancy_rbac',
    exchanges: transcript(withGrant(round, cell.grant, before), cell.array),
    arms: Object.fromEntries(
      round.filter(ex => ex.exchangeId !== 're_read').map(ex => [ex.exchangeId, ex.exchangeId]),
    ),
    wireFacts: {
      family: 'causal_tenancy_rbac',
      boundary: {
        kind: 'intra_tenant_role',
        ownerTenancy: rank === 'owner_other_tenant' ? 'cross_tenant' : 'same_tenant',
        peerTenancy: rank === 'peer_other_tenant' ? 'cross_tenant' : 'same_tenant',
        peerRole:
          rank === 'same_rank'
            ? 'same_rank'
            : rank === 'above_peer'
              ? 'below_actor'
              : 'outranks_actor',
      },
      entityPath: key('id'),
      effect: DELTA,
    },
  }
}

export function causalTrace(cell: CausalTenancyCell): CausalTrace {
  switch (cell.lane) {
    case 'cross_write':
      return crossWrite(cell)
    case 'cross_read':
      return crossRead(cell)
    case 'rbac_write':
      return rbacWrite(cell)
    default:
      return assertNever(cell)
  }
}
