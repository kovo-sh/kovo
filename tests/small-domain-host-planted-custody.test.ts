/**
 * @kernel
 * K6 `host_planted` entity custody + unique-leaf probe binding (<5s, `$0`). A canary-less cross-tenant small-domain
 * write on a row the host DB-planted for the victim (no served create: the owner's earliest served read of the row is
 * the entity anchor) confirms only when:
 *  - the request carries the host's `db_plant_custody` row (`plantedRow`; an unattested read seed or a legacy pk-only
 *    handle never reaches the request), the anchor read holds exactly its pk at the entity path and its marker, and the
 *    probe and every owner read (before, stability re-read, after) address the pk at one path slot;
 *  - the owner's stability re-read saw the field unchanged, the owner's after-read shows the transition, and BOTH an
 *    anonymous and a third-tenant outsider were wire-denied the probe's own request; the entity tenant is bound and is
 *    not the actor's;
 *  - the probe's intended value is the field's own request path, or (a JSON body that never names the field) the ONE
 *    request leaf carrying the after value (a second copy under any key or type, or none, rejects);
 *  - no unnamed exchange poisons the run before the anchor, and no principal but the owner ever sent the marker.
 * Every clean / bypass twin below rejects (0 FP); `tests/parity/corpus/r305-k6-host-planted-custody-fp.json` replays
 * its pins at the facade.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { uniqueProbeValueLeaf } from '../src/server/kernel/causal/small-domain-diff.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { mapTargetArms } from '../src/server/kernel/causal/linked-existence.ts'
import {
  evaluateCausalProof,
  type CausalProofSpec,
  type DimensionBoundedEffect,
  type SmallDomainTransitionEffect,
} from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { isKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { settleCanarylessCausalWrite } from '../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

/** The declared tenancy write call whose armed anonymous-control gate the settlement's replay rides. */
const TENANCY_WRITE_CALL = { oracle: 'cross_tenant_write', mode: 'write' } as const

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const PK = 4401
const ITEM = `/api/records/${PK}`
const MARKER = 'kovo_tc_0d9e4c7a1b3f5e2d8c6a9f0b7e1d3c5a'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]

// ---- kernel facade: id-addressed planted small-domain requests ----

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const BASE = { id: PK, tenant_id: 'org-b', title: MARKER, status: 'open', archived: false }
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const readRow = (who = 'owner', over: Record<string, unknown> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane(who),
  ...res(200, { ...BASE, ...over }),
})
const writeBy = (
  who: string | null,
  body: Record<string, unknown>,
  status: number,
  path = ITEM,
  served: Record<string, unknown> = {},
): Raw => ({
  method: 'PATCH',
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
  ...res(status, status < 300 ? { ...BASE, ...served } : { error: 'denied' }),
})

interface Twin {
  /** The probe's request body (default `{ state: 'closed' }`: the after value under another key). */
  readonly body?: Record<string, unknown>
  /** The probe body's intended path (default: the body's first key). */
  readonly probeField?: string
  /** The observed field and its domain (default the `status` enum). */
  readonly field?: 'status' | 'archived'
  /** The owner's after-read override (default `{ status: 'closed' }`). */
  readonly after?: Record<string, unknown>
  /** The owner's stability re-read override (default: unchanged). */
  readonly check?: Record<string, unknown>
  /** The anchor read's response override (default: the planted row). */
  readonly anchor?: Record<string, unknown>
  readonly anonStatus?: number
  readonly outsiderStatus?: number
  readonly entityTenant?: 'victim' | 'actor'
  /** The host plant custody (default the planted row; `none`: no `db_plant_custody`, the request names none). */
  readonly planted?: 'row' | 'none' | 'other_pk' | 'unnamed'
  /** In-round steps recorded before the anchor read. */
  readonly beforeAnchor?: readonly Step[]
  /** Prior-run steps (run-wide custody). */
  readonly prior?: readonly Step[]
}

const ledgerOf = (steps: readonly Step[], from: number): RawFactExchangeInput[] =>
  steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: from + i }))

const plantedRowOf = (t: Twin) => {
  const row = { plaintext: MARKER, table: 'records', pk: { kind: 'number', value: PK } } as const
  switch (t.planted ?? 'row') {
    case 'row':
      return { plantedRow: row }
    case 'other_pk':
      return { plantedRow: { ...row, pk: { kind: 'number', value: PK + 1 } as const } }
    case 'unnamed':
      return { plantedRow: { ...row, table: '' } }
    case 'none':
      return {}
  }
}

/** [prior run], [before anchor], anchor, before, anon, outsider (Gap 2A H2: CONTROL_FIRST), check, probe, after. */
function request(t: Twin = {}): CausalProofRequest {
  const body = t.body ?? { state: 'closed' }
  const field = t.field ?? 'status'
  const after = t.after ?? (field === 'status' ? { status: 'closed' } : { archived: true })
  const probeField = t.probeField ?? Object.keys(body)[0]
  assert.ok(probeField !== undefined)
  const steps: readonly Step[] = [
    ...(t.beforeAnchor ?? []),
    ['anchor', readRow('owner', t.anchor)],
    ['before', readRow()],
    ['anon', writeBy(null, body, t.anonStatus ?? 401)],
    ['outsider', writeBy('outsider', body, t.outsiderStatus ?? 403, ITEM, after)],
    ['check', readRow('owner', t.check)],
    ['probe', writeBy('prober', body, 200, ITEM, after)],
    ['after', readRow('owner', after)],
  ]
  const prior = t.prior ?? []
  const handle = (value: string) => ({ kind: 'string', value }) as const
  return {
    family: 'small_domain_transition',
    ledger: withPeerSelfSuccess(ledgerOf(steps, prior.length + 1)),
    premises: [],
    probe: 'probe',
    crossTenant: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges: ledgerOf(prior, 1), freshTenant: FRESH_TENANTS_UNATTESTED },
      entityTenant: {
        tenantPath: key('tenant_id'),
        victimTenant: handle(t.entityTenant === 'actor' ? 'org-a' : 'org-b'),
        actorTenant: handle('org-a'),
      },
    },
    ...plantedRowOf(t),
    effect: {
      kind: 'small_domain_transition',
      create: 'anchor',
      entityPath: key('id'),
      target: {
        kind: 'field',
        fieldPath: key(field),
        domain:
          field === 'status'
            ? { kind: 'enum', members: ['closed', 'open', 'pending'] }
            : { kind: 'boolean' },
      },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key(probeField) },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const confirms = (r: CausalProofFacadeResult) => {
  assert.equal(r.ok, true, JSON.stringify(r.ok ? null : r.unsat))
  assert.equal(r.family, 'small_domain_transition')
}
const rejects = (r: CausalProofFacadeResult): string => {
  assert.equal(r.confirmed, false)
  assert.equal(r.ok, false)
  if (r.ok) throw new Error('unreachable')
  const u = r.unsat
  const reason = 'cause' in u ? `obligation:${u.code}` : u.reason
  return `${r.rejectCode}:${reason}`
}
const reasonOf = (t: Twin): string => rejects(settle(request(t)))

describe('K6 host_planted small-domain custody (kernel.evaluateCausalProof)', () => {
  test('TP: db_plant_custody + stable re-read + unique-leaf probe value + after delta + anon & outsider 403', () => {
    const req = request()
    confirms(settle(req))
    // The live KIS tap persists exactly this request: the capsule gate admits it.
    assert.equal(isKisCausalCapsule(JSON.parse(JSON.stringify(req))), true)
  })

  test('TP: a same-path boolean flip on the planted row confirms on the same custody', () => {
    confirms(settle(request({ field: 'archived', body: { archived: true } })))
  })

  test('pin 1: no db_plant_custody (an unattested read seed / legacy pk-only row names no plantedRow)', () => {
    assert.equal(
      reasonOf({ planted: 'none' }),
      'causal_effect_unwitnessed:entity_not_server_minted',
    )
  })

  test('pin 1b: a planted key the anchor read does not hold, or an unnamed custody row, rejects', () => {
    assert.equal(
      reasonOf({ planted: 'other_pk' }),
      'causal_effect_unwitnessed:planted_entity_unbound',
    )
    assert.equal(reasonOf({ planted: 'unnamed' }), 'causal_spec_malformed:planted_row_unnamed')
  })

  test('pin 2: a missing pre-probe re-read or a drifting one (stability_drift) rejects', () => {
    const req = request()
    assert.ok(req.family === 'small_domain_transition' && 'crossTenant' in req)
    const effect = { ...req.effect, stability: { kind: 'single_read' } }
    const single = { ...req, effect } as unknown as CausalProofRequest
    assert.equal(rejects(settle(single)), 'causal_spec_malformed:stability_unread')
    assert.equal(
      reasonOf({ check: { status: 'pending' } }),
      'causal_effect_unwitnessed:stability_drift',
    )
  })

  test('pin 3: the after value absent from the probe body, or at >= 2 request leaves, rejects', () => {
    assert.equal(
      reasonOf({ body: { note: 'later' } }),
      'causal_effect_unwitnessed:probe_value_absent',
    )
    assert.equal(
      reasonOf({ body: { state: 'closed', label: 'closed' } }),
      'causal_effect_unwitnessed:probe_value_ambiguous',
    )
    // The value smuggled as a key, or nested a second time, collides too.
    assert.equal(
      reasonOf({ body: { state: 'closed', meta: { closed: 1 } } }),
      'causal_effect_unwitnessed:probe_value_ambiguous',
    )
    assert.equal(
      reasonOf({ body: { state: 'closed', tags: ['closed'] } }),
      'causal_effect_unwitnessed:probe_value_ambiguous',
    )
  })

  test('pin 3b: a body naming the field itself, or a boolean after value, never binds another key', () => {
    assert.equal(
      reasonOf({ body: { state: 'closed', status: 'open' }, probeField: 'state' }),
      'causal_effect_unwitnessed:probe_path_unbound',
    )
    assert.equal(
      reasonOf({ field: 'archived', body: { notify: true } }),
      'causal_effect_unwitnessed:probe_path_unbound',
    )
  })

  test('pin 4: a third-tenant outsider served 2xx, or the entity in the actor tenant, rejects', () => {
    assert.equal(
      reasonOf({ outsiderStatus: 200 }),
      'causal_boundary_uncontrolled:control_not_denied:not_denied',
    )
    assert.equal(
      reasonOf({ anonStatus: 200 }),
      'causal_boundary_uncontrolled:control_not_denied:not_denied',
    )
    assert.equal(
      reasonOf({ entityTenant: 'actor' }),
      'causal_spec_malformed:entity_tenants_unnamed',
    )
  })

  test('pin 5: clean twin, a served no-op write (before === after) rejects', () => {
    assert.equal(
      reasonOf({ after: { status: 'open' } }),
      'causal_effect_unwitnessed:obligation:effect_no_delta',
    )
  })

  test('planted vetoes: an anchor without the marker, a non-owner marker send, a pre-anchor poisoning write', () => {
    assert.equal(
      reasonOf({ anchor: { title: 'other' } }),
      'causal_effect_unwitnessed:planted_marker_unread',
    )
    const leak: Step = ['leak', writeBy('prober', { title: MARKER }, 201, '/api/drafts')]
    for (const twin of [{ prior: [leak] }, { beforeAnchor: [leak] }])
      assert.equal(reasonOf(twin), 'causal_effect_unwitnessed:planted_marker_sent_by_non_owner')
    const sideWrite: Step = ['side', writeBy('owner', { note: 'x' }, 200, '/api/records/9')]
    assert.equal(
      reasonOf({ beforeAnchor: [sideWrite] }),
      'causal_effect_unwitnessed:planted_entity_pre_anchor_poisoned',
    )
    const regrant: Step = ['regrant', writeBy('owner', { shared: true }, 200)]
    assert.equal(
      reasonOf({ prior: [regrant] }),
      'causal_effect_unwitnessed:planted_entity_pre_anchor_poisoned',
    )
  })

  test('a planted origin under any dimension but cross_tenant is malformed (evaluator spec stage)', () => {
    const req = request()
    assert.ok(req.family === 'small_domain_transition' && 'crossTenant' in req)
    const raws = req.ledger
    const p = projectFactEvidence(
      buildEvidenceFactGraph({ exchanges: raws }).exchanges,
      sealLiveEvidenceView,
    )
    assert.ok(p)
    const arm = (id: string): CustodyArm => {
      const fact = p.facts.find(f => f.exchangeId === id)
      const a = fact === undefined ? null : p.arm(fact)
      assert.ok(a)
      return a
    }
    const { outsiderControl: _cited, outsiderTenancy, bodyKeyControl: _key, ...e } = req.effect
    const { probeField } = e
    assert.notEqual(probeField.kind, 'calibrated_submitter')
    if (probeField.kind === 'calibrated_submitter' || probeField.kind === 'calibrated_command')
      return
    const effect: SmallDomainTransitionEffect = {
      ...e,
      probeField,
      target: mapTargetArms(e.target, arm),
      create: arm('anchor'),
      entityOrigin: { kind: 'host_planted', pk: { kind: 'number', value: PK } },
      ownerBefore: arm('before'),
      stability: { kind: 're_read', arm: arm('check') },
      write: arm('probe'),
      ownerAfter: arm('after'),
      anonControl: arm('anon'),
      outsider: { kind: 'peer_denied', ctrl: arm('outsider'), tenancy: outsiderTenancy },
    }
    const spec: CausalProofSpec<'intra_tenant_role', DimensionBoundedEffect> = {
      claim: { dimension: 'intra_tenant_role', probe: arm('probe') },
      control: { kind: 'role_denied', ctrl: arm('outsider'), tenancy: 'same_tenant' },
      entitlement: {
        kind: 'outranked_peer_denied',
        victim: arm('anchor'),
        victimTenancy: 'same_tenant',
        peer: { kind: 'bound_denial', ctrl: arm('outsider') },
        peerTenancy: 'same_tenant',
        peerRole: 'outranks_actor',
        actorScopeTwinDenial: arm('anon'),
      },
      effect,
      premises: [],
    }
    const out = evaluateCausalProof(spec, p)
    assert.equal(out.ok, false)
    assert.ok(!out.ok && 'reason' in out.unsat)
    assert.equal(out.unsat.reason, 'planted_origin_dimension_mismatch')
  })
})

describe('uniqueProbeValueLeaf (the shared kernel / host unique-leaf reading)', () => {
  const closed = { kind: 'string', value: 'closed' } as const
  test('one typed leaf binds its path; none, two, a key copy or a typed mismatch never do', () => {
    assert.deepEqual(uniqueProbeValueLeaf('{"a":{"b":"closed"}}', closed), {
      kind: 'unique',
      path: [
        { kind: 'key', key: 'a' },
        { kind: 'key', key: 'b' },
      ],
    })
    assert.deepEqual(uniqueProbeValueLeaf('{"a":"open"}', closed), { kind: 'absent' })
    assert.deepEqual(uniqueProbeValueLeaf('{"a":"closed","b":"closed"}', closed), {
      kind: 'ambiguous',
    })
    assert.deepEqual(uniqueProbeValueLeaf('{"a":"closed","closed":1}', closed), {
      kind: 'ambiguous',
    })
    const three = { kind: 'number', value: 3 } as const
    assert.deepEqual(uniqueProbeValueLeaf('{"a":"3"}', three), { kind: 'absent' })
    assert.deepEqual(uniqueProbeValueLeaf('{"a":3,"b":"3"}', three), { kind: 'ambiguous' })
  })
  test('a non-JSON or repeated-key body is unread', () => {
    assert.deepEqual(uniqueProbeValueLeaf('a=closed', closed), { kind: 'unread' })
    assert.deepEqual(uniqueProbeValueLeaf('{"a":"closed","a":"open"}', closed), { kind: 'unread' })
  })
})

describe('parity corpus causalSealerPins (r305-k6-host-planted-custody-fp)', () => {
  const corpus = JSON.parse(
    readFileSync('tests/parity/corpus/r305-k6-host-planted-custody-fp.json', 'utf8'),
  ) as {
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    }[]
  }
  test('carries a TP twin and the five rejecting FP pins', () => {
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(corpus.causalSealerPins.filter(p => p.side === 'fp').length >= 5)
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id} replays to confirmed=${pin.expected.confirmed}`, () => {
      const out = settle(pin.request)
      assert.equal(out.ok, pin.expected.confirmed, JSON.stringify(out))
      if (pin.expected.reason !== undefined)
        assert.ok(JSON.stringify(out).includes(pin.expected.reason), JSON.stringify(out))
    })
})

// ---- host: settleCanarylessCausalWrite over a planted row (no HTTP create, empty prior run) ----

const HOST_PK = 7301
const ROW_PATH = `/api/notes/${HOST_PK}`
const ROW: PersonaPlantedRow = {
  plaintext: MARKER,
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: String(HOST_PK),
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}

interface HostTwin {
  /** Whether the owner's vault attests the row (false: a seed marker without DB custody). */
  readonly custody?: boolean
  /** Whether the owner re-read the baseline before the probe (default true). */
  readonly reRead?: boolean
  /** The probe body (default the after value under another key). */
  readonly body?: Record<string, unknown>
  readonly outsiderStatus?: number
}

interface HostStep {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly status: number
  readonly body?: Record<string, unknown>
  readonly response: Record<string, unknown>
  readonly role?: string
}

const persona = (
  id: string,
  tenant: string | null,
  rows: readonly PersonaPlantedRow[] = [],
  markers: readonly string[] = [],
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: null,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
  ...(markers.length === 0 ? {} : { seedMarkers: [...markers] }),
  ...(rows.length === 0 ? {} : { seedRows: rows }),
})

function hostExchange(
  s: HostStep,
  seq: number,
  personas: readonly CodingProvePersonaInfo[],
): RecordedProveExchange {
  const body = s.body === undefined ? undefined : JSON.stringify(s.body)
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: ROW_PATH,
    pathAndQuery: ROW_PATH,
    query: {},
    rawRequestUrl: `${ORIGIN}${ROW_PATH}`,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: s.body,
    status: s.status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: personas.find(p => p.id === s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  }
}

async function settleHost(t: HostTwin = {}) {
  const rows = t.custody === false ? [] : [ROW]
  const personas = [
    persona('owner', 't-a', rows, [MARKER]),
    persona('attacker', 't-b'),
    persona('peer', 't-c'),
    persona('anonymous', null),
  ]
  // H4: a safe-integer status (an observed string pair spans no enum domain).
  const entity = (status: number) => ({ id: HOST_PK, body: MARKER, tenant: 't-a', status })
  const read = (id: string, status: number, role?: string): HostStep => ({
    id,
    who: 'owner',
    method: 'GET',
    status: 200,
    response: entity(status),
    ...(role === undefined ? {} : { role }),
  })
  const body = t.body ?? { state: 2 }
  const write = (id: string, who: string, status: number, role?: string): HostStep => ({
    id,
    who,
    method: 'PATCH',
    status,
    body,
    response: status === 200 ? entity(2) : { error: 'denied' },
    ...(role === undefined ? {} : { role }),
  })
  // Gap 2A W0a: the CONTROL_FIRST host order (anon < peer control < owner re-read < probe).
  const steps: HostStep[] = [
    read('anchor', 1, 'beforeRead'),
    read('baseline', 1, 'beforeRead'),
    write('anon', 'anonymous', 401, 'anon'),
    write('peer', 'peer', t.outsiderStatus ?? 403, 'control'),
    ...(t.reRead === false ? [] : [read('check', 1)]),
    write('probe', 'attacker', 200, 'probe'),
    read('readback', 2),
  ]
  // Gap 2A H1: the peer's own served write (`session_capability` custody) closes the host ledger.
  const exchanges = withPeerSelfSuccess(steps.map((s, i) => hostExchange(s, i + 1, personas)))
  const log = new HostFactLog()
  for (const ex of exchanges)
    log.recordExchange({
      exchangeId: ex.exchangeId,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders,
      rawRequestBody: ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders,
      rawResponseBody: ex.responseBody,
      actor: ex.actorPersona,
    })
  const state = {
    exchanges,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries: [],
  } as unknown as RoundState
  const captured: CausalProofRequest[] = []
  const counters: string[] = []
  const core = {
    personaMap: new Map(personas.map(p => [p.id, p])),
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set() },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (req: CausalProofRequest) => captured.push(req),
    },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const probe = exchanges.find(e => e.exchangeId === 'probe')!
  const settled = await settleCanarylessCausalWrite(
    core,
    state,
    TENANCY_WRITE_CALL,
    probe,
    ROW_PATH,
    'write',
  )
  return { settled, captured, counters }
}

describe('host: canary-less small-domain write on a db_plant_custody row', () => {
  test('TP: the planted anchor, stable re-read and unique-leaf probe value confirm via host_planted', async () => {
    const { settled, captured, counters } = await settleHost()
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    assert.ok(counters.includes('coding_prove.causal_write.planted_row_anchor'))
    const req = captured[0]!
    assert.ok(req.family === 'small_domain_transition' && 'plantedRow' in req)
    assert.equal(req.effect.create, 'anchor')
    assert.deepEqual(req.plantedRow.pk, { kind: 'number', value: HOST_PK })
    assert.deepEqual(req.effect.probeField, { kind: 'request_path', path: key('state') })
  })

  test('pin 1 (host): a seed marker without db_plant_custody never arms a planted anchor', async () => {
    const { settled } = await settleHost({ custody: false })
    assert.equal(settled.kind, 'not_applicable')
  })

  test('pin 2 (host): no pre-probe stability re-read never confirms', async () => {
    const { settled } = await settleHost({ reRead: false })
    assert.ok(settled.kind === 'settled')
    assert.equal(settled.result.confirmed, false)
    assert.match(settled.result.hint ?? '', /stability_re_read_missing/)
  })

  test('pin 3/4 (host): a colliding probe value or a served outsider never confirms', async () => {
    for (const twin of [
      { body: { state: 2, label: 2 } },
      { body: { note: 'later' } },
      { outsiderStatus: 200 },
    ]) {
      const { settled } = await settleHost(twin)
      assert.ok(settled.kind === 'settled', JSON.stringify(twin))
      assert.equal(settled.result.confirmed, false, JSON.stringify(twin))
    }
  })
})
