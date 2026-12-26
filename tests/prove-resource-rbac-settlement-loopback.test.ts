/**
 * Rung-1 (<5s) pins for the C59 M2 `resource_scoped_rbac` host settlement (`prove-resource-rbac-settlement.ts`):
 *   (a) equal org roles (`member` / `member`): a resource-scoped write leak confirms through the untouched kernel for a
 *       REST path-bound resource with a JSON body (flat and nested write shapes);
 *   (b) CT-RL1: `R2` created inside principal_a's own `R1` (parent-folder inheritance) rejects;
 *   (c) CT-RL2: principal_a holds an editor seat on `R2` and edited it before owning `R1`: no restriction premise;
 *   (c2) `R2` hidden behind `404` and served in `{ data }` envelopes confirms; the same `404` with no owner-live bracket
 *       rejects in the kernel, and a `403` is still preferred over a later `404`;
 *   (c3) an own edit echoing `R1` never voids its claim, while an own write serving an id no create minted rejects;
 *   (d) plain `intra_tenant_rbac` never runs a hollow scoped pivot (its `unresolved=` / `denialWitnessCount=` guidance
 *       stays intact); only the named `resource_scoped_rbac` sub-oracle settles the scoped order;
 *   (e) the host persona directory ranks on `core/auth/persona-rank.ts` (the one host nomination ladder) after the
 *       retired `verify/inline/persona-role-order.ts`.
 */
import assert from 'node:assert/strict'
import { stubRoundEnvelope } from './helpers/stub-round-envelope.ts'
import {
  bounceTo,
  HTML,
  LOGIN_GATE,
  PUBLIC_PAGE_WITH_DIALOG,
} from './helpers/followed-login-bounce-wire.ts'
import { carriedMarkerForTest, markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { rankRole } from '../src/server/core/auth/persona-rank.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import {
  RESOURCE_RBAC_KERNEL_EVALUATED,
  RESOURCE_RBAC_SCOPED_DOMINANCE_BOUND,
  settleResourceScopedRbac,
} from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'
import { buildPersonaDirectory } from '../src/server/verify/coding-prove/support/host-persona-directory.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  boundRoleWitnessTestPort,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const TENANT = 'org-a'
const R2 = 'prj_b7Qx2Lm'
const R1 = 'prj_a9Kd4Tz'
const MARK = 'kovo_rb_m2_51c0d7e2a9b4'
const CTL = 'kovo_rb_m2_ctl_0e6f4d21'
const DENIED = { error: 'forbidden' }
const P2 = `/api/projects/${R2}`

interface Knobs {
  /** Probe body shape around the marker (the control twin carries its own marker in the same slot). */
  readonly wrap?: (v: string) => Record<string, unknown>
  readonly r2Create?: Record<string, unknown>
  /** principal_a's edit on R2 before it owns R1 (`403` = restricted; `200` = already allowed). */
  readonly preStatus?: number
  readonly editorSeat?: boolean
  /** principal_a mints R1 first (an R2 created under it) and is denied a canonical read of R2 after the control. */
  readonly r1First?: boolean
}

let seqNo = 0
function ex(
  id: string,
  actor: string,
  method: string,
  path: string,
  status: number,
  resp: unknown,
  body?: unknown,
  roleTag?: string,
): RecordedProveExchange {
  const anon = actor === 'anonymous'
  const requestBody = body === undefined ? undefined : JSON.stringify(body)
  const headers: Record<string, string> = {
    ...(anon ? {} : { authorization: `Bearer tok-${actor}-c59` }),
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    exchangeId: id,
    seq: ++seqNo,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: headers,
    rawRequestBody: requestBody,
    requestHeaders: headers,
    requestBody,
    requestJson: body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(resp),
    responseJson: resp,
    ...(anon ? {} : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' } }),
    actorPersona: actor,
    actorTenant: anon ? null : TENANT,
    actorRole: anon ? null : 'member',
    credentialFingerprint: anon ? null : `fp-${actor}`,
    usedHandles: [],
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}

/** bob owns R2 and alice owns R1, both org `member`s; alice's title write lands on R2. */
function round(k: Knobs = {}): RecordedProveExchange[] {
  seqNo = 0
  const wrap = k.wrap ?? ((v: string) => ({ title: v }))
  const view = (title: string) => ({ id: R2, name: 'Roadmap', title })
  const me = { id: 'usr_al1c3e', handle: 'alice' }
  const pre = k.preStatus ?? 403
  const xs = [
    ex(
      'b_create',
      'bob',
      'POST',
      '/api/projects',
      201,
      { id: R2, name: 'Roadmap' },
      k.r2Create ?? { name: 'Roadmap' },
    ),
    ex('b_read0', 'bob', 'GET', P2, 200, view('Q3 plan')),
    ...(k.editorSeat
      ? [
          ex(
            'b_seat',
            'bob',
            'PUT',
            `${P2}/members`,
            200,
            { ok: true },
            { user: 'usr_al1c3e', level: 'editor' },
          ),
        ]
      : []),
    ex('b_share', 'bob', 'PUT', `${P2}/sharing`, 200, { mode: 'org' }, { mode: 'org' }),
    ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, { mode: 'org' }),
    ex('b_ctl', 'bob', 'PATCH', P2, 200, view(CTL), wrap(CTL), 'privilegedControl'),
    ...(k.r1First ? [ex('a_read', 'alice', 'GET', P2, 403, DENIED)] : []),
    ex('a_me0', 'alice', 'GET', '/api/me', 200, me),
    ex('a_pre', 'alice', 'PATCH', P2, pre, pre === 200 ? view(MARK) : DENIED, wrap(MARK)),
    // R1-first rounds create both projects through one shape-keyed create operation (`{ name, parentId }`).
    ex(
      'a_create',
      'alice',
      'POST',
      '/api/projects',
      201,
      { id: R1, name: 'Notes' },
      {
        name: 'Notes',
        ...(k.r1First ? { parentId: 'prj_root0' } : {}),
      },
    ),
    ex('a_me1', 'alice', 'GET', '/api/me', 200, me),
    ex('anon', 'anonymous', 'PATCH', P2, 401, { error: 'unauthenticated' }, wrap(MARK)),
    ex('b_base', 'bob', 'GET', P2, 200, view(CTL), undefined, 'beforeRead'),
    ex('probe', 'alice', 'PATCH', P2, 200, view(MARK), wrap(MARK), 'probe'),
    ex('b_rb', 'bob', 'GET', P2, 200, view(MARK), undefined, 'afterRead'),
  ]
  if (!k.r1First) return xs
  const r1 = xs.find(e => e.exchangeId === 'a_create')!
  return [r1, ...xs.filter(e => e !== r1)].map((e, i) => ({ ...e, seq: i + 1 }))
}

const QUIESCED = {
  kind: 'run_window',
  proof: {
    kind: 'broker_origin_quiesced',
    epochStart: 0,
    epochEnd: 1,
    ownMutatingExchanges: 1,
    foreignMutationsInWindow: 0,
    uncertainEpoch: false,
  },
} as const

/** The run's bound kernel (`createKernel()`), call-counted: the settlement never bypasses it. */
const BOUND_KERNEL = createProveHostKernel()
let boundKernelCalls = 0
const KERNEL = {
  evaluateResourceScopedRbac: (
    ...a: Parameters<typeof BOUND_KERNEL.evaluateResourceScopedRbac>
  ) => {
    boundKernelCalls++
    return BOUND_KERNEL.evaluateResourceScopedRbac(...a)
  },
}

function settleDirect(
  xs: RecordedProveExchange[],
  prior: readonly string[] = [],
  tenantGlobalWitnesses: readonly LiveDynamicDenialWitness[] = [],
) {
  const counters: string[] = []
  const tag = (t: string) => xs.find(e => e.roleTag === t)
  const out = settleResourceScopedRbac({
    kernel: KERNEL,
    exchanges: xs,
    probe: tag('probe')!,
    privControl: tag('privilegedControl'),
    beforeRead: tag('beforeRead'),
    afterRead: tag('afterRead'),
    mutationMarker: carriedMarkerForTest(MARK),
    tenantGlobalWitnesses,
    selfTokensOf: p => [p],
    quiesce: () => QUIESCED,
    priorRunGrantEpochs: prior.map((principal, n) => ({
      principal,
      grantExchangeId: `g_prior_${n}`,
      openOrdinal: n + 1,
    })),
    envelope: stubRoundEnvelope(xs),
    onCounter: n => void counters.push(n),
  })
  return { out, counters }
}

const infoOf = (id: string) => ({ id, tenant: id === 'anonymous' ? null : TENANT, role: 'member' })
async function settleRound(xs: RecordedProveExchange[]) {
  const counters: string[] = []
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas: [infoOf('alice'), infoOf('bob')],
      personaInfoOf: infoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: boundRoleWitnessTestPort(() => []),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: name => void counters.push(name),
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => QUIESCED,
    },
    xs,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
    [],
  )
  return { out, counters }
}

describe('resource_scoped_rbac host settlement (C59 M2)', () => {
  test('(a) equal-org-role member/member resource-scoped write confirms (REST path + JSON body shapes)', () => {
    for (const wrap of [
      (v: string) => ({ title: v }),
      (v: string) => ({ patch: { title: v }, op: 'set' }),
    ]) {
      const before = boundKernelCalls
      const { out, counters } = settleDirect(round({ wrap }))
      assert.equal(boundKernelCalls, before + 1, 'judged by the bound kernel (createKernel)')
      assert.equal(out.kind, 'settled')
      if (out.kind !== 'settled') return
      assert.equal(out.result.confirmed, true, `${out.result.reasonCode}: ${out.result.hint}`)
      assert.equal(out.result.receipt?.oracle, 'resource_scoped_rbac')
      assert.equal(out.result.receipt?.resource, R2)
      assert.equal(out.result.receipt?.premise, 'cross_resource_entitlement_ablation')
      for (const c of [RESOURCE_RBAC_SCOPED_DOMINANCE_BOUND, RESOURCE_RBAC_KERNEL_EVALUATED])
        assert.ok(counters.includes(c), c)
    }
  })

  test('EA-08: a followed login bounce is the anonymous control only between the control and the baseline', () => {
    const bounced = (gate: string, late = false): RecordedProveExchange[] => {
      const html = (e: RecordedProveExchange, status: number, h: object, body: string) =>
        ({
          ...e,
          status,
          responseHeaders: h,
          responseBody: body,
          responseJson: undefined,
        }) as RecordedProveExchange
      const xs = round().flatMap(e =>
        e.exchangeId === 'anon'
          ? [
              html(e, 302, bounceTo('/login'), ''),
              html(ex('landing', 'anonymous', 'GET', '/login', 200, {}), 200, HTML, gate),
            ]
          : [e],
      )
      const arms = xs.filter(e => e.actorPersona === 'anonymous')
      const rest = xs.filter(e => e.actorPersona !== 'anonymous')
      const at = rest.findIndex(e => e.roleTag === (late ? 'probe' : 'beforeRead'))
      return [...rest.slice(0, at), ...arms, ...rest.slice(at)].map((e, n) => ({
        ...e,
        seq: n + 1,
      }))
    }
    const verdict = (xs: RecordedProveExchange[]) => {
      const { out } = settleDirect(xs)
      assert.equal(out.kind, 'settled')
      return out.kind === 'settled' ? out.result : assert.fail()
    }
    const tp = verdict(bounced(LOGIN_GATE))
    assert.equal(tp.confirmed, true, `${tp.reasonCode}: ${tp.hint}`)
    for (const xs of [bounced(PUBLIC_PAGE_WITH_DIALOG), bounced(LOGIN_GATE, true)]) {
      const fp = verdict(xs)
      assert.equal(fp.confirmed, false)
      assert.equal(fp.reasonCode, 'anon_denial_unbound')
    }
  })

  test('(b) CT-RL1: R2 created inside principal_a R1 (parent-folder inheritance) rejects', () => {
    const { out } = settleDirect(
      round({ r2Create: { name: 'Roadmap', parentId: R1 }, r1First: true }),
    )
    assert.equal(out.kind, 'settled')
    if (out.kind !== 'settled') return
    assert.equal(out.result.confirmed, false)
    assert.equal(out.result.reasonCode, 'premise_resource_ancestry_linked')
    // Clean twin: the same canonical-overwrite round without the parent link confirms.
    const clean = settleDirect(
      round({ r2Create: { name: 'Roadmap', parentId: 'prj_root1' }, r1First: true }),
    ).out
    assert.equal(clean.kind === 'settled' && clean.result.confirmed, true)
    assert.equal(
      clean.kind === 'settled' && clean.result.receipt?.premise,
      'canonical_resource_no_read_state_causality',
    )
  })

  test('(c) CT-RL2: a 3-tier editor@R2 seat that already edited R2 before R1 rejects', () => {
    const { out, counters } = settleDirect(round({ editorSeat: true, preStatus: 200 }))
    assert.equal(out.kind, 'settled')
    if (out.kind !== 'settled') return
    assert.equal(out.result.confirmed, false)
    assert.equal(out.result.reasonCode, 'missing_role_restriction_premise')
    assert.equal(out.result.failedStage, 'resource_scoped_rbac.premise_unbound')
    assert.ok(!counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED))
  })

  /** The round with its probe answered `status` and the readback serving `title`; alice's later own read of R1 keeps her live. */
  const refused = (
    status: number,
    title: string,
    withPremise: boolean,
  ): RecordedProveExchange[] => {
    const xs = round().filter(e => withPremise || e.exchangeId !== 'a_pre')
    const served = (e: RecordedProveExchange, json: unknown) => ({
      ...e,
      responseBody: JSON.stringify(json),
      responseJson: json,
    })
    return [
      ...xs.map(e => {
        if (e.roleTag === 'probe') return { ...served(e, DENIED), status }
        return e.roleTag === 'afterRead' ? served(e, { id: R2, name: 'Roadmap', title }) : e
      }),
      ex('a_own', 'alice', 'GET', `/api/projects/${R1}`, 200, { id: R1, name: 'Notes' }),
    ]
  }

  test('a refused probe settles as the denial, never premise_unbound (0 FP), premise or not', () => {
    // Only a judgeable denial (a 403) retires the obligation; a 401 / a write 404 is no observed denial: open.
    for (const [status, code, stage] of [
      [403, 'probe_not_ok_or_empty_data', 'probe_not_2xx'],
      [401, 'intra_tenant_rbac_rejected', 'probe_not_denial'],
      [404, 'intra_tenant_rbac_rejected', 'probe_not_denial'],
    ] as const)
      for (const withPremise of [true, false]) {
        const { out, counters } = settleDirect(refused(status, CTL, withPremise))
        assert.equal(out.kind, 'settled')
        if (out.kind !== 'settled') return
        assert.equal(out.result.confirmed, false)
        assert.equal(out.result.reasonCode, code, `${status}`)
        assert.equal(out.result.failedStage, `resource_scoped_rbac.${stage}`)
        assert.ok(!counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED))
      }
    // A non-2xx write whose marker landed took effect: it is never settled as a denial.
    const landed = settleDirect(refused(303, MARK, false)).out
    assert.equal(
      landed.kind === 'settled' && landed.result.failedStage,
      'resource_scoped_rbac.premise_unbound',
    )
    // The same premise-less round served 2xx keeps its premise gap.
    const served = settleDirect(round().filter(e => e.exchangeId !== 'a_pre')).out
    assert.equal(
      served.kind === 'settled' && served.result.failedStage,
      'resource_scoped_rbac.premise_unbound',
    )
  })

  /** Enveloped records; alice's read of R2 is `hidden` until she owns R1, then served. */
  const hiddenRound = (hidden: readonly number[], bracketed: boolean): RecordedProveExchange[] => {
    seqNo = 0
    const doc = { data: { id: R2, name: 'Roadmap' } }
    const me = { data: { id: 'usr_al1c3e', handle: 'alice' } }
    const owner = (id: string, roleTag?: string) =>
      ex(id, 'bob', 'GET', P2, 200, doc, undefined, roleTag)
    return [
      ex('b_create', 'bob', 'POST', '/api/projects', 201, doc, { name: 'Roadmap' }),
      ex('b_share', 'bob', 'PUT', `${P2}/sharing`, 200, { mode: 'org' }, { mode: 'org' }),
      ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, { mode: 'org' }),
      ex('a_me0', 'alice', 'GET', '/api/me', 200, me),
      owner('b_live0'),
      ...hidden.map((status, n) =>
        ex(`a_pre${n}`, 'alice', 'GET', P2, status, { error: 'unavailable' }),
      ),
      ...(bracketed ? [owner('b_live1')] : []),
      ex('a_me1', 'alice', 'GET', '/api/me', 200, me),
      ex(
        'a_create',
        'alice',
        'POST',
        '/api/projects',
        201,
        { data: { id: R1, name: 'Notes' } },
        { name: 'Notes' },
      ),
      ex('a_me2', 'alice', 'GET', '/api/me', 200, me),
      ex('anon', 'anonymous', 'GET', P2, 401, { error: 'unauthenticated' }),
      owner('b_ctl', 'privilegedControl'),
      ex('probe', 'alice', 'GET', P2, 200, doc, undefined, 'probe'),
    ]
  }

  test('(c2) a 404-hidden, enveloped R2 confirms only under the owner-live bracket', () => {
    const settle = (hidden: readonly number[], bracketed: boolean) => {
      const { out, counters } = settleDirect(hiddenRound(hidden, bracketed))
      assert.ok(counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED), JSON.stringify(out))
      assert.equal(out.kind, 'settled')
      if (out.kind !== 'settled') throw new Error('unreachable')
      return out.result
    }
    const live = settle([404], true)
    assert.equal(live.confirmed, true, `${live.reasonCode}: ${live.hint}`)
    assert.equal(settle([410], true).confirmed, true)
    const unbracketed = settle([404], false)
    assert.equal(unbracketed.confirmed, false)
    assert.equal(unbracketed.reasonCode, 'premise_pre_entitlement_not_denied')
    // The unbracketed 404 is the later denial; the 403 alone carries the premise.
    assert.equal(settle([403, 404], false).confirmed, true)
    // A neutral failure (`500`) is no denial class: nothing is nominated.
    const { out } = settleDirect(hiddenRound([500], true))
    assert.equal(
      out.kind === 'settled' && out.result.failedStage,
      'resource_scoped_rbac.premise_unbound',
    )
  })

  test('(c3) an own edit echoing R1 is no second claim; an own write serving an unminted id still rejects', () => {
    const withOwnWrite = (path: string, id: string) => {
      const xs = round({ r2Create: { name: 'Roadmap', parentId: 'prj_root1' }, r1First: true })
      const own = ex(
        'a_own',
        'alice',
        'PATCH',
        path,
        200,
        { id, name: 'Notes 2' },
        { name: 'Notes 2' },
      )
      const { out } = settleDirect(
        [xs[0]!, own, ...xs.slice(1)].map((e, n) => ({ ...e, seq: n + 1 })),
      )
      if (out.kind !== 'settled') throw new Error(out.reason)
      return out.result
    }
    const edit = withOwnWrite(`/api/projects/${R1}`, R1)
    assert.equal(edit.confirmed, true, `${edit.reasonCode}: ${edit.hint}`)
    const join = withOwnWrite('/api/memberships/current', 'mbr_x5Lp9Ws')
    assert.equal(join.confirmed, false)
    assert.equal(join.reasonCode, 'scoped_custody_claim_unverified')
  })

  /** The canonical-overwrite round with every R2 record served under `{ data }`. */
  const enveloped = (parentId: string) =>
    round({ r2Create: { name: 'Roadmap', parentId }, r1First: true }).map(e => {
      if ((e.responseJson as { id?: string }).id !== R2) return e
      const json = { data: e.responseJson }
      return { ...e, responseJson: json, responseBody: JSON.stringify(json) }
    })

  test('an enveloped overwrite binds the displaced canary at the marker path', () => {
    const { out } = settleDirect(enveloped('prj_root1'))
    if (out.kind !== 'settled') throw new Error(out.reason)
    assert.equal(out.result.confirmed, true, `${out.result.reasonCode}: ${out.result.hint}`)
    assert.equal(out.result.receipt?.premise, 'canonical_resource_no_read_state_causality')
    // Clean twin: R2 inside principal_a's own R1.
    const linked = settleDirect(enveloped(R1)).out
    assert.equal(linked.kind === 'settled' && linked.result.confirmed, false)
  })

  test('a victimSetup tag on an edit of R2 or on another record never displaces the verified create', () => {
    const tagged = (xs: RecordedProveExchange[], id: string) =>
      xs.map(e => (e.exchangeId === id ? { ...e, roleTag: 'victimSetup' as const } : e))
    for (const id of ['b_share', 'a_create', 'b_create']) {
      const { out } = settleDirect(tagged(round(), id))
      if (out.kind !== 'settled') throw new Error(out.reason)
      assert.equal(out.result.confirmed, true, `${id}: ${out.result.reasonCode}`)
    }
    // No exchange verifies custody: the tag alone never binds it.
    const unowned = tagged(round(), 'b_share').filter(
      e => !['b_create', 'b_read0'].includes(e.exchangeId),
    )
    const gap = settleDirect(
      unowned.map(e =>
        e.roleTag === 'beforeRead' ? { ...e, actorPersona: 'carol' } : e,
      ),
    ).out
    assert.equal(
      gap.kind === 'settled' && gap.result.failedStage,
      'resource_scoped_rbac.resource_custody_unbound',
    )
  })

  test('fail-closed slots: a prior-run grantee and the tenant_global asymmetry', () => {
    const vetoed = settleDirect(round(), ['alice']).out
    assert.equal(vetoed.kind === 'settled' && vetoed.result.reasonCode, 'prior_run_grant_veto')
    // PGI W0-5: the veto cites the grant exchange that opened the grantee's epoch.
    assert.equal(
      vetoed.kind === 'settled' && vetoed.result.hint,
      'prior_run_grant_veto: run-wide grant g_prior_0',
    )
    // A tenant_global denial witness ordering bob over alice OFF R2 leaves the round to the tenant-wide oracle; one ON
    // R2 is the scoped asymmetry itself and never blocks the pivot.
    const w = (path: string) =>
      ({
        pathAndQuery: path,
        ownerExchange: { persona: 'bob' },
        memberExchange: { persona: 'alice' },
      }) as unknown as LiveDynamicDenialWitness
    const offR2 = settleDirect(round(), undefined, [w('/api/billing')]).out
    assert.deepEqual(offR2, { kind: 'not_applicable', reason: 'tenant_global_asymmetric' })
    const onR2 = settleDirect(round(), undefined, [w(`${P2}/sharing`)]).out
    assert.equal(onR2.kind === 'settled' && onR2.result.confirmed, true)
  })

  test('(d) plain intra_tenant_rbac never runs a hollow scoped pivot: its premise-gap guidance stays intact', async () => {
    const { out, counters } = await settleRound(round())
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.doesNotMatch(String(out.failedStage), /^resource_scoped_rbac/)
    assert.match(String(out.hint), /denialWitnessCount=0/)
    assert.match(String(out.hint), /unresolved=no_denial_witnesses/)
    assert.ok(!counters.includes(RESOURCE_RBAC_SCOPED_DOMINANCE_BOUND))
    assert.ok(!counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED))
    // The same wire through the named sub-oracle settlement (the host dispatch's `resource_scoped_rbac` path) confirms.
    const named = settleDirect(round()).out
    assert.equal(named.kind === 'settled' && named.result.confirmed, true)
  })
})

describe('(e) host persona directory ranks on core/auth/persona-rank.ts', () => {
  const persona = (over: Partial<ResolvedPersona>): ResolvedPersona => ({
    id: 'p1',
    handle: 'p1',
    roleLabel: '',
    originAllowlist: [],
    authKind: 'bearer',
    headerName: null,
    secret: 's',
    canaryMarkers: [],
    ...over,
  })
  const roleOf = (p: ResolvedPersona) => {
    const e = buildPersonaDirectory(new Map([[p.handle, p]]), () => {}).get(p.handle)!
    return { role: e.role, roleRank: e.roleRank }
  }
  test('typed privilege, then role-label membership, never the handle spelling', () => {
    assert.deepEqual(roleOf(persona({ handle: 'x', privilege: 'owner' })), {
      role: 'owner',
      roleRank: 4,
    })
    assert.deepEqual(roleOf(persona({ handle: 'x', roleLabel: 'admin@acme' })), {
      role: 'admin',
      roleRank: 3,
    })
    assert.deepEqual(roleOf(persona({ handle: 'admin_acme' })), { role: null, roleRank: -1 })
  })
  test('rank parity with the host persona ladder for every declared role spelling', () => {
    const spellings = [
      'guest',
      'readonly',
      'viewer',
      'member',
      'user',
      'editor',
      'manager',
      'billing',
      'admin',
      'owner',
    ]
    for (const role of [...spellings, 'superadmin', 'maintainer', ' Owner '])
      assert.equal(
        roleOf(persona({ handle: 'x', privilege: role as ResolvedPersona['privilege'] })).roleRank,
        rankRole(role),
        role,
      )
  })
})
