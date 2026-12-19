/**
 * C74-B1-M2-TYPED-KERNEL-CITATIONS: kernel rejects carry additive typed citations (`citations`, `subReason`,
 * `windowMutation`) beside their byte-identical `reason`, and the host consumers (rejection facts / detail, RBAC
 * notes) read ONLY those typed fields:
 *
 *   - producers: the derived-copy in-window / run-wide grant rejects cite the grant exchange by scope, the secondary-FK
 *     small-integer proof reject carries `subReason: 'small_int_fk'`; the grant-free twin still confirms and carries
 *     none of the additive fields (`confirmed` / `code` unchanged; the corpus-wide parity lives in
 *     `tests/kernel-parity-pin.test.ts`, which checks every pinned tenancy / RBAC verdict against the retired parsers);
 *   - transport: `tenancyVerdictResult` relays the typed fields onto the rejected round result;
 *   - consumers: the typed fields steer the rejection facts / detail / RBAC notes, and the same prose with no typed field is
 *     inert (clean twin: no host path parses the kernel reason any more).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { citationOf } from '../src/server/kernel/support/kernel-citations.ts'
import {
  citedIdsOf,
  runWideGrantIdsOf,
} from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { interveningExchangeNote } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import { kernelSubReasonNote } from '../src/server/verify/coding-prove/prove-rbac-subreason-hints.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import type {
  RecordedProveExchange,
  RejectedRoundResult,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyVerdictResult } from '../src/server/verify/coding-prove/prove-round-state.ts'

const ORIGIN = 'http://127.0.0.1:4452'
const CANARY = 'kovo_tc_5e8a1c3f9b7d4206a1e3c5b7d9f02468'
const MUTATION = 'kovo_tc_0b1c2d3e4f5a69788796a5b4c3d2e1f0'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
type Actor = typeof OWNER | null
const GRANT = 'intervening_share_or_grant'

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

// ---- derived copy (template clone): the grant-free twin confirms ----------------------------------------------------
const T = '/api/v1/templates'
const SRC = 'tpl_b7q2',
  COPY = 'tpl_a9x4'
const copyBody = { id: COPY, name: 'quarterly', body: CANARY, sourceId: SRC }
type Slots = Record<string, TenancyCanaryExchange | null>
const slots = (): Slots => ({
  setup: ex(
    'setup',
    10,
    OWNER,
    'POST',
    T,
    201,
    { id: SRC, name: 'quarterly', body: CANARY },
    {
      name: 'quarterly',
      body: CANARY,
    },
  ),
  base: ex('base', 20, PROBER, 'GET', T, 200, [{ id: 'tpl_a1', name: 'mine', body: 'own' }]),
  probe: ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {}),
  after: ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, copyBody),
  direct: ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' }),
  anonRead: ex('anonRead', 60, null, 'GET', `${T}/${SRC}`, 401, { error: 'auth' }),
  anonDerive: ex('anonDerive', 70, null, 'POST', `${T}/${SRC}/clone`, 401, { error: 'auth' }, {}),
})
function derived(over: Slots = {}, prior: TenancyCanaryExchange[] = []): TenancyCanaryInput {
  const s = { ...slots(), ...over }
  const all = Object.values(s).filter((x): x is TenancyCanaryExchange => x !== null)
  return {
    mode: 'derived_copy',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: s.setup!,
    attackerBaselineExchange: s.base!,
    probeExchange: s.probe!,
    afterReadExchange: s.after!,
    controlExchanges: [s.direct!],
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all.sort((a, b) => a.seq! - b.seq!),
    priorRunGrants: prior,
  }
}
const share = (id: string, seq: number) =>
  ex(id, seq, OWNER, 'POST', `${T}/${SRC}/share`, 200, { ok: true }, { tenant: PROBER.tenant })

describe('kernel producers: additive typed citations beside the byte-identical reason', () => {
  it('citationOf names an exchange by role (and scope when known), never an empty id', () => {
    assert.deepEqual(citationOf('grant', 'gx-1', 'run_wide'), {
      exchangeIds: ['gx-1'],
      scope: 'run_wide',
      role: 'grant',
    })
    assert.deepEqual(citationOf('entitlement_witness', 'gx-2'), {
      exchangeIds: ['gx-2'],
      role: 'entitlement_witness',
    })
    for (const id of [null, undefined, '']) assert.equal(citationOf('grant', id), undefined)
  })

  it('the grant-free twin confirms with none of the additive fields', () => {
    const v = evaluateTenancyCanary(derived())
    assert.equal(v.confirmed, true, v.reason)
    assert.ok(!('citations' in v) && !('subReason' in v), JSON.stringify(v))
  })

  it('an in-window grant cites its exchange; a run-wide prior grant cites it run_wide', () => {
    const inWindow = evaluateTenancyCanary(derived({ share: share('share', 25) }))
    assert.equal(inWindow.confirmed, false)
    assert.equal(inWindow.rejectedBy, GRANT)
    assert.equal(inWindow.reason, `${GRANT}: grant share`)
    assert.deepEqual(inWindow.citations, {
      exchangeIds: ['share'],
      scope: 'in_window',
      role: 'grant',
    })
    const runWide = evaluateTenancyCanary(derived({}, [share('grant-9', 2)]))
    assert.equal(runWide.confirmed, false)
    assert.equal(runWide.reason, `${GRANT}: run-wide grant grant-9`)
    assert.deepEqual(runWide.citations, {
      exchangeIds: ['grant-9'],
      scope: 'run_wide',
      role: 'grant',
    })
  })

  it('a secondary-FK small-integer proof reject carries subReason small_int_fk', () => {
    const owner = (id: string, seq: number, method: string, path: string, body: unknown) =>
      ex(id, seq, OWNER, method, path, method === 'POST' ? 201 : 200, body)
    const setup = owner('setup', 1, 'POST', '/api/projects', { id: 42 })
    const probe = ex(
      'probe',
      3,
      PROBER,
      'POST',
      '/api/tasks',
      201,
      { id: 7 },
      {
        project_id: 42,
        title: MUTATION,
      },
    )
    const input = (before: TenancyCanaryExchange): TenancyCanaryInput => ({
      mode: 'secondary_fk_write',
      victimCanary: '42',
      mutationCanary: MUTATION,
      secondaryFkField: 'project_id',
      hostMintLedger: [
        {
          canary: '42',
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_baseline_id',
          mintedInExchangeId: 'setup',
        },
        {
          canary: MUTATION,
          ownerPersona: PROBER.persona,
          ownerTenant: PROBER.tenant,
          purpose: 'attacker_mutation',
        },
      ],
      victimSetupExchange: setup,
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: owner('after', 4, 'GET', '/api/projects/42/tasks', [{ id: 7 }]),
      anonExchanges: [],
      controlExchanges: [],
      transcript: [],
      priorRunGrants: [],
    })
    const anonBefore = ex('before', 2, null, 'GET', '/api/projects/42/tasks', 200, [])
    const v = evaluateTenancyCanary(input(anonBefore))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'baseline_id_invalid')
    assert.equal(v.reason, 'baseline_id_invalid: small-int FK id requires victim readback binding')
    assert.equal(v.subReason, 'small_int_fk')
    assert.equal(v.citations, undefined)
  })
})

describe('transport: the rejected round result relays the typed fields', () => {
  it('tenancyVerdictResult carries citations / subReason; a confirmed result carries none', () => {
    const rejected = evaluateTenancyCanary(derived({ share: share('share', 25) }))
    const r = tenancyVerdictResult(rejected, `${T}/${SRC}/clone`, [])
    assert.equal(r.confirmed, false)
    assert.equal(r.hint, `${GRANT}: grant share`)
    assert.deepEqual(r.citations, rejected.citations)
    const ok = tenancyVerdictResult(evaluateTenancyCanary(derived()), `${T}/${SRC}/clone`, [])
    assert.equal(ok.confirmed, true)
    assert.ok(!('citations' in ok) && !('subReason' in ok))
  })
})

const recorded = (
  id: string,
  seq: number,
  persona: string,
  method = 'GET',
  roleTag?: string,
): RecordedProveExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  path: `/api/docs/${seq}`,
  pathAndQuery: `/api/docs/${seq}`,
  query: {},
  rawRequestUrl: `/api/docs/${seq}`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: persona,
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: `fp-${persona}`,
  roleTag,
  usedHandles: [],
})

describe('host consumers read only the typed fields (prose alone is inert)', () => {
  const runWide = { exchangeIds: ['gx-seat#4'], scope: 'run_wide', role: 'grant' } as const

  it('run-wide / in-window grant citations resolve by scope and role; uncited reasons cite nothing', () => {
    assert.deepEqual(runWideGrantIdsOf(runWide), ['gx-seat'])
    assert.deepEqual(citedIdsOf(runWide, 'entitlement_witness'), [])
    const inWindow = { exchangeIds: ['gx-share'], scope: 'in_window', role: 'grant' } as const
    assert.deepEqual(runWideGrantIdsOf(inWindow), [])
    assert.deepEqual(citedIdsOf(inWindow, 'grant'), ['gx-share'])
    assert.deepEqual(citedIdsOf(undefined, 'grant'), [])
  })

  it('the rejection detail names typed grant hops; a run-wide reason with no citation stays generic', () => {
    const probe = recorded('gx-probe', 2, 'member_a', 'GET', 'probe')
    const detail = (result: RejectedRoundResult) =>
      proveRejectionDetailOf({
        result,
        exchanges: [recorded('gx-share', 1, 'owner_b', 'POST'), probe],
        guardAnchors: { kind: 'unavailable', reason: 'no_repo' },
        evidence: { kind: 'unbound', reason: 'no_fact_log' },
      })
    const hint = `${GRANT}: run-wide grant gx-seat`
    const typed = detail({ reasonCode: GRANT, hint, citations: runWide })
    assert.ok(
      typed.some(l => l.includes('grant scope: run-wide grant gx-seat')),
      typed.join('\n'),
    )
    const prose = detail({ reasonCode: GRANT, hint: `${hint}; share/grant gx-share` })
    assert.ok(!prose.some(l => l.includes('grant scope:') || l.startsWith('grant hop: #1')))
    const inRound = detail({
      reasonCode: GRANT,
      citations: { exchangeIds: ['gx-share#1'], role: 'grant' },
    })
    assert.ok(
      inRound.some(l => l.startsWith('grant hop: #1 owner_b POST')),
      inRound.join('\n'),
    )
  })

  it('an entitlement witness citation resolves only under its own role', () => {
    const witness = { exchangeIds: ['gx-wit'], role: 'entitlement_witness' } as const
    assert.deepEqual(citedIdsOf(witness, 'entitlement_witness'), ['gx-wit'])
    assert.deepEqual(
      citedIdsOf({ exchangeIds: ['gx-wit'], role: 'grant' }, 'entitlement_witness'),
      [],
    )
  })

  it('RBAC notes read the intervening citation and the window-mutation marker', () => {
    const probe = recorded('gx-probe', 3, 'member_a', 'PATCH', 'probe')
    const ctl = recorded('priv', 1, 'owner', 'POST', 'privilegedControl')
    const code = 'intervening_role_mutation'
    const named = { citations: { exchangeIds: ['zz9'], role: 'intervening' } } as const
    assert.equal(interveningExchangeNote(code, named, [probe], probe), ' intervening_exchange=zz9')
    assert.match(
      interveningExchangeNote(code, { windowMutation: true }, [probe], probe),
      /^ rewitness_denial_window: /,
    )
    assert.equal(interveningExchangeNote(code, {}, [probe], probe), '')
    const viaControl = kernelSubReasonNote(
      code,
      { citations: { exchangeIds: ['priv#1'], role: 'intervening' } },
      [ctl],
    )
    assert.match(viaControl, /interveningExchangeId=priv#1 \(the privilegedControl itself\)/)
    assert.match(kernelSubReasonNote(code, {}, []), /interveningExchangeId=unnamed/)
  })
})
