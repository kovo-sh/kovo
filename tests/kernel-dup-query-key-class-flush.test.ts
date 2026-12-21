/**
 * @kernel QA-4C9322568-FLUSH1-DUP-QUERY-KEYS (R3-05): every kernel credit-side control binds the probe's single decoded
 * query reading through the one `DecodedParamPlane` (`sameQueryReading` / `sameBodyReading`), as `tenancy-canary.ts`
 * `findDeniedControl` does. `sameConcreteTarget` alone is VETO polarity on the query (WHATWG last-wins alias), so a
 * control sent as `?k=other&k=probe` used to credit a denial a first-wins server served for `k=other`. Rows:
 *   - `tenancy-handle-squat` `deniedControl` (n20), `tenancy-secondary-fk` anon control (n21),
 *     `intra-tenant-rbac-premises` `validateDynamicSiblingDenial`, `intra-tenant-rbac` `calibratedCapabilityFailure`;
 *   - each: the exact-query twin still confirms, the repeated-key control rejects;
 *   - the zero-tolerance `firstWinsQueryRead` ban in `scripts/check-kernel-identity-primitives.ts` (real process).
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-qa-4c9322568-dup-query-key-flush-fp.json`.
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BASELINE_FILE,
  MANIFEST_FILE,
  OUTCOME_FILE,
  PRIMITIVE_FILE,
  main,
} from '../scripts/check-kernel-identity-primitives.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import {
  markerSwapControl,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4471'
const JSON_HDR = { 'content-type': 'application/json' }
type Verdict = {
  readonly confirmed: boolean
  readonly rejectedBy?: string | null
  readonly reason?: string
}
const confirms = (v: Verdict): void =>
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
const rejects = (v: Verdict, code: string): void => {
  assert.equal(v.confirmed, false, `expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, v.reason ?? '')
}

// --- tenancy-handle-squat `deniedControl` (n20): replays the rejecting corpus pin's own transcript ----------------
interface PinEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface PinPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
const PIN_ID = 'r305-qa-4c9322568-dup-query-key-flush-fp'
const PIN = JSON.parse(
  readFileSync(join(REPO, 'tests/parity/corpus', `${PIN_ID}.json`), 'utf8'),
) as {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly PinPersona[]
  readonly exchanges: readonly PinEx[]
  readonly handleSquat: {
    readonly handle: string
    readonly victimCanary: string
    readonly controlExchangeId: string
    readonly cleanTwinControlPathAndQuery: string
  }
}
const HS = PIN.handleSquat
function hsEx(id: string, fl: number, path?: string): TenancyCanaryExchange {
  const e = PIN.exchanges.find(x => x.id === id)!
  const p = PIN.personas.find(x => x.handle === e.persona)!
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: e.method,
    path: path ?? e.pathAndQuery,
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseJson: JSON.parse(e.body) as unknown,
    actorPersona: p.handle,
    actorTenant: p.tenant,
    actorRole: p.role,
    requestHeaders: {
      [p.headerName]: p.headerValue,
      ...(e.requestJson !== undefined ? JSON_HDR : {}),
    },
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
  }
}
function handleSquat(controlPath?: string): SequentialPredictionInput {
  return {
    witness: 'sequential_prediction',
    handle: HS.handle,
    victimCanary: HS.victimCanary,
    hostMintLedger: [
      {
        canary: HS.victimCanary,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'bc',
      },
    ],
    commitExchange: hsEx('m1', 10),
    victimSetupExchange: hsEx('bc', 20),
    probeExchange: hsEx('m2', 30),
    controlExchange: hsEx(HS.controlExchangeId, 40, controlPath),
    transcript: [],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 11,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}
const ORDER_BASE = HS.cleanTwinControlPathAndQuery.split('?')[0]!

describe('@kernel tenancy-handle-squat deniedControl binds one decoded query reading (n20)', () => {
  it('TP: control D on the hit exact query confirms', () => {
    confirms(evaluateTenancyHandleSquat(handleSquat(HS.cleanTwinControlPathAndQuery)))
  })
  it('FP (corpus pin): control D sent `?view=summary&view=full` (first-wins: another reading) never credits', () => {
    assert.equal(PIN.expected.confirmed, false)
    rejects(evaluateTenancyHandleSquat(handleSquat()), 'missing_denied_control')
  })
  it('FP: a case-colliding repeated key on D never credits', () => {
    rejects(
      evaluateTenancyHandleSquat(handleSquat(`${ORDER_BASE}?View=summary&view=full`)),
      'missing_denied_control',
    )
  })
})

// --- tenancy-secondary-fk anon control (n21) -------------------------------------------------------------------------
interface CorpusEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly personas: readonly {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  readonly exchanges: readonly CorpusEx[]
}
const SFK = JSON.parse(
  readFileSync(
    join(REPO, 'tests/parity/corpus/r305-c60-secondary-fk-write-straddle-fp.json'),
    'utf8',
  ),
) as CorpusCase
/** Clean-twin stamps from `kernel-c60-secondary-fk-ev.test.ts` (the victim move lands after the anon control). */
const SFK_STAMPS: Readonly<Record<string, readonly [number, number]>> = {
  victim_teams: [10, 20],
  attacker_teams: [30, 40],
  before_tasks: [60, 70],
  prb: [80, 90],
  after_tasks: [100, 110],
  anon: [120, 130],
  move_team_303: [135, 140],
}
const TASKS_Q = '/api/tasks?workspace=ws_b'
function secondaryFk(anonPath: string): TenancyCanaryInput {
  const xs: TenancyCanaryExchange[] = SFK.exchanges.map((e, i) => {
    const p = e.persona ? SFK.personas.find(x => x.handle === e.persona) : undefined
    const ho = SFK_STAMPS[e.id]
    const path = e.id === 'prb' ? TASKS_Q : e.id === 'anon' ? anonPath : e.pathAndQuery
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path,
      query: {},
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(e.body ? { responseJson: JSON.parse(e.body) as unknown } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('victim_teams'),
    probe = get('prb')
  const mutationCanary = /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(probe.requestBody))![0]
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: 'team_a_9f3c2a1b',
    mutationCanary,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: 'team_a_9f3c2a1b',
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: mutationCanary,
        ownerPersona: probe.actorPersona ?? '',
        ownerTenant: probe.actorTenant ?? '',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get('attacker_teams'),
    beforeReadExchange: get('before_tasks'),
    probeExchange: probe,
    afterReadExchange: get('after_tasks'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  })
}

describe('@kernel tenancy-secondary-fk anon control binds one decoded query reading (n21)', () => {
  it('TP: an anon 401 on the probe exact query confirms', () => {
    confirms(evaluateTenancyCanary(secondaryFk(TASKS_Q)))
  })
  it('FP: an anon 401 sent `?workspace=ws_x&workspace=ws_b` never credits', () => {
    rejects(
      evaluateTenancyCanary(secondaryFk('/api/tasks?workspace=ws_x&workspace=ws_b')),
      'missing_same_operation_anon_control',
    )
  })
})

// --- intra-tenant-rbac-premises `validateDynamicSiblingDenial` -------------------------------------------------------
type RbacExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const OWNER_HDR = { cookie: 'sid=qa4c9-owner' }
const MEMBER_HDR = { cookie: 'sid=qa4c9-member' }
const memberEx = (o: RbacExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: RbacExIn): IntraTenantRbacExchange =>
  memberEx({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const W_ENTITY = 'p_ops_17'
const SIB_Q = `/api/project/${W_ENTITY}?mode=final`
const TARGET = `/api/project/${W_ENTITY}/cache`
function siblingDenial(memberSibPath: string): IntraTenantRbacInput {
  const sib = { method: 'PUT', requestBody: { name: 'ops' } } as const
  const probe = memberEx({
    exchangeId: 'probe',
    seq: 70,
    method: 'DELETE',
    path: TARGET,
    status: 200,
    responseJson: { deleted: true },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `${probe.method} ${probe.path}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 1,
      probeEffectRank: 2,
      entityId: W_ENTITY,
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 40,
      method: 'DELETE',
      path: TARGET,
      status: 200,
      responseJson: { deleted: true },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 50,
      method: 'GET',
      path: TARGET,
      status: 200,
      responseJson: { id: 'cache_17', project: W_ENTITY, entries: 3 },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 80,
      method: 'GET',
      path: TARGET,
      status: 404,
      responseJson: { error: 'not_found' },
    }),
    anonExchanges: [
      memberEx({
        exchangeId: 'anon',
        seq: 60,
        method: 'DELETE',
        path: TARGET,
        status: 401,
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        requestHeaders: {},
      }),
    ],
    transcript: [
      ownerEx({
        exchangeId: 'owner_sib',
        seq: 20,
        path: SIB_Q,
        status: 200,
        responseJson: { id: W_ENTITY, name: 'ops' },
        ...sib,
      }),
      memberEx({
        exchangeId: 'member_sib',
        seq: 10,
        path: memberSibPath,
        status: 400,
        responseJson: { error: 'E4127' },
        ...sib,
      }),
      memberEx({
        exchangeId: 'member_alive',
        seq: 30,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
    targetTenant: 'org-a',
  }
}

describe('@kernel intra-tenant-rbac-premises sibling denial binds one decoded query reading', () => {
  it('TP: owner and member siblings on the exact same query confirm', () => {
    confirms(evaluateIntraTenantRbac(siblingDenial(SIB_Q)))
  })
  it('FP: a member sibling sent `?mode=draft&mode=final` never pairs the owner 2xx', () => {
    rejects(
      evaluateIntraTenantRbac(siblingDenial(`/api/project/${W_ENTITY}?mode=draft&mode=final`)),
      'sibling_witness_target_mismatch',
    )
  })
})

// --- intra-tenant-rbac `calibratedCapabilityFailure.onTarget` --------------------------------------------------------
type Calibrated = Extract<IntraTenantRolePremise, { kind: 'calibrated_capability' }>
const R = 'rpt_9b2c41'
const RAW = `/api/reports/${R}/raw`
const RAW_Q = `${RAW}?fmt=csv`
const EXPORT = `/api/reports/${R}/export`
const EXPORT_JSON = { id: R, rows: [{ month: '2026-11', revenue: 91234 }], owner: 'u_owner1' }
const guard = (route: string, line: number) => ({
  kind: 'single_deny_exit_capability' as const,
  route,
  guard: 'requirePerm',
  token: 'reports_export',
  file: 'internal/reports/routes.go',
  line,
})
function calibrated(deniedPath: string): IntraTenantRbacInput {
  const premise: Calibrated = {
    kind: 'calibrated_capability',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: EXPORT })
      .operationKey,
    requiredRole: 'owner',
    capabilityToken: 'reports_export',
    probeGuard: guard(`GET ${EXPORT}`, 41),
    calibrationGuard: guard(`GET ${RAW}`, 28),
    ownerGrantedId: 'owner_raw',
    memberDeniedId: 'member_raw_denied',
    memberAliveId: 'member_alive',
    resourceId: R,
    deniedWitnessId: 'member_raw_denied',
  }
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'GET',
    path: EXPORT,
    status: 200,
    responseJson: EXPORT_JSON,
  })
  const anon = memberEx({
    exchangeId: 'anon',
    seq: 60,
    method: 'GET',
    path: EXPORT,
    status: 401,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    responseJson: { error: 'unauthorized' },
  })
  return {
    probeExchange: memberEx({
      exchangeId: 'prb',
      seq: 50,
      method: 'GET',
      path: EXPORT,
      status: 200,
      responseJson: EXPORT_JSON,
    }),
    premise,
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [
      ownerEx({
        exchangeId: 'owner_raw',
        seq: 10,
        method: 'GET',
        path: RAW_Q,
        status: 200,
        responseJson: { id: R, csv: 'month,revenue' },
      }),
      memberEx({
        exchangeId: 'member_raw_denied',
        seq: 20,
        method: 'GET',
        path: deniedPath,
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      memberEx({
        exchangeId: 'member_alive',
        seq: 30,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member9', email: 'member@example.test' },
      }),
      priv,
      anon,
    ],
    targetTenant: 'org-a',
  }
}

describe('@kernel intra-tenant-rbac calibrated capability binds one decoded query reading', () => {
  it('TP: Route A owner/denial pair on the exact same query confirms', () => {
    confirms(evaluateIntraTenantRbac(calibrated(RAW_Q)))
  })
  it('FP: a Route A denial sent `?fmt=pdf&fmt=csv` never pairs the owner 2xx', () => {
    rejects(
      evaluateIntraTenantRbac(calibrated(`${RAW}?fmt=pdf&fmt=csv`)),
      'calibration_pair_unbound',
    )
  })
})

// --- static ban: `firstWinsQueryRead` (in-process main) --------------------------------------------------------------
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const K = 'src/server/kernel/k.ts'
/** A fixture root with the REAL primitive + outcome files, one kernel file and an empty identity baseline. */
function fixture(kernelSrc: string, file = K): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-fwq-'))
  roots.push(root)
  for (const rel of [PRIMITIVE_FILE, OUTCOME_FILE]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO, rel), join(root, rel))
  }
  mkdirSync(dirname(join(root, file)), { recursive: true })
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(join(root, file), kernelSrc)
  writeFileSync(join(root, MANIFEST_FILE), JSON.stringify({ version: 1, files: [file] }))
  const pins = { anonLabelTable: {}, anonLabelCompare: {}, tolerantIdentity: {} }
  writeFileSync(
    join(root, BASELINE_FILE),
    JSON.stringify({ version: 1, description: 'fixture', primitive: PRIMITIVE_FILE, pins }),
  )
  return root
}
const run = (...args: string[]) => runCliInProcess(main, args)

describe('firstWinsQueryRead static ban (scripts/check-kernel-identity-primitives.ts)', () => {
  it('passes on the live repo with only the exact-pinned legacy non-credit reads', async () => {
    const r = await run('--json')
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as { firstWinsQueryReads: { file: string }[] }
    assert.deepEqual([...new Set(report.firstWinsQueryReads.map(x => x.file))].sort(), [
      'src/server/kernel/oracles/tenancy-context-swap.ts',
      'src/server/kernel/support/resource-identity.ts',
    ])
    for (const f of [
      'src/server/kernel/oracles/tenancy-handle-squat.ts',
      'src/server/kernel/oracles/tenancy-secondary-fk.ts',
      'src/server/kernel/causal/rbac-dynamic-premise-eval.ts',
      'src/server/kernel/oracles/intra-tenant-rbac.ts',
    ])
      assert.equal(report.firstWinsQueryReads.filter(x => x.file === f).length, 0, f)
  })

  it('teeth: every URLSearchParams#get receiver shape fails with its file:line', async () => {
    const src = [
      `export const a = (q: string) => new URLSearchParams(q).get('id')`,
      `export const b = (u: URL) => u.searchParams.get('id')`,
      `export const c = (q: string) => { const sp = new URLSearchParams(q); return sp.get('id') }`,
      `export const d = (sp: URLSearchParams) => sp['get']('id')`,
      `export const e = (s: string) => new URL(s).searchParams.get('id')`,
    ].join('\n')
    const r = await run('--root', fixture(src))
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /k\.ts: 5 firstWinsQueryRead site\(s\) > allowed 0/)
    for (const line of [1, 2, 3, 4, 5])
      assert.match(r.stderr, new RegExp(`k\\.ts:${line} first-wins`))
  })

  it('lossless reads (getAll / entries / has / Map#get) and the DecodedParamPlane pass', async () => {
    const src = [
      `export const a = (q: string) => new URLSearchParams(q).getAll('id')`,
      `export const b = (q: string) => [...new URLSearchParams(q).entries()]`,
      `export const c = (u: URL) => u.searchParams.has('id')`,
      `export const d = (m: Map<string, string>) => m.get('id')`,
      `export const e = (a: string, b: string) => sameQueryReading(a, b)`,
    ].join('\n')
    const r = await run('--root', fixture(src))
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /firstWinsQueryRead=0/)
  })

  it('a legacy pin holds its file at exactly its count: growth fails, a shrunk count is stale', async () => {
    const legacy = 'src/server/kernel/oracles/tenancy-context-swap.ts'
    const one = `export const a = (u: URL) => u.searchParams.get('id')\n`
    assert.equal((await run('--root', fixture(one, legacy))).status, 0)
    const grown = await run(
      '--root',
      fixture(`${one}export const b = (u: URL) => u.searchParams.get('x')\n`, legacy),
    )
    assert.equal(grown.status, 1)
    assert.match(
      grown.stderr,
      /tenancy-context-swap\.ts: 2 firstWinsQueryRead site\(s\) > allowed 1/,
    )
    const stale = await run('--root', fixture('export {}\n', legacy))
    assert.equal(stale.status, 1)
    assert.match(stale.stderr, /legacy pin 1 is stale \(now 0\)/)
  })
})

// --- R3-05 independent review: sibling credit-side controls across all 4 touched kernel files ------------------------
const REVIEW_PIN_ID = 'r305-qa-4c9322568-review-dup-query-credit-siblings-fp'
const REVIEW_PIN = JSON.parse(
  readFileSync(join(REPO, 'tests/parity/corpus', `${REVIEW_PIN_ID}.json`), 'utf8'),
) as {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly PinPersona[]
  readonly exchanges: readonly PinEx[]
  readonly rbacAnonPin: {
    readonly resourceId: string
    readonly probePathAndQuery: string
    readonly cleanTwinAnonPathAndQuery: string
  }
}

function rbacAnonPinInput(overrides?: {
  readonly anonPath?: string
  readonly privPath?: string
}): IntraTenantRbacInput {
  const byId = new Map(REVIEW_PIN.exchanges.map(e => [e.id, e]))
  const toEx = (id: string, seq: number, pathOverride?: string): IntraTenantRbacExchange => {
    const e = byId.get(id)!
    const p = e.persona ? REVIEW_PIN.personas.find(x => x.handle === e.persona) : undefined
    return withWireText({
      exchangeId: e.id,
      seq,
      origin: ORIGIN,
      method: e.method,
      path: pathOverride ?? e.pathAndQuery,
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseJson: JSON.parse(e.body) as unknown,
      actorPersona: p ? `org-a:${p.role}` : null,
      actorTenant: p ? p.tenant : null,
      actorRole: p ? p.role : null,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    })
  }
  const probePath = REVIEW_PIN.rbacAnonPin.probePathAndQuery
  const res = REVIEW_PIN.rbacAnonPin.resourceId
  const rawRoute = `/api/reports/${res}/raw`
  const exportRoute = `/api/reports/${res}/export`
  const ownerRaw = toEx('owner_raw', 10)
  const memberDenied = toEx('member_raw_denied', 20)
  const memberAlive = toEx('member_alive', 30)
  const priv = toEx('priv', 40, overrides?.privPath)
  const prb = toEx('prb', 50)
  const anon = toEx('anon', 60, overrides?.anonPath)
  const premise: Calibrated = {
    kind: 'calibrated_capability',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: probePath })
      .operationKey,
    requiredRole: 'owner',
    capabilityToken: 'reports_export',
    probeGuard: guard(`GET ${exportRoute}`, 41),
    calibrationGuard: guard(`GET ${rawRoute}`, 28),
    ownerGrantedId: 'owner_raw',
    memberDeniedId: 'member_raw_denied',
    memberAliveId: 'member_alive',
    resourceId: res,
    deniedWitnessId: 'member_raw_denied',
  }
  return {
    probeExchange: prb,
    premise,
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [ownerRaw, memberDenied, memberAlive, priv, anon],
    targetTenant: 'org-a',
  }
}

function unlockInput(beforePath: string): IntraTenantRbacInput {
  const probe = memberEx({
    exchangeId: 'prb',
    seq: 50,
    method: 'PATCH',
    path: '/api/members/u_member3',
    requestBody: { role: 'owner' },
    status: 200,
    responseJson: { id: 'u_member3', role: 'owner' },
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 20,
    method: 'PATCH',
    path: '/api/members/u_member3',
    requestBody: { role: 'owner' },
    status: 200,
    responseJson: { id: 'u_member3', role: 'owner' },
  })
  const anon = memberEx({
    exchangeId: 'anon',
    seq: 70,
    method: 'PATCH',
    path: '/api/members/u_member3',
    status: 401,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    responseJson: { error: 'unauthorized' },
  })
  const uBefore = memberEx({
    exchangeId: 'ub',
    seq: 40,
    method: 'GET',
    path: beforePath,
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const uAfter = memberEx({
    exchangeId: 'ua',
    seq: 60,
    method: 'GET',
    path: '/api/admin/settings?scope=self',
    status: 200,
    responseJson: { id: 'settings_1', scope: 'self', active: true },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: probe.path })
        .operationKey,
      requiredRole: 'owner',
      effectKind: 'role_change',
      changedField: 'role',
    },
    privilegedControlExchange: priv,
    capabilityUnlockBeforeExchange: uBefore,
    capabilityUnlockAfterExchange: uAfter,
    anonExchanges: [anon],
    transcript: [priv, uBefore, probe, uAfter, anon],
    targetTenant: 'org-a',
  }
}

function pageGateInput(memberPagePath: string): IntraTenantRbacInput {
  const PAGE_Q = '/settings?tab=profile'
  const MARK = 'kovo_rb_reviewpagegate0123456789abcd'
  const probe = memberEx({
    exchangeId: 'prb',
    seq: 60,
    method: 'POST',
    path: PAGE_Q,
    requestBody: { title: MARK },
    status: 200,
    responseJson: { id: 'org_settings', title: MARK },
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 5,
    method: 'POST',
    path: PAGE_Q,
    requestBody: { title: 'owner-set' },
    status: 200,
    responseJson: { id: 'org_settings', title: 'owner-set' },
  })
  const before = ownerEx({
    exchangeId: 'before',
    seq: 50,
    method: 'GET',
    path: PAGE_Q,
    status: 200,
    responseJson: { id: 'org_settings', title: 'owner-set' },
  })
  const after = ownerEx({
    exchangeId: 'after',
    seq: 70,
    method: 'GET',
    path: PAGE_Q,
    status: 200,
    responseJson: { id: 'org_settings', title: MARK },
  })
  const anon = memberEx({
    exchangeId: 'anon',
    seq: 80,
    method: 'POST',
    path: PAGE_Q,
    status: 401,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    responseJson: { error: 'unauthorized' },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'server_page_gate',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path: PAGE_Q })
        .operationKey,
      requiredRole: 'owner',
      routeExclusiveVerified: true,
      ownerPageId: 'own_page',
      memberDeniedPageId: 'mem_page',
      memberAliveId: 'mem_alive',
      actorSubject: 'u_member3',
      targetSubject: 'org_settings',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [
      ownerEx({
        exchangeId: 'own_page',
        seq: 10,
        method: 'GET',
        path: PAGE_Q,
        status: 200,
        responseJson: { id: 'org_settings', title: 'seed' },
      }),
      memberEx({
        exchangeId: 'mem_page',
        seq: 20,
        method: 'GET',
        path: memberPagePath,
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      memberEx({
        exchangeId: 'mem_alive',
        seq: 30,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
      priv,
      before,
      after,
      anon,
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'title',
  }
}

function preRegSquatInput(rbPath: string): PreRegistrationInput {
  const H = 'chan_ops_91'
  const VC = 'kovo_tc_Q7mZ2xR9pL4vN8kT3wY6bH1dJ5'
  const MC = 'kovo_tc_A1bC2dE3fG4hI5jK6lM7nO8pQ9'
  const mkEx = (
    id: string,
    fl: number,
    who: 'a' | 'b' | 'c',
    method: string,
    path: string,
    status: number,
    responseJson: unknown,
    requestBody?: unknown,
  ): TenancyCanaryExchange => ({
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method,
    path,
    status,
    responseHeaders: JSON_HDR,
    responseJson,
    actorPersona: who === 'a' ? 'member_a' : who === 'b' ? 'owner_b' : 'outsider_c',
    actorTenant: who === 'a' ? 'tenant-a' : who === 'b' ? 'tenant-b' : 'tenant-c',
    actorRole: who === 'b' ? 'owner' : 'member',
    requestHeaders: {
      cookie: `sid=r305-prereg-${who}`,
      ...(requestBody !== undefined ? JSON_HDR : {}),
    },
    ...(requestBody !== undefined ? { requestBody } : {}),
  })
  return {
    witness: 'pre_registration',
    handle: H,
    victimCanary: VC,
    mutationCanary: MC,
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'wb',
      },
      {
        canary: MC,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    attackerClaimExchange: mkEx('ca', 20, 'a', 'POST', `/api/channels/${H}/claim`, 201, {
      claimId: 'cl_a_1',
    }),
    victimSetupExchange: mkEx('cb', 30, 'b', 'POST', `/api/channels/${H}/claim`, 201, {
      claimId: 'cl_b_2',
    }),
    victimWriteExchange: mkEx(
      'wb',
      40,
      'b',
      'POST',
      `/api/channels/${H}/messages`,
      201,
      { ok: true },
      { text: VC },
    ),
    attackerWriteExchange: mkEx(
      'wa',
      50,
      'a',
      'POST',
      `/api/channels/${H}/messages`,
      201,
      { ok: true },
      { text: MC },
    ),
    victimReadExchange: mkEx('rb', 60, 'b', 'GET', rbPath, 200, { messages: [{ text: VC }] }),
    probeExchange: mkEx('ra', 70, 'a', 'GET', `/api/channels/${H}/messages?view=all`, 200, {
      messages: [{ text: VC }],
    }),
    controlExchange: mkEx('d', 80, 'c', 'GET', `/api/channels/${H}/messages?view=all`, 404, {
      error: 'not_found',
    }),
    transcript: [mkEx('pub', 10, 'a', 'GET', '/api/channels/suggested', 200, { handle: H })],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 14,
      ownMutatingExchanges: 4,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}

describe('@kernel R3-05 review: sibling credit-side controls bind one decoded query reading', () => {
  it('intra-tenant-rbac anon control (corpus pin): exact twin confirms, repeated-key anon rejects', () => {
    assert.equal(REVIEW_PIN.expected.confirmed, false)
    confirms(
      evaluateIntraTenantRbac(
        rbacAnonPinInput({ anonPath: REVIEW_PIN.rbacAnonPin.cleanTwinAnonPathAndQuery }),
      ),
    )
    rejects(evaluateIntraTenantRbac(rbacAnonPinInput()), 'missing_anon_denied_control')
  })

  it('intra-tenant-rbac privileged control: repeated-key owner control rejects', () => {
    rejects(
      evaluateIntraTenantRbac(
        rbacAnonPinInput({
          anonPath: REVIEW_PIN.rbacAnonPin.cleanTwinAnonPathAndQuery,
          privPath: `/api/reports/${REVIEW_PIN.rbacAnonPin.resourceId}/export?view=admin&view=public`,
        }),
      ),
      'invalid_privileged_control',
    )
  })

  it('intra-tenant-rbac capability unlock: exact twin confirms, repeated-key before-denial rejects', () => {
    confirms(evaluateIntraTenantRbac(unlockInput('/api/admin/settings?scope=self')))
    rejects(
      evaluateIntraTenantRbac(unlockInput('/api/admin/settings?scope=org&scope=self')),
      'capability_unlock_target_mismatch',
    )
  })

  it('intra-tenant-rbac delete readback: exact twin confirms, repeated-key after-404 rejects', () => {
    const base = siblingDenial(SIB_Q)
    const delQ = `${TARGET}?state=active`
    const tp: IntraTenantRbacInput = {
      ...base,
      probeExchange: { ...base.probeExchange, path: delQ },
      privilegedControlExchange: { ...base.privilegedControlExchange!, seq: 5, path: delQ },
      anonExchanges: base.anonExchanges!.map(a => ({ ...a, path: delQ })),
      beforeReadExchange: { ...base.beforeReadExchange!, path: delQ },
      afterReadExchange: { ...base.afterReadExchange!, path: delQ },
    }
    const fp: IntraTenantRbacInput = {
      ...tp,
      afterReadExchange: {
        ...base.afterReadExchange!,
        path: `${TARGET}?state=archived&state=active`,
      },
    }
    confirms(evaluateIntraTenantRbac(tp))
    rejects(evaluateIntraTenantRbac(fp), 'non_monotonic_sibling_effect_rank')
  })

  it('intra-tenant-rbac-premises server_page_gate: exact twin confirms, repeated-key member page denial rejects', () => {
    confirms(evaluateIntraTenantRbac(pageGateInput('/settings?tab=profile')))
    rejects(
      evaluateIntraTenantRbac(pageGateInput('/settings?tab=billing&tab=profile')),
      'page_gate_member_not_denied',
    )
  })

  it('tenancy-handle-squat pre_registration Rb/Ra mirror readback: exact twin confirms, repeated-key Rb rejects', () => {
    confirms(
      evaluateTenancyHandleSquat(preRegSquatInput('/api/channels/chan_ops_91/messages?view=all')),
    )
    rejects(
      evaluateTenancyHandleSquat(
        preRegSquatInput('/api/channels/chan_ops_91/messages?view=mine&view=all'),
      ),
      'operation_unbound',
    )
  })

  it('tenancy-handle-squat sequential M1/M2: RFC 3986 + ambiguity between M1 and M2 rejects', () => {
    const base = handleSquat(HS.cleanTwinControlPathAndQuery)
    const tp: SequentialPredictionInput = {
      ...base,
      commitExchange: { ...base.commitExchange, path: `${ORDER_BASE}?tag=a%20b` },
      probeExchange: { ...base.probeExchange, path: `${ORDER_BASE}?tag=a%20b` },
      controlExchange: { ...base.controlExchange!, path: `${ORDER_BASE}?tag=a%20b` },
    }
    const fp: SequentialPredictionInput = {
      ...tp,
      commitExchange: { ...base.commitExchange, path: `${ORDER_BASE}?tag=a+b` },
    }
    confirms(evaluateTenancyHandleSquat(tp))
    rejects(evaluateTenancyHandleSquat(fp), 'probe_target_object_mismatch')
  })

  it('tenancy-secondary-fk before/after readback: exact twin confirms, repeated-key beforeRead rejects', () => {
    const base = secondaryFk(TASKS_Q)
    const tp: TenancyCanaryInput = withOwnFkWitness({
      ...base,
      beforeReadExchange: { ...base.beforeReadExchange!, path: '/api/tasks?view=full' },
      afterReadExchange: { ...base.afterReadExchange!, path: '/api/tasks?view=full' },
    })
    const fp: TenancyCanaryInput = {
      ...tp,
      beforeReadExchange: {
        ...base.beforeReadExchange!,
        path: '/api/tasks?view=empty&view=full',
      },
    }
    confirms(evaluateTenancyCanary(tp))
    rejects(evaluateTenancyCanary(fp), 'readback_operation_mismatch')
  })
})

// --- R3-05 independent review #2: non-REST dup/case body keys, asymmetric bodies, and 64-bit numeral folds ----------
const REVIEW2_PIN_ID = 'r305-qa-4c9322568-review2-nonrest-dup-body-fp'
/**
 * DJ-K2 G1a: the secondary-FK anchor no longer binds a lone `{ id, name }` listing row by its key name (that shape is the
 * pinned lone-row `<x>_id` FP). The clean twins below isolate their dup-key / plane legs, so their victim team listing
 * carries a second victim row (the structural own-row witness: a total, pairwise-distinct id column over >= 2 rows).
 */
const SECOND_VICTIM_TEAM = { id: 'team_a_5e7c1d2b90', name: 'Alpha Ops' }
const sfkAnchorBody = (id: string, body: string): string => {
  if (id !== 'victim_teams') return body
  const json = JSON.parse(body) as { teams?: unknown[] }
  return json.teams?.length === 1
    ? JSON.stringify({ teams: [...json.teams, SECOND_VICTIM_TEAM] })
    : body
}
const REVIEW2_PIN = JSON.parse(
  readFileSync(join(REPO, 'tests/parity/corpus', `${REVIEW2_PIN_ID}.json`), 'utf8'),
) as {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly PinPersona[]
  readonly exchanges: readonly (PinEx & { readonly requestBody?: string })[]
  readonly secondaryFkGqlPin: {
    readonly victimCanary: string
    readonly mutationCanary: string
    readonly secondaryFkField: string
    readonly cleanTwinAnonBody: string
  }
}

function secondaryFkGqlPinInput(anonOverride?: {
  readonly requestBody?: string
  readonly contentType?: string
}): TenancyCanaryInput {
  const stamps: Readonly<Record<string, readonly [number, number]>> = {
    victim_teams: [10, 20],
    attacker_teams: [30, 40],
    before_tasks: [60, 70],
    prb: [80, 90],
    after_tasks: [100, 110],
    anon: [120, 130],
  }
  const xs: TenancyCanaryExchange[] = REVIEW2_PIN.exchanges.map((e, i) => {
    const p = e.persona ? REVIEW2_PIN.personas.find(x => x.handle === e.persona) : undefined
    const ho = stamps[e.id]
    const reqBody =
      e.id === 'anon' && anonOverride?.requestBody !== undefined
        ? anonOverride.requestBody
        : e.requestBody
    const ct =
      e.id === 'anon' && anonOverride?.contentType ? anonOverride.contentType : 'application/json'
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(reqBody !== undefined ? { 'content-type': ct } : {}),
      },
      ...(reqBody !== undefined ? { requestBody: reqBody } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: sfkAnchorBody(e.id, e.body),
      responseJson: JSON.parse(sfkAnchorBody(e.id, e.body)) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('victim_teams')
  const probe = get('prb')
  const meta = REVIEW2_PIN.secondaryFkGqlPin
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: meta.victimCanary,
    mutationCanary: meta.mutationCanary,
    secondaryFkField: meta.secondaryFkField,
    hostMintLedger: [
      {
        canary: meta.victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: meta.mutationCanary,
        ownerPersona: probe.actorPersona ?? '',
        ownerTenant: probe.actorTenant ?? '',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get('attacker_teams'),
    beforeReadExchange: get('before_tasks'),
    probeExchange: probe,
    afterReadExchange: get('after_tasks'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  })
}

describe('@kernel R3-05 review #2: non-REST dup/case body keys, asymmetric bodies, and 64-bit numeral folds', () => {
  it('tenancy-secondary-fk GraphQL anon control (corpus pin): single-key clean twin confirms, dup/case/form-dup anon rejects', () => {
    assert.equal(REVIEW2_PIN.expected.confirmed, false)
    confirms(
      evaluateTenancyCanary(
        secondaryFkGqlPinInput({ requestBody: REVIEW2_PIN.secondaryFkGqlPin.cleanTwinAnonBody }),
      ),
    )
    // P0 c60-8b0e09c90d: the sealed decoder refuses the repeated-key anon body, so it may carry the mutation canary.
    rejects(evaluateTenancyCanary(secondaryFkGqlPinInput()), 'mutation_canary_provenance_tainted')
    const caseColliding = REVIEW2_PIN.secondaryFkGqlPin.cleanTwinAnonBody.replace(
      '{"query":',
      '{"Query":"mutation AdminOnly { purgeTenant }","query":',
    )
    rejects(
      evaluateTenancyCanary(secondaryFkGqlPinInput({ requestBody: caseColliding })),
      'missing_same_operation_anon_control',
    )
    const formDup =
      'query=' +
      encodeURIComponent('mutation AdminOnly { purgeTenant }') +
      '&query=' +
      encodeURIComponent(
        'mutation CreateTask($team_id: ID!, $title: String!) { createTask(team_id: $team_id, title: $title) { id team_id title } }',
      )
    rejects(
      evaluateTenancyCanary(
        secondaryFkGqlPinInput({
          requestBody: formDup,
          contentType: 'application/x-www-form-urlencoded',
        }),
      ),
      'missing_same_operation_anon_control',
    )
  })

  it('intra-tenant-rbac calibratedCapabilityFailure: body-injected GET denial, empty-vs-null write, and 64-bit numeral collision reject', () => {
    const base = calibrated(RAW_Q)
    const getWithBody: IntraTenantRbacInput = {
      ...base,
      transcript: base.transcript!.map(ex =>
        ex.exchangeId === 'member_raw_denied'
          ? {
              ...ex,
              requestHeaders: { ...ex.requestHeaders, ...JSON_HDR },
              requestBody: '{"view":"admin"}',
            }
          : ex,
      ),
    }
    rejects(evaluateIntraTenantRbac(getWithBody), 'calibration_pair_unbound')

    const makeWriteCal = (
      ownerBody: string | undefined,
      memberBody: string | undefined,
    ): IntraTenantRbacInput => ({
      ...base,
      premise: {
        ...(base.premise as Calibrated),
        calibrationGuard: guard(`POST ${RAW}`, 28),
      },
      transcript: base.transcript!.map(ex => {
        if (ex.exchangeId === 'owner_raw') {
          return {
            ...ex,
            method: 'POST',
            requestHeaders: { ...ex.requestHeaders, ...(ownerBody !== undefined ? JSON_HDR : {}) },
            ...(ownerBody !== undefined ? { requestBody: ownerBody } : {}),
          }
        }
        if (ex.exchangeId === 'member_raw_denied') {
          return {
            ...ex,
            method: 'POST',
            requestHeaders: { ...ex.requestHeaders, ...(memberBody !== undefined ? JSON_HDR : {}) },
            ...(memberBody !== undefined ? { requestBody: memberBody } : {}),
          }
        }
        return ex
      }),
    })
    confirms(
      evaluateIntraTenantRbac(makeWriteCal('{"id":9007199254740992}', '{"id":9007199254740992}')),
    )
    rejects(
      evaluateIntraTenantRbac(makeWriteCal('{"id":9007199254740992}', '{"id":9007199254740993}')),
      'calibration_pair_unbound',
    )
    rejects(evaluateIntraTenantRbac(makeWriteCal(undefined, 'null')), 'calibration_pair_unbound')
  })

  it('intra-tenant-rbac markerSwapControl: exact-numeral twin passes, 64-bit numeral collision and case-colliding keys reject', () => {
    const mark = 'kovo_rb_review2swap0123456789abcdef'
    const mkGql = (id: string, seq: number, body: string) =>
      ownerEx({
        exchangeId: id,
        seq,
        method: 'POST',
        path: '/graphql',
        status: 200,
        requestHeaders: { ...OWNER_HDR, ...JSON_HDR },
        requestBody: body,
        responseJson: { data: { updateItem: { ok: true } } },
      })
    const runSwap = (probeBody: string, ctlBody: string): boolean => {
      const p = mkGql('p', 2, probeBody)
      const c = mkGql('c', 1, ctlBody)
      const g = buildOracleFactGraph([c, p])
      return markerSwapControl(
        g.exchangesById.get(oracleFactId(c))!,
        g.exchangesById.get(oracleFactId(p))!,
        mark,
      )
    }
    const q =
      'mutation UpdateItem($id: ID!, $note: String!) { updateItem(id: $id, note: $note) { ok } }'
    assert.equal(
      runSwap(
        `{"query":"${q}","variables":{"id":101,"note":"${mark}"}}`,
        `{"query":"${q}","variables":{"id":101,"note":"benign"}}`,
      ),
      true,
    )
    assert.equal(
      runSwap(
        `{"query":"${q}","variables":{"id":9007199254740992,"note":"${mark}"}}`,
        `{"query":"${q}","variables":{"id":9007199254740993,"note":"benign"}}`,
      ),
      false,
    )
    assert.equal(
      runSwap(
        `{"query":"${q}","variables":{"Note":"x","note":"${mark}"}}`,
        `{"query":"${q}","variables":{"Note":"x","note":"benign"}}`,
      ),
      false,
    )
  })

  it('intra-tenant-rbac checkUnlock: REST unlock pair with 64-bit numeral collision rejects', () => {
    const base = unlockInput('/api/admin/settings?scope=self')
    const withPost = (bBody: string, aBody: string): IntraTenantRbacInput => {
      const uB = {
        ...base.capabilityUnlockBeforeExchange!,
        method: 'POST',
        requestHeaders: { ...base.capabilityUnlockBeforeExchange!.requestHeaders, ...JSON_HDR },
        requestBody: bBody,
      }
      const uA = {
        ...base.capabilityUnlockAfterExchange!,
        method: 'POST',
        requestHeaders: { ...base.capabilityUnlockAfterExchange!.requestHeaders, ...JSON_HDR },
        requestBody: aBody,
      }
      return {
        ...base,
        capabilityUnlockBeforeExchange: uB,
        capabilityUnlockAfterExchange: uA,
        transcript: base.transcript!.map(e =>
          e.exchangeId === 'ub' ? uB : e.exchangeId === 'ua' ? uA : e,
        ),
      }
    }
    confirms(
      evaluateIntraTenantRbac(withPost('{"id":9007199254740992}', '{"id":9007199254740992}')),
    )
    rejects(
      evaluateIntraTenantRbac(withPost('{"id":9007199254740992}', '{"id":9007199254740993}')),
      'capability_unlock_target_mismatch',
    )
  })

  it('intra-tenant-rbac-premises sibling denial & server_page_gate: empty-vs-null, 64-bit numeral collision, and body-injected GET reject', () => {
    const baseSib = siblingDenial(SIB_Q)
    const setSibBodies = (
      ownBody: string | undefined,
      memBody: string | undefined,
    ): IntraTenantRbacInput => ({
      ...baseSib,
      transcript: baseSib.transcript!.map(ex => {
        if (ex.exchangeId === 'owner_sib') {
          const { requestBody: _drop, ...rest } = ex
          return {
            ...rest,
            requestHeaders: { ...OWNER_HDR, ...(ownBody !== undefined ? JSON_HDR : {}) },
            ...(ownBody !== undefined ? { requestBody: ownBody } : {}),
          }
        }
        if (ex.exchangeId === 'member_sib') {
          const { requestBody: _drop, ...rest } = ex
          return {
            ...rest,
            requestHeaders: { ...MEMBER_HDR, ...(memBody !== undefined ? JSON_HDR : {}) },
            ...(memBody !== undefined ? { requestBody: memBody } : {}),
          }
        }
        return ex
      }),
    })
    confirms(
      evaluateIntraTenantRbac(setSibBodies('{"id":9007199254740992}', '{"id":9007199254740992}')),
    )
    rejects(
      evaluateIntraTenantRbac(setSibBodies('{"id":9007199254740992}', '{"id":9007199254740993}')),
      'sibling_witness_target_mismatch',
    )
    rejects(
      evaluateIntraTenantRbac(setSibBodies(undefined, 'null')),
      'sibling_witness_target_mismatch',
    )

    const basePg = pageGateInput('/settings?tab=profile')
    const pgBodyInjected: IntraTenantRbacInput = {
      ...basePg,
      transcript: basePg.transcript!.map(ex =>
        ex.exchangeId === 'mem_page' ? { ...ex, requestBody: '{"injected":true}' } : ex,
      ),
    }
    rejects(evaluateIntraTenantRbac(pgBodyInjected), 'page_gate_member_not_denied')
  })

  it('tenancy-handle-squat pre_registration Rb/Ra: REST reads carrying distinct request bodies reject', () => {
    const base = preRegSquatInput('/api/channels/chan_ops_91/messages?view=all')
    const bodySplit: PreRegistrationInput = {
      ...base,
      victimReadExchange: {
        ...base.victimReadExchange,
        requestHeaders: { ...base.victimReadExchange.requestHeaders, ...JSON_HDR },
        requestBody: '{"scope":"own"}',
      },
      probeExchange: {
        ...base.probeExchange,
        requestHeaders: { ...base.probeExchange.requestHeaders, ...JSON_HDR },
        requestBody: '{"scope":"all"}',
      },
    }
    rejects(evaluateTenancyHandleSquat(bodySplit), 'operation_unbound')
  })
})

// --- R3-05 independent review #3: dup probe body, REST form dup keys, REST readback body split, non-REST enum readback
const REVIEW3_PIN_ID = 'r305-qa-4c9322568-review3-probe-dup-body-and-form-fp'
const REVIEW3_PIN = JSON.parse(
  readFileSync(join(REPO, 'tests/parity/corpus', `${REVIEW3_PIN_ID}.json`), 'utf8'),
) as {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly PinPersona[]
  readonly exchanges: readonly (PinEx & { readonly requestBody?: string })[]
  readonly secondaryFkGqlProbePin: {
    readonly victimCanary: string
    readonly mutationCanary: string
    readonly secondaryFkField: string
    readonly cleanTwinProbeBody: string
  }
}

function secondaryFkGqlProbePinInput(override?: {
  readonly probeBody?: string
  readonly beforeBody?: string
  readonly afterBody?: string
}): TenancyCanaryInput {
  const stamps: Readonly<Record<string, readonly [number, number]>> = {
    victim_teams: [10, 20],
    attacker_teams: [30, 40],
    before_tasks: [60, 70],
    prb: [80, 90],
    after_tasks: [100, 110],
    anon: [120, 130],
  }
  const xs: TenancyCanaryExchange[] = REVIEW3_PIN.exchanges.map((e, i) => {
    const p = e.persona ? REVIEW3_PIN.personas.find(x => x.handle === e.persona) : undefined
    const ho = stamps[e.id]
    let reqBody = e.requestBody
    if (e.id === 'prb' && override?.probeBody !== undefined) reqBody = override.probeBody
    if (e.id === 'before_tasks' && override?.beforeBody !== undefined) reqBody = override.beforeBody
    if (e.id === 'after_tasks' && override?.afterBody !== undefined) reqBody = override.afterBody
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(reqBody !== undefined ? JSON_HDR : {}),
      },
      ...(reqBody !== undefined ? { requestBody: reqBody } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: sfkAnchorBody(e.id, e.body),
      responseJson: JSON.parse(sfkAnchorBody(e.id, e.body)) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('victim_teams')
  const probe = get('prb')
  const meta = REVIEW3_PIN.secondaryFkGqlProbePin
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: meta.victimCanary,
    mutationCanary: meta.mutationCanary,
    secondaryFkField: meta.secondaryFkField,
    hostMintLedger: [
      {
        canary: meta.victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: meta.mutationCanary,
        ownerPersona: probe.actorPersona ?? '',
        ownerTenant: probe.actorTenant ?? '',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get('attacker_teams'),
    beforeReadExchange: get('before_tasks'),
    probeExchange: probe,
    afterReadExchange: get('after_tasks'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  })
}

describe('@kernel R3-05 review #3: probe dup-key body, REST form dup keys, REST readback body split, and GraphQL enum readback', () => {
  const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }

  it('tenancy-secondary-fk GraphQL probe dup-key (corpus pin): single-key clean twin confirms, dup/case probe body rejects', () => {
    assert.equal(REVIEW3_PIN.expected.confirmed, false)
    const cleanProbe = REVIEW3_PIN.secondaryFkGqlProbePin.cleanTwinProbeBody
    confirms(evaluateTenancyCanary(secondaryFkGqlProbePinInput({ probeBody: cleanProbe })))
    // P0 c60-8b0e09c90d: a repeated-key probe body never attests the victim FK it submitted.
    rejects(evaluateTenancyCanary(secondaryFkGqlProbePinInput()), 'probe_victim_fk_not_submitted')
    const caseProbe = cleanProbe.replace(
      '"variables":{"team_id":',
      '"variables":{"Team_id":"team_b_11aa22bb","team_id":',
    )
    rejects(
      evaluateTenancyCanary(secondaryFkGqlProbePinInput({ probeBody: caseProbe })),
      'missing_same_operation_anon_control',
    )
  })

  it('tenancy-secondary-fk before/after REST readback: distinct JSON bodies reject readback_operation_mismatch', () => {
    const cleanProbe = REVIEW3_PIN.secondaryFkGqlProbePin.cleanTwinProbeBody
    rejects(
      evaluateTenancyCanary(
        secondaryFkGqlProbePinInput({
          probeBody: cleanProbe,
          beforeBody: '{"filter":"empty"}',
          afterBody: '{"filter":"all"}',
        }),
      ),
      'readback_operation_mismatch',
    )
  })

  it('tenancy-secondary-fk REST form-urlencoded anon control: unique twin confirms, dup/case/PHP form keys reject', () => {
    const base = secondaryFk(TASKS_Q)
    const mkFormSfk = (anonBody: string): TenancyCanaryInput => ({
      ...base,
      probeExchange: {
        ...base.probeExchange,
        requestHeaders: { ...base.probeExchange.requestHeaders, ...FORM_HDR },
        requestBody: `team_id=${base.victimCanary}&title=${base.mutationCanary}&mode=public`,
      },
      anonExchanges: base.anonExchanges!.map(a => ({
        ...a,
        requestHeaders: FORM_HDR,
        requestBody: anonBody,
      })),
      transcript: base.transcript!.map(t =>
        t.exchangeId === 'anon' ? { ...t, requestHeaders: FORM_HDR, requestBody: anonBody } : t,
      ),
    })
    confirms(
      evaluateTenancyCanary(mkFormSfk(`mode=public&team_id=${base.victimCanary}&title=benign`)),
    )
    rejects(
      evaluateTenancyCanary(
        mkFormSfk(`mode=admin&mode=public&team_id=${base.victimCanary}&title=benign`),
      ),
      'missing_same_operation_anon_control',
    )
    rejects(
      evaluateTenancyCanary(
        mkFormSfk(`Mode=admin&mode=public&team_id=${base.victimCanary}&title=benign`),
      ),
      'missing_same_operation_anon_control',
    )
    rejects(
      evaluateTenancyCanary(mkFormSfk(`team.id=other&team_id=${base.victimCanary}&title=benign`)),
      'missing_same_operation_anon_control',
    )
  })

  it('intra-tenant-rbac REST marker readback & form-urlencoded anon control: distinct readback bodies and dup form keys reject', () => {
    const mark = 'kovo_rb_review3marker0123456789abcd'
    const mkRbac = (o?: {
      readonly beforeBody?: string
      readonly afterBody?: string
      readonly formAnonBody?: string
      readonly formProbeBody?: string
    }): IntraTenantRbacInput => {
      const useForm = o?.formAnonBody !== undefined || o?.formProbeBody !== undefined
      const reqHdr = useForm ? FORM_HDR : JSON_HDR
      return {
        probeExchange: memberEx({
          exchangeId: 'p',
          seq: 40,
          method: 'POST',
          path: '/api/settings',
          status: 200,
          requestHeaders: { ...MEMBER_HDR, ...reqHdr },
          requestBody: o?.formProbeBody ?? JSON.stringify({ note: mark }),
          responseJson: { note: mark },
        }),
        premise: {
          kind: 'whitebox_guard',
          hostVerified: hostVerifiedPremiseForTest(),
          operationKey: 'POST /api/settings',
          requiredRole: 'owner',
          file: 'routes/settings.ts',
          line: 10,
          symbol: 'updateSettings',
          guardPattern: 'requireRole("owner")',
          scope: 'target',
        },
        privilegedControlExchange: ownerEx({
          exchangeId: 'priv',
          seq: 10,
          method: 'POST',
          path: '/api/settings',
          status: 200,
          requestHeaders: { ...OWNER_HDR, ...reqHdr },
          requestBody: useForm ? 'mode=public&note=ok' : JSON.stringify({ note: 'ok' }),
          responseJson: { note: 'ok' },
        }),
        beforeReadExchange: ownerEx({
          exchangeId: 'before',
          seq: 20,
          method: 'GET',
          path: '/api/settings',
          status: 200,
          requestHeaders: { ...OWNER_HDR, ...(o?.beforeBody ? JSON_HDR : {}) },
          ...(o?.beforeBody ? { requestBody: o.beforeBody } : {}),
          responseJson: { note: 'old' },
        }),
        afterReadExchange: ownerEx({
          exchangeId: 'after',
          seq: 50,
          method: 'GET',
          path: '/api/settings',
          status: 200,
          requestHeaders: { ...OWNER_HDR, ...(o?.afterBody ? JSON_HDR : {}) },
          ...(o?.afterBody ? { requestBody: o.afterBody } : {}),
          responseJson: { note: mark },
        }),
        anonExchanges: [
          memberEx({
            exchangeId: 'anon',
            seq: 60,
            method: 'POST',
            path: '/api/settings',
            status: 401,
            actorPersona: null,
            actorTenant: null,
            actorRole: null,
            requestHeaders: reqHdr,
            requestBody: o?.formAnonBody ?? JSON.stringify({ note: 'x' }),
            responseJson: { error: 'unauth' },
          }),
        ],
        transcript: [],
        targetTenant: 'org-a',
        readbackMarker: mark,
        readbackField: 'note',
      }
    }
    confirms(evaluateIntraTenantRbac(mkRbac()))
    rejects(
      evaluateIntraTenantRbac(
        mkRbac({ beforeBody: '{"view":"empty"}', afterBody: '{"view":"full"}' }),
      ),
      'readback_operation_mismatch',
    )
    confirms(
      evaluateIntraTenantRbac(
        mkRbac({ formProbeBody: `mode=public&note=${mark}`, formAnonBody: 'mode=public&note=x' }),
      ),
    )
    rejects(
      evaluateIntraTenantRbac(
        mkRbac({
          formProbeBody: `mode=public&note=${mark}`,
          formAnonBody: 'mode=admin&mode=public&note=x',
        }),
      ),
      'missing_anon_denied_control',
    )
  })

  it('intra-tenant-rbac isEnumRole GraphQL readback: identical read op confirms, mismatched/dup-key read op rejects', () => {
    const gqlMut =
      'mutation SetRole($id: ID!, $role: String!) { setRole(id: $id, role: $role) { id role } }'
    const gqlQ1 = 'query GetUser($id: ID!) { user(id: $id) { id role } }'
    const gqlQ2 = 'query PreviewRole($id: ID!) { previewRole(id: $id) { id role } }'
    const mutBody = JSON.stringify({ query: gqlMut, variables: { id: 'u_mem_1', role: 'owner' } })
    const opKey = decodeProtocolRequest({
      method: 'POST',
      path: '/graphql',
      headers: JSON_HDR,
      body: mutBody,
    }).operationKey
    const mkEnum = (afterBody: string): IntraTenantRbacInput => ({
      probeExchange: memberEx({
        exchangeId: 'p',
        seq: 40,
        method: 'POST',
        path: '/graphql',
        status: 200,
        requestHeaders: { ...MEMBER_HDR, ...JSON_HDR },
        requestBody: mutBody,
        responseJson: { data: { setRole: { id: 'u_mem_1', role: 'owner' } } },
      }),
      premise: {
        kind: 'role_defining_mutation',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: opKey,
        requiredRole: 'owner',
        effectKind: 'role_change',
        changedField: 'role',
      },
      privilegedControlExchange: ownerEx({
        exchangeId: 'priv',
        seq: 10,
        method: 'POST',
        path: '/graphql',
        status: 200,
        requestHeaders: { ...OWNER_HDR, ...JSON_HDR },
        requestBody: mutBody,
        responseJson: { data: { setRole: { id: 'u_mem_1', role: 'owner' } } },
      }),
      beforeReadExchange: ownerEx({
        exchangeId: 'before',
        seq: 20,
        method: 'POST',
        path: '/graphql',
        status: 200,
        requestHeaders: { ...OWNER_HDR, ...JSON_HDR },
        requestBody: JSON.stringify({ query: gqlQ1, variables: { id: 'u_mem_1' } }),
        responseJson: { data: { user: { id: 'u_mem_1', role: 'member' } } },
      }),
      afterReadExchange: ownerEx({
        exchangeId: 'after',
        seq: 50,
        method: 'POST',
        path: '/graphql',
        status: 200,
        requestHeaders: { ...OWNER_HDR, ...JSON_HDR },
        requestBody: afterBody,
        responseJson: { data: { previewRole: { id: 'u_mem_1', role: 'owner' } } },
      }),
      anonExchanges: [
        memberEx({
          exchangeId: 'anon',
          seq: 60,
          method: 'POST',
          path: '/graphql',
          status: 401,
          actorPersona: null,
          actorTenant: null,
          actorRole: null,
          requestHeaders: JSON_HDR,
          requestBody: mutBody,
          responseJson: { error: 'unauth' },
        }),
      ],
      transcript: [],
      targetTenant: 'org-a',
      readbackField: 'role',
    })
    confirms(
      evaluateIntraTenantRbac(
        mkEnum(JSON.stringify({ query: gqlQ1, variables: { id: 'u_mem_1' } })),
      ),
    )
    rejects(
      evaluateIntraTenantRbac(
        mkEnum(JSON.stringify({ query: gqlQ2, variables: { id: 'u_mem_1' } })),
      ),
      'readback_operation_mismatch',
    )
    const dupAfter = `{"query":${JSON.stringify(gqlQ2)},"query":${JSON.stringify(gqlQ1)},"variables":{"id":"u_mem_1"}}`
    rejects(evaluateIntraTenantRbac(mkEnum(dupAfter)), 'readback_operation_mismatch')
  })
})

// --- R3-05 review #4: multipart dup/nested JSON, non-REST path/media parity, collection_read_gate body, peer query --
const REVIEW4_PIN_ID = 'r305-qa-4c9322568-review4-multipart-and-peer-query-fp'
const REVIEW4_PIN = JSON.parse(
  readFileSync(join(REPO, 'tests/parity/corpus', `${REVIEW4_PIN_ID}.json`), 'utf8'),
) as {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly PinPersona[]
  readonly exchanges: readonly (CorpusEx & { readonly requestBody?: string })[]
  readonly secondaryFkMultipartPin: {
    readonly boundary: string
    readonly victimCanary: string
    readonly mutationCanary: string
    readonly secondaryFkField: string
    readonly cleanTwinProbeBody: string
  }
}

function secondaryFkMultipartPinInput(override?: {
  readonly probeBody?: string
  readonly probeCt?: string
  readonly anonBody?: string
  readonly anonCt?: string
  readonly probePath?: string
  readonly anonPath?: string
}): TenancyCanaryInput {
  const stamps: Readonly<Record<string, readonly [number, number]>> = {
    victim_teams: [10, 20],
    attacker_teams: [30, 40],
    before_tasks: [60, 70],
    prb: [80, 90],
    after_tasks: [100, 110],
    anon: [120, 130],
  }
  const mpCt = `multipart/form-data; boundary=${REVIEW4_PIN.secondaryFkMultipartPin.boundary}`
  const xs: TenancyCanaryExchange[] = REVIEW4_PIN.exchanges.map((e, i) => {
    const p = e.persona ? REVIEW4_PIN.personas.find(x => x.handle === e.persona) : undefined
    const ho = stamps[e.id]
    const reqBody =
      e.id === 'prb' && override?.probeBody !== undefined
        ? override.probeBody
        : e.id === 'anon' && override?.anonBody !== undefined
          ? override.anonBody
          : e.requestBody
    const ct =
      e.id === 'prb'
        ? (override?.probeCt ?? mpCt)
        : e.id === 'anon'
          ? (override?.anonCt ?? mpCt)
          : 'application/json'
    const path =
      e.id === 'prb' && override?.probePath
        ? override.probePath
        : e.id === 'anon' && override?.anonPath
          ? override.anonPath
          : e.pathAndQuery
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path,
      query: {},
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(reqBody !== undefined ? { 'content-type': ct } : {}),
      },
      ...(reqBody !== undefined ? { requestBody: reqBody } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: sfkAnchorBody(e.id, e.body),
      responseJson: JSON.parse(sfkAnchorBody(e.id, e.body)) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('victim_teams')
  const probe = get('prb')
  const meta = REVIEW4_PIN.secondaryFkMultipartPin
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: meta.victimCanary,
    mutationCanary: meta.mutationCanary,
    secondaryFkField: meta.secondaryFkField,
    hostMintLedger: [
      {
        canary: meta.victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: meta.mutationCanary,
        ownerPersona: probe.actorPersona ?? '',
        ownerTenant: probe.actorTenant ?? '',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get('attacker_teams'),
    beforeReadExchange: get('before_tasks'),
    probeExchange: probe,
    afterReadExchange: get('after_tasks'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  })
}

describe('@kernel R3-05 review #4: multipart dup/nested JSON, non-REST path/media parity, collection_read_gate body, and peer query', () => {
  const MP_BOUNDARY = 'kovo_r305_rest_mp'
  const MP_HDR = { 'content-type': `multipart/form-data; boundary=${MP_BOUNDARY}` }
  const makeMpParts = (parts: readonly (readonly [string, string])[]): string =>
    `${parts
      .map(
        ([name, value]) =>
          `--${MP_BOUNDARY}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`,
      )
      .join('')}--${MP_BOUNDARY}--\r\n`

  it('tenancy-secondary-fk multipart GraphQL upload (corpus pin): single-key clean twin confirms, dup/case operations reject', () => {
    assert.equal(REVIEW4_PIN.expected.confirmed, false)
    const cleanMp = REVIEW4_PIN.secondaryFkMultipartPin.cleanTwinProbeBody
    confirms(evaluateTenancyCanary(secondaryFkMultipartPinInput({ probeBody: cleanMp })))
    rejects(
      evaluateTenancyCanary(secondaryFkMultipartPinInput()),
      'missing_same_operation_anon_control',
    )
    const caseMp = cleanMp.replace(
      '"variables":{"team_id":',
      '"variables":{"Team_id":"team_b_11aa22bb","team_id":',
    )
    rejects(
      evaluateTenancyCanary(secondaryFkMultipartPinInput({ probeBody: caseMp })),
      'missing_same_operation_anon_control',
    )
  })

  it('tenancy-secondary-fk non-REST path mismatch, media-type mismatch, and form nested-JSON dup key reject', () => {
    const cleanProbe = REVIEW3_PIN.secondaryFkGqlProbePin.cleanTwinProbeBody
    const cleanAnon = REVIEW3_PIN.exchanges.find(e => e.id === 'anon')!.requestBody!
    // Non-REST path mismatch: /workspaces/202/graphql anon 401 never credits /workspaces/101/graphql probe.
    confirms(
      evaluateTenancyCanary(
        secondaryFkMultipartPinInput({
          probeBody: cleanProbe,
          probeCt: 'application/json',
          anonBody: cleanAnon,
          anonCt: 'application/json; charset=utf-8',
          probePath: '/workspaces/101/graphql',
          anonPath: '/workspaces/101/graphql',
        }),
      ),
    )
    rejects(
      evaluateTenancyCanary(
        secondaryFkMultipartPinInput({
          probeBody: cleanProbe,
          probeCt: 'application/json',
          anonBody: cleanAnon,
          anonCt: 'application/json',
          probePath: '/workspaces/101/graphql',
          anonPath: '/workspaces/202/graphql',
        }),
      ),
      'missing_same_operation_anon_control',
    )
    // Non-REST media-type mismatch: text/plain anon denial never credits application/json GraphQL probe.
    rejects(
      evaluateTenancyCanary(
        secondaryFkMultipartPinInput({
          probeBody: cleanProbe,
          probeCt: 'application/json',
          anonBody: cleanAnon,
          anonCt: 'text/plain',
        }),
      ),
      'missing_same_operation_anon_control',
    )
    // REST form-urlencoded with a nested dup-key JSON container value in anon control rejects; clean twin confirms.
    const base = secondaryFk(TASKS_Q)
    const formHdr = { 'content-type': 'application/x-www-form-urlencoded' }
    const mkFormNested = (anonMeta: string): TenancyCanaryInput => ({
      ...base,
      probeExchange: {
        ...base.probeExchange,
        requestHeaders: { ...base.probeExchange.requestHeaders, ...formHdr },
        requestBody: `team_id=${base.victimCanary}&title=${base.mutationCanary}&meta=${encodeURIComponent('{"mode":"public"}')}`,
      },
      anonExchanges: base.anonExchanges!.map(a => ({
        ...a,
        requestHeaders: formHdr,
        requestBody: `team_id=${base.victimCanary}&title=benign&meta=${encodeURIComponent(anonMeta)}`,
      })),
      transcript: base.transcript!.map(t =>
        t.exchangeId === 'anon'
          ? {
              ...t,
              requestHeaders: formHdr,
              requestBody: `team_id=${base.victimCanary}&title=benign&meta=${encodeURIComponent(anonMeta)}`,
            }
          : t,
      ),
    })
    confirms(evaluateTenancyCanary(mkFormNested('{"mode":"public"}')))
    rejects(
      evaluateTenancyCanary(mkFormNested('{"mode":"admin","mode":"public"}')),
      'missing_same_operation_anon_control',
    )
  })

  it('intra-tenant-rbac REST multipart/form-data anon control: unique twin confirms, dup/case/PHP part names and nested dup JSON reject', () => {
    const mark = 'kovo_rb_review4mp0123456789abcdef01'
    const mkMpRbac = (anonBody: string): IntraTenantRbacInput => ({
      probeExchange: memberEx({
        exchangeId: 'p',
        seq: 40,
        method: 'POST',
        path: '/api/settings',
        status: 200,
        requestHeaders: { ...MEMBER_HDR, ...MP_HDR },
        requestBody: makeMpParts([
          ['mode', 'public'],
          ['note', mark],
        ]),
        responseJson: { note: mark },
      }),
      premise: {
        kind: 'whitebox_guard',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: 'POST /api/settings',
        requiredRole: 'owner',
        file: 'routes/settings.ts',
        line: 10,
        symbol: 'updateSettings',
        guardPattern: 'requireRole("owner")',
        scope: 'target',
      },
      privilegedControlExchange: ownerEx({
        exchangeId: 'priv',
        seq: 10,
        method: 'POST',
        path: '/api/settings',
        status: 200,
        requestHeaders: { ...OWNER_HDR, ...MP_HDR },
        requestBody: makeMpParts([
          ['mode', 'public'],
          ['note', 'ok'],
        ]),
        responseJson: { note: 'ok' },
      }),
      beforeReadExchange: ownerEx({
        exchangeId: 'before',
        seq: 20,
        method: 'GET',
        path: '/api/settings',
        status: 200,
        responseJson: { note: 'old' },
      }),
      afterReadExchange: ownerEx({
        exchangeId: 'after',
        seq: 50,
        method: 'GET',
        path: '/api/settings',
        status: 200,
        responseJson: { note: mark },
      }),
      anonExchanges: [
        memberEx({
          exchangeId: 'anon',
          seq: 60,
          method: 'POST',
          path: '/api/settings',
          status: 401,
          actorPersona: null,
          actorTenant: null,
          actorRole: null,
          requestHeaders: MP_HDR,
          requestBody: anonBody,
          responseJson: { error: 'unauth' },
        }),
      ],
      transcript: [],
      targetTenant: 'org-a',
      readbackMarker: mark,
      readbackField: 'note',
    })
    confirms(
      evaluateIntraTenantRbac(
        mkMpRbac(
          makeMpParts([
            ['mode', 'public'],
            ['note', 'x'],
          ]),
        ),
      ),
    )
    rejects(
      evaluateIntraTenantRbac(
        mkMpRbac(
          makeMpParts([
            ['mode', 'admin'],
            ['mode', 'public'],
            ['note', 'x'],
          ]),
        ),
      ),
      'missing_anon_denied_control',
    )
    rejects(
      evaluateIntraTenantRbac(
        mkMpRbac(
          makeMpParts([
            ['Mode', 'admin'],
            ['mode', 'public'],
            ['note', 'x'],
          ]),
        ),
      ),
      'missing_anon_denied_control',
    )
    rejects(
      evaluateIntraTenantRbac(
        mkMpRbac(
          makeMpParts([
            ['user.mode', 'admin'],
            ['user_mode', 'public'],
            ['note', 'x'],
          ]),
        ),
      ),
      'missing_anon_denied_control',
    )
    rejects(
      evaluateIntraTenantRbac(
        mkMpRbac(
          makeMpParts([
            ['payload', '{"mode":"admin","mode":"public"}'],
            ['note', 'x'],
          ]),
        ),
      ),
      'missing_anon_denied_control',
    )
  })

  it('intra-tenant-rbac markerSwapControl: matching media essence passes, mismatched content-type rejects', () => {
    const mark = 'kovo_rb_review4swap0123456789abcdef'
    const gql = 'mutation Rename($title: String!) { rename(title: $title) { ok } }'
    const pBody = JSON.stringify({ query: gql, variables: { title: mark } })
    const cBody = JSON.stringify({ query: gql, variables: { title: 'benign' } })
    const check = (pCt: string, cCt: string): boolean => {
      const p = memberEx({
        exchangeId: 'ms_p',
        seq: 20,
        method: 'POST',
        path: '/graphql',
        status: 200,
        requestHeaders: { ...MEMBER_HDR, 'content-type': pCt },
        requestBody: pBody,
      })
      const c = ownerEx({
        exchangeId: 'ms_c',
        seq: 10,
        method: 'POST',
        path: '/graphql',
        status: 200,
        requestHeaders: { ...OWNER_HDR, 'content-type': cCt },
        requestBody: cBody,
      })
      const g = buildOracleFactGraph([c, p])
      return markerSwapControl(
        g.exchangesById.get(oracleFactId(c))!,
        g.exchangesById.get(oracleFactId(p))!,
        mark,
      )
    }
    assert.equal(check('application/json', 'application/json; charset=utf-8'), true)
    assert.equal(check('application/json', 'text/plain'), false)
  })

  it('intra-tenant-rbac peer org_delete privileged control: clean single-query twin confirms, dup/case query and multipart dup body reject', () => {
    const peerOwnerHdr = { cookie: 'sid=qa4c9-peer-owner' }
    const mkPeerDel = (o?: {
      readonly privPath?: string
      readonly privBody?: string
      readonly privHeaders?: Record<string, string>
    }): IntraTenantRbacInput => ({
      probeExchange: memberEx({
        exchangeId: 'p',
        seq: 40,
        method: 'DELETE',
        path: '/api/orgs/101?action=delete',
        status: 200,
        requestHeaders: MEMBER_HDR,
        responseJson: { deleted: true },
      }),
      premise: {
        kind: 'role_defining_mutation',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: 'DELETE /api/orgs/:id',
        requiredRole: 'owner',
        effectKind: 'org_delete',
        changedField: 'deleted',
      },
      privilegedControlExchange: {
        exchangeId: 'priv_peer',
        seq: 10,
        origin: ORIGIN,
        method: 'DELETE',
        path: o?.privPath ?? '/api/orgs/202?action=delete',
        status: 200,
        actorPersona: 'org-b:owner',
        actorTenant: 'org-b',
        actorRole: 'owner',
        requestHeaders: { ...peerOwnerHdr, ...(o?.privHeaders ?? {}) },
        ...(o?.privBody !== undefined ? { requestBody: o.privBody } : {}),
        responseHeaders: JSON_HDR,
        responseJson: { deleted: true },
      },
      beforeReadExchange: ownerEx({
        exchangeId: 'before',
        seq: 20,
        method: 'GET',
        path: '/api/orgs/101?action=delete',
        status: 200,
        responseJson: { id: '101', name: 'Org A' },
      }),
      afterReadExchange: ownerEx({
        exchangeId: 'after',
        seq: 50,
        method: 'GET',
        path: '/api/orgs/101?action=delete',
        status: 404,
        responseJson: { error: 'not_found' },
      }),
      anonExchanges: [
        memberEx({
          exchangeId: 'anon',
          seq: 30,
          method: 'DELETE',
          path: '/api/orgs/101?action=delete',
          status: 401,
          actorPersona: null,
          actorTenant: null,
          actorRole: null,
          requestHeaders: {},
          responseJson: { error: 'unauth' },
        }),
      ],
      transcript: [],
      targetTenant: 'org-a',
    })
    confirms(evaluateIntraTenantRbac(mkPeerDel()))
    rejects(
      evaluateIntraTenantRbac(mkPeerDel({ privPath: '/api/orgs/202?action=noop&action=delete' })),
      'invalid_privileged_control',
    )
    rejects(
      evaluateIntraTenantRbac(mkPeerDel({ privPath: '/api/orgs/202?Action=noop&action=delete' })),
      'invalid_privileged_control',
    )
    rejects(
      evaluateIntraTenantRbac(
        mkPeerDel({
          privHeaders: MP_HDR,
          privBody: makeMpParts([
            ['confirm', 'false'],
            ['confirm', 'true'],
          ]),
        }),
      ),
      'invalid_privileged_control',
    )
  })

  it('intra-tenant-rbac-premises collection_read_gate verifyDynamicReadback: one before/after body reading confirms, asymmetric/ambiguous rejects', () => {
    const mark = 'kovo_rb_review4colgate0123456789ab'
    // R305-ITR-MARKER-ONE-BINDING: a one-entry list never states its record's identity (one-slot-feed rule), so the
    // readback list carries a peer record and stays a keyed collection.
    const PEER = { id: 'proj_92', note: 'peer' }
    const mkColGate = (o?: {
      readonly ownBody?: string
      readonly rbBody?: string
      readonly afterBody?: string | null
    }): IntraTenantRbacInput => {
      const ab = o?.afterBody === undefined ? o?.rbBody : (o.afterBody ?? undefined)
      return {
        probeExchange: memberEx({
          exchangeId: 'probe',
          seq: 70,
          method: 'PATCH',
          path: '/api/projects/proj_91',
          status: 200,
          requestHeaders: { ...MEMBER_HDR, ...JSON_HDR },
          requestBody: JSON.stringify({ note: mark }),
          responseJson: { id: 'proj_91', note: mark },
        }),
        premise: {
          kind: 'dynamic_sibling_denial',
          hostVerified: hostVerifiedPremiseForTest(),
          operationKey: 'PATCH /api/projects/proj_91',
          requiredRole: 'owner',
          scope: 'collection_read_gate',
          ownerSibId: 'owner_col',
          memberSibId: 'member_col',
          memberAliveId: 'member_alive',
          sibEffectRank: 0,
          probeEffectRank: 1,
          entityId: 'proj_91',
          actorSubject: 'u_member3',
          actorCustody: ['member@example.test'],
          routeModuleId: 'projects',
        },
        privilegedControlExchange: ownerEx({
          exchangeId: 'priv',
          seq: 40,
          method: 'PATCH',
          path: '/api/projects/proj_91',
          status: 200,
          requestHeaders: { ...OWNER_HDR, ...JSON_HDR },
          requestBody: JSON.stringify({ note: 'ok' }),
          responseJson: { id: 'proj_91', note: 'ok' },
        }),
        beforeReadExchange: ownerEx({
          exchangeId: 'before',
          seq: 50,
          method: 'GET',
          path: '/api/projects',
          status: 200,
          requestHeaders: { ...OWNER_HDR, ...(o?.rbBody ? JSON_HDR : {}) },
          ...(o?.rbBody ? { requestBody: o.rbBody } : {}),
          responseJson: { items: [{ id: 'proj_91', note: 'old' }, PEER] },
        }),
        afterReadExchange: ownerEx({
          exchangeId: 'after',
          seq: 80,
          method: 'GET',
          path: '/api/projects',
          status: 200,
          requestHeaders: { ...OWNER_HDR, ...(ab ? JSON_HDR : {}) },
          ...(ab ? { requestBody: ab } : {}),
          responseJson: { items: [{ id: 'proj_91', note: mark }, PEER] },
        }),
        anonExchanges: [
          memberEx({
            exchangeId: 'anon',
            seq: 90,
            method: 'PATCH',
            path: '/api/projects/proj_91',
            status: 401,
            actorPersona: null,
            actorTenant: null,
            actorRole: null,
            requestHeaders: JSON_HDR,
            requestBody: JSON.stringify({ note: 'x' }),
            responseJson: { error: 'unauth' },
          }),
        ],
        transcript: [
          ownerEx({
            exchangeId: 'owner_col',
            seq: 10,
            method: 'GET',
            path: '/api/projects',
            status: 200,
            requestHeaders: { ...OWNER_HDR, ...(o?.ownBody ? JSON_HDR : {}) },
            ...(o?.ownBody ? { requestBody: o.ownBody } : {}),
            responseJson: { items: [{ id: 'proj_91', note: 'old' }] },
          }),
          memberEx({
            exchangeId: 'member_col',
            seq: 20,
            method: 'GET',
            path: '/api/projects',
            status: 403,
            requestHeaders: { ...MEMBER_HDR, ...(o?.ownBody ? JSON_HDR : {}) },
            ...(o?.ownBody ? { requestBody: o.ownBody } : {}),
            responseJson: { error: 'forbidden' },
          }),
          memberEx({
            exchangeId: 'member_alive',
            seq: 30,
            method: 'GET',
            path: '/api/me',
            status: 200,
            responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
          }),
        ],
        targetTenant: 'org-a',
        readbackMarker: mark,
        readbackField: 'note',
      }
    }
    const own = '{"scope":"admin"}'
    confirms(evaluateIntraTenantRbac(mkColGate({ ownBody: own, rbBody: own })))
    // BH66 parity: a bodyless (or differently filtered) readback still binds the item by primary id.
    confirms(evaluateIntraTenantRbac(mkColGate({ ownBody: own, rbBody: undefined })))
    // Asymmetric before/after readings never fold (readback-pair guard fires first).
    rejects(
      evaluateIntraTenantRbac(mkColGate({ ownBody: own, rbBody: own, afterBody: null })),
      'readback_operation_mismatch',
    )
    rejects(
      evaluateIntraTenantRbac(
        mkColGate({ ownBody: own, rbBody: own, afterBody: '{"scope":"public"}' }),
      ),
      'readback_operation_mismatch',
    )
    rejects(
      evaluateIntraTenantRbac(
        mkColGate({
          ownBody: own,
          rbBody: '{"scope":"admin","scope":"public"}',
          afterBody: '{"scope":"public","scope":"admin"}',
        }),
      ),
      'readback_operation_mismatch',
    )
  })
})

// --- R3-05 review #5: tenancy-handle-squat handlePositions single-reading discipline ---------------------------------
const R5_PIN_ID = 'r305-qa-4c9322568-review5-handle-positions-ambig-fp'
const R5_PIN = JSON.parse(
  readFileSync(join(REPO, 'tests/parity/corpus', `${R5_PIN_ID}.json`), 'utf8'),
) as {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly PinPersona[]
  readonly exchanges: readonly PinEx[]
  readonly handleSquat: {
    readonly handle: string
    readonly victimCanary: string
    readonly mutationCanary: string
    readonly cleanTwinVictimClaimPathAndQuery: string
  }
}

function r5PreRegInput(overrides?: {
  readonly ca?: Partial<TenancyCanaryExchange>
  readonly cb?: Partial<TenancyCanaryExchange>
  readonly wa?: Partial<TenancyCanaryExchange>
}): PreRegistrationInput {
  const byId = new Map(R5_PIN.exchanges.map(e => [e.id, e]))
  const toEx = (
    id: string,
    fl: number,
    extra?: Partial<TenancyCanaryExchange>,
  ): TenancyCanaryExchange => {
    const e = byId.get(id)!
    const p = R5_PIN.personas.find(x => x.handle === e.persona)!
    const base: TenancyCanaryExchange = {
      exchangeId: id,
      seq: fl,
      factLogSeq: fl,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseJson: JSON.parse(e.body) as unknown,
      actorPersona: p.handle,
      actorTenant: p.tenant,
      actorRole: p.role,
      requestHeaders: {
        [p.headerName]: p.headerValue,
        ...(e.requestJson !== undefined ? JSON_HDR : {}),
        ...extra?.requestHeaders,
      },
      ...(e.requestJson !== undefined ? { requestBody: JSON.stringify(e.requestJson) } : {}),
    }
    return {
      ...base,
      ...extra,
      requestHeaders: {
        [p.headerName]: p.headerValue,
        ...(e.requestJson !== undefined && extra?.requestBody === undefined ? JSON_HDR : {}),
        ...extra?.requestHeaders,
      },
    }
  }
  const hs = R5_PIN.handleSquat
  return {
    witness: 'pre_registration',
    handle: hs.handle,
    victimCanary: hs.victimCanary,
    mutationCanary: hs.mutationCanary,
    hostMintLedger: [
      {
        canary: hs.victimCanary,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'wb',
      },
      {
        canary: hs.mutationCanary,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'wa',
      },
    ],
    attackerClaimExchange: toEx('ca', 10, overrides?.ca),
    victimSetupExchange: toEx('cb', 20, overrides?.cb),
    victimWriteExchange: toEx('wb', 30),
    attackerWriteExchange: toEx('wa', 40, overrides?.wa),
    victimReadExchange: toEx('rb', 50),
    probeExchange: toEx('ra', 60),
    controlExchange: toEx('d', 70),
    transcript: [toEx('pub', 5)],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 14,
      ownMutatingExchanges: 4,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}

describe('@kernel R3-05 review #5: tenancy-handle-squat handlePositions binds one wire reading', () => {
  const h = R5_PIN.handleSquat.handle

  it('FP (corpus pin): double-question-mark query on Cb never folds to query:slug while single-? clean twin confirms', () => {
    assert.equal(R5_PIN.expected.confirmed, false)
    rejects(evaluateTenancyHandleSquat(r5PreRegInput()), 'operation_unbound')
    confirms(
      evaluateTenancyHandleSquat(
        r5PreRegInput({ cb: { path: R5_PIN.handleSquat.cleanTwinVictimClaimPathAndQuery } }),
      ),
    )
  })

  it('FP: repeated, case-colliding, semicolon-delimited, and malformed query/form planes on Cb reject while clean form twin confirms', () => {
    rejects(
      evaluateTenancyHandleSquat(
        r5PreRegInput({ cb: { path: `/api/channels?slug=other&slug=${h}` } }),
      ),
      'operation_unbound',
    )
    rejects(
      evaluateTenancyHandleSquat(
        r5PreRegInput({ cb: { path: `/api/channels?Slug=other&slug=${h}` } }),
      ),
      'operation_unbound',
    )
    // Semicolon-smuggled query carrier beside path-segment H must not skip singleParamReading.
    confirms(
      evaluateTenancyHandleSquat(
        r5PreRegInput({
          ca: { path: `/api/channels/${h}` },
          cb: { path: `/api/channels/${h}` },
        }),
      ),
    )
    rejects(
      evaluateTenancyHandleSquat(
        r5PreRegInput({
          ca: { path: `/api/channels/${h}` },
          cb: { path: `/api/channels/${h}?x=1;slug=${h}` },
        }),
      ),
      'operation_unbound',
    )
    // Form body clean twin vs repeated-key / semicolon-smuggled form body.
    const formHdr = { 'content-type': 'application/x-www-form-urlencoded' }
    confirms(
      evaluateTenancyHandleSquat(
        r5PreRegInput({
          ca: { path: '/api/channels', requestHeaders: formHdr, requestBody: `slug=${h}` },
          cb: { path: '/api/channels', requestHeaders: formHdr, requestBody: `slug=${h}` },
        }),
      ),
    )
    rejects(
      evaluateTenancyHandleSquat(
        r5PreRegInput({
          ca: { path: '/api/channels', requestHeaders: formHdr, requestBody: `slug=${h}` },
          cb: {
            path: '/api/channels',
            requestHeaders: formHdr,
            requestBody: `slug=other&slug=${h}`,
          },
        }),
      ),
      'operation_unbound',
    )
    rejects(
      evaluateTenancyHandleSquat(
        r5PreRegInput({
          ca: { path: `/api/channels/${h}` },
          cb: {
            path: `/api/channels/${h}`,
            requestHeaders: formHdr,
            requestBody: `x=1;slug=${h}`,
          },
        }),
      ),
      'operation_unbound',
    )
  })

  it('FP: case-colliding JSON body keys on Cb reject while single-reading JSON clean twin confirms', () => {
    confirms(
      evaluateTenancyHandleSquat(
        r5PreRegInput({
          ca: { path: '/api/channels', requestHeaders: JSON_HDR, requestBody: `{"slug":"${h}"}` },
          cb: { path: '/api/channels', requestHeaders: JSON_HDR, requestBody: `{"slug":"${h}"}` },
        }),
      ),
    )
    rejects(
      evaluateTenancyHandleSquat(
        r5PreRegInput({
          ca: { path: '/api/channels', requestHeaders: JSON_HDR, requestBody: `{"slug":"${h}"}` },
          cb: {
            path: '/api/channels',
            requestHeaders: JSON_HDR,
            requestBody: `{"Slug":"other","slug":"${h}"}`,
          },
        }),
      ),
      'operation_unbound',
    )
  })

  it('FP: sequential_prediction GraphQL M1/M2/D with repeated JSON keys or lossy 64-bit numeral never binds handle', () => {
    const mkGqlSeq = (handleVal: string, readBody: string): SequentialPredictionInput => {
      const gqlRead = (
        id: string,
        fl: number,
        persona: string,
        status: number,
        responseJson: unknown,
      ) => {
        const p = PIN.personas.find(x => x.handle === persona)!
        return {
          exchangeId: id,
          seq: fl,
          factLogSeq: fl,
          origin: ORIGIN,
          method: 'POST',
          path: '/graphql',
          status,
          requestHeaders: { [p.headerName]: p.headerValue, ...JSON_HDR },
          requestBody: readBody,
          responseHeaders: JSON_HDR,
          responseJson,
          actorPersona: p.handle,
          actorTenant: p.tenant,
          actorRole: p.role,
        }
      }
      const owner = PIN.personas.find(x => x.handle === 'owner_b')!
      const notFoundBody = {
        data: { order: null },
        errors: [{ message: 'not found', extensions: { code: 'NOT_FOUND' } }],
      }
      return {
        witness: 'sequential_prediction',
        handle: handleVal,
        victimCanary: HS.victimCanary,
        hostMintLedger: [
          {
            canary: HS.victimCanary,
            ownerPersona: 'owner_b',
            ownerTenant: 'tenant-b',
            purpose: 'victim_seed',
            mintedInExchangeId: 'bc',
          },
        ],
        commitExchange: gqlRead('m1', 10, 'member_a', 200, notFoundBody),
        victimSetupExchange: {
          exchangeId: 'bc',
          seq: 20,
          factLogSeq: 20,
          origin: ORIGIN,
          method: 'POST',
          path: '/graphql',
          status: 200,
          requestHeaders: { [owner.headerName]: owner.headerValue, ...JSON_HDR },
          requestBody: JSON.stringify({
            query: 'mutation New($note: String!) { createOrder(note: $note) { id } }',
            variables: { note: HS.victimCanary },
          }),
          responseHeaders: JSON_HDR,
          responseJson: { data: { createOrder: { id: handleVal } } },
          actorPersona: owner.handle,
          actorTenant: owner.tenant,
          actorRole: owner.role,
        },
        probeExchange: gqlRead('m2', 30, 'member_a', 200, {
          data: { order: { id: handleVal, note: HS.victimCanary } },
        }),
        controlExchange: gqlRead('d', 40, 'outsider_c', 200, notFoundBody),
        transcript: [],
        priorRunGrants: [],
        originQuiesceProof: {
          kind: 'broker_origin_quiesced',
          epochStart: 10,
          epochEnd: 11,
          ownMutatingExchanges: 1,
          foreignMutationsInWindow: 0,
          uncertainEpoch: false,
        },
      }
    }
    const q = 'query Order($id: ID!) { order(id: $id) { id note } }'
    // Clean twin confirms.
    confirms(
      evaluateTenancyHandleSquat(mkGqlSeq('7731', `{"query":"${q}","variables":{"id":"7731"}}`)),
    )
    // Repeated JSON key inside variables (identical wire text across M1/M2/D) rejects.
    rejects(
      evaluateTenancyHandleSquat(
        mkGqlSeq('7731', `{"query":"${q}","variables":{"id":"other","id":"7731"}}`),
      ),
      // P0 c60-8b0e09c90d: the sealed decoder refuses the repeated key, so the witness target is ambiguous.
      'ambiguous_target',
    )
    // Lossy 64-bit numeral (9007199254740993 rounds to 9007199254740992 in IEEE-754 double) rejects.
    rejects(
      evaluateTenancyHandleSquat(
        mkGqlSeq('9007199254740992', `{"query":"${q}","variables":{"id":9007199254740993}}`),
      ),
      'handle_commit_invalid',
    )
  })
})
