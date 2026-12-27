/**
 * @kernel QA-4C9322568-FLUSH1-DUP-QUERY-KEYS (R3-05): every kernel credit-side control binds the probe's single decoded
 * query reading through the one `DecodedParamPlane` (`sameQueryReading` / `sameBodyReading`), as `tenancy-canary.ts`
 * `findDeniedControl` does. `sameConcreteTarget` alone is VETO polarity on the query (WHATWG last-wins alias), so a
 * control sent as `?k=other&k=probe` used to credit a denial a first-wins server served for `k=other`. Rows:
 *   - `tenancy-handle-squat` `deniedControl` (n20), `tenancy-secondary-fk` anon control (n21),
 *     `intra-tenant-rbac-premises` `validateDynamicSiblingDenial`;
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
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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
    confirms(judgeRecordedTenancy(secondaryFk(TASKS_Q)))
  })
  it('FP: an anon 401 sent `?workspace=ws_x&workspace=ws_b` never credits', () => {
    rejects(
      judgeRecordedTenancy(secondaryFk('/api/tasks?workspace=ws_x&workspace=ws_b')),
      'missing_same_operation_anon_control',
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
      'src/server/kernel/authz/wire-rbac-core.ts',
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
    confirms(judgeRecordedTenancy(tp))
    rejects(judgeRecordedTenancy(fp), 'readback_operation_mismatch')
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
      judgeRecordedTenancy(
        secondaryFkGqlPinInput({ requestBody: REVIEW2_PIN.secondaryFkGqlPin.cleanTwinAnonBody }),
      ),
    )
    // P0 c60-8b0e09c90d: the sealed decoder refuses the repeated-key anon body, so it may carry the mutation canary.
    rejects(judgeRecordedTenancy(secondaryFkGqlPinInput()), 'mutation_canary_provenance_tainted')
    const caseColliding = REVIEW2_PIN.secondaryFkGqlPin.cleanTwinAnonBody.replace(
      '{"query":',
      '{"Query":"mutation AdminOnly { purgeTenant }","query":',
    )
    rejects(
      judgeRecordedTenancy(secondaryFkGqlPinInput({ requestBody: caseColliding })),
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
      judgeRecordedTenancy(
        secondaryFkGqlPinInput({
          requestBody: formDup,
          contentType: 'application/x-www-form-urlencoded',
        }),
      ),
      'missing_same_operation_anon_control',
    )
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
    confirms(judgeRecordedTenancy(secondaryFkGqlProbePinInput({ probeBody: cleanProbe })))
    // P0 c60-8b0e09c90d: a repeated-key probe body never attests the victim FK it submitted.
    rejects(judgeRecordedTenancy(secondaryFkGqlProbePinInput()), 'probe_victim_fk_not_submitted')
    const caseProbe = cleanProbe.replace(
      '"variables":{"team_id":',
      '"variables":{"Team_id":"team_b_11aa22bb","team_id":',
    )
    rejects(
      judgeRecordedTenancy(secondaryFkGqlProbePinInput({ probeBody: caseProbe })),
      'missing_same_operation_anon_control',
    )
  })

  it('tenancy-secondary-fk before/after REST readback: distinct JSON bodies reject readback_operation_mismatch', () => {
    const cleanProbe = REVIEW3_PIN.secondaryFkGqlProbePin.cleanTwinProbeBody
    rejects(
      judgeRecordedTenancy(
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
      judgeRecordedTenancy(mkFormSfk(`mode=public&team_id=${base.victimCanary}&title=benign`)),
    )
    rejects(
      judgeRecordedTenancy(
        mkFormSfk(`mode=admin&mode=public&team_id=${base.victimCanary}&title=benign`),
      ),
      'missing_same_operation_anon_control',
    )
    rejects(
      judgeRecordedTenancy(
        mkFormSfk(`Mode=admin&mode=public&team_id=${base.victimCanary}&title=benign`),
      ),
      'missing_same_operation_anon_control',
    )
    rejects(
      judgeRecordedTenancy(mkFormSfk(`team.id=other&team_id=${base.victimCanary}&title=benign`)),
      'missing_same_operation_anon_control',
    )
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
    confirms(judgeRecordedTenancy(secondaryFkMultipartPinInput({ probeBody: cleanMp })))
    rejects(
      judgeRecordedTenancy(secondaryFkMultipartPinInput()),
      'missing_same_operation_anon_control',
    )
    const caseMp = cleanMp.replace(
      '"variables":{"team_id":',
      '"variables":{"Team_id":"team_b_11aa22bb","team_id":',
    )
    rejects(
      judgeRecordedTenancy(secondaryFkMultipartPinInput({ probeBody: caseMp })),
      'missing_same_operation_anon_control',
    )
  })

  it('tenancy-secondary-fk non-REST path mismatch, media-type mismatch, and form nested-JSON dup key reject', () => {
    const cleanProbe = REVIEW3_PIN.secondaryFkGqlProbePin.cleanTwinProbeBody
    const cleanAnon = REVIEW3_PIN.exchanges.find(e => e.id === 'anon')!.requestBody!
    // Non-REST path mismatch: /workspaces/202/graphql anon 401 never credits /workspaces/101/graphql probe.
    confirms(
      judgeRecordedTenancy(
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
      judgeRecordedTenancy(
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
      judgeRecordedTenancy(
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
    confirms(judgeRecordedTenancy(mkFormNested('{"mode":"public"}')))
    rejects(
      judgeRecordedTenancy(mkFormNested('{"mode":"admin","mode":"public"}')),
      'missing_same_operation_anon_control',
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
