/**
 * `secondary_fk_write` is judged only on an explicit caller binding (no host body-scan planner):
 *   - the mode without a binding, a bound exchange id absent from the transcript, or a victim FK with no host custody
 *     fails closed before any kernel call;
 *   - a bound poisoned `before` readback reaches the untouched kernel (its real verdict, never `missing_before_readback`);
 *   - the witness binding uses the replay's own arms, switching to the victim readback pair only on observed echoes.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { WitnessReplayRound } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { witnessSecondaryFkBinding } from '../src/server/verify/compiler/trace-witness-secondary-fk-binding.ts'
import {
  evaluateLiveTenancyOrRbac,
  type HostCanaryMintRecord,
  type SecondaryFkBinding,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'http://127.0.0.1:49123'
const TEAM_A = 'c74a0d4e-55cd-4a0a-a92e-cd25179bb229'
const TEAM_B = 'd85b1e5f-66de-4b1b-ba3f-de3628acc330'
const MUT = 'kovo_tc_9f8e7d6c5b4a39281726354453627180'
const TENANT: Readonly<Record<string, string>> = { org_a_owner: 'org-a', org_b_owner: 'org-b' }

const PERSONAS = new Map<string, ResolvedPersona>(
  Object.entries(TENANT).map(([handle, tenantRef]) => [
    handle,
    {
      id: `persona-${handle}`,
      handle,
      roleLabel: `owner (${tenantRef})`,
      privilege: 'owner',
      tenantRef,
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      headerName: null,
      secret: `tok-${handle}`,
      canaryMarkers: [],
    } as unknown as ResolvedPersona,
  ]),
)

const ex = (
  id: string,
  ts: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestJson?: unknown,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery: path,
  ...(persona ? { persona } : {}),
  status,
  responseJson,
  timestampMs: ts,
  ...(requestJson !== undefined
    ? { requestHeaders: { 'content-type': 'application/json' }, requestJson }
    : {}),
})

const prior = { id: 'tsk_old_0001', organization_id: 'org-b', team_id: TEAM_A, title: 'earlier' }
const injected = { id: 'tsk_new_0002', organization_id: 'org-b', team_id: TEAM_A, title: MUT }
const READBACK = `/tasks?team_id=${TEAM_A}`

function transcript(beforeRows: unknown[] = []): RecordedRequestExchange[] {
  return [
    ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 200, [{ id: TEAM_A, name: 'Team A' }]),
    ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 200, [{ id: TEAM_B, name: 'Team B' }]),
    ex('b_before', 300, 'org_b_owner', 'GET', READBACK, 200, beforeRows),
    ex('b_probe', 400, 'org_b_owner', 'POST', '/tasks', 201, injected, {
      task: { title: MUT, team_id: TEAM_A },
    }),
    ex('b_after', 500, 'org_b_owner', 'GET', READBACK, 200, [...beforeRows, injected]),
    ex(
      'anon',
      600,
      null,
      'POST',
      '/tasks',
      401,
      { error: 'unauthenticated' },
      {
        task: { title: 'anon', team_id: TEAM_A },
      },
    ),
  ]
}

const MUT_MINT: HostCanaryMintRecord = {
  canary: MUT,
  ownerPersona: 'org_b_owner',
  ownerTenant: 'org-b',
  purpose: 'attacker_mutation',
}
const ARMS: SecondaryFkBinding = {
  secondaryFkField: 'team_id',
  victimFkId: TEAM_A,
  victimSetupExchangeId: 'v_teams',
  attackerBaselineExchangeId: 'b_teams',
  beforeReadExchangeId: 'b_before',
  afterReadExchangeId: 'b_after',
}

const evaluate = (
  rows: RecordedRequestExchange[],
  binding: SecondaryFkBinding | undefined,
  ledger: readonly HostCanaryMintRecord[] = [MUT_MINT],
) =>
  evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode: 'secondary_fk_write',
    recordedExchanges: rows,
    personas: PERSONAS,
    hostMintLedger: ledger,
    terminalExchangeId: 'b_probe',
    ...(binding ? { secondaryFkBinding: binding } : {}),
  })

test('explicit binding confirms; the same transcript with no binding fails closed (never inferred)', () => {
  const bound = evaluate(transcript(), ARMS)
  assert.equal(bound.confirmed, true, `${bound.rejectedBy}: ${bound.reason}`)
  assert.equal(bound.evidence.mode, 'secondary_fk_write')
  const unbound = evaluate(transcript(), undefined)
  assert.equal(unbound.confirmed, false)
  assert.equal(unbound.rejectedBy, 'missing_secondary_fk_binding')
  assert.equal(unbound.evidence.mode, 'secondary_fk_write')
})

test('a bound exchange id absent from the host transcript fails closed', () => {
  for (const key of [
    'victimSetupExchangeId',
    'attackerBaselineExchangeId',
    'beforeReadExchangeId',
    'afterReadExchangeId',
  ] as const) {
    const out = evaluate(transcript(), { ...ARMS, [key]: 'hx_never_recorded' })
    assert.equal(out.confirmed, false, key)
    assert.equal(out.rejectedBy, 'secondary_fk_binding_exchange_missing', key)
    assert.match(out.reason, /hx_never_recorded/, key)
  }
})

test('a victim FK with no host custody (no foreign-tenant mint, non-2xx setup read) fails closed', () => {
  const rows = transcript()
  rows[0] = { ...rows[0]!, status: 500, responseJson: { error: 'internal' } }
  const out = evaluate(rows, ARMS)
  assert.equal(out.confirmed, false)
  assert.equal(out.rejectedBy, 'secondary_fk_victim_unattested')
  // Bound to the attacker's own read, the harvested victim mint and the kernel's anchor checks still reject.
  assert.equal(
    evaluate(transcript(), { ...ARMS, victimSetupExchangeId: 'b_teams' }).confirmed,
    false,
  )
})

test('a bound poisoned before readback reaches the kernel instead of missing_before_readback', () => {
  const out = evaluate(transcript([prior]), ARMS)
  assert.equal(out.confirmed, false)
  assert.equal(out.rejectedBy, 'baseline_object_in_attacker_collection')
})

function round(attAfter: string, vicAfter: string | null): WitnessReplayRound {
  const log = new HostFactLog()
  const rec = (exchangeId: string, actor: string, body: string) =>
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/tasks',
      status: 200,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor,
    })
  rec('w_setup', 'org_a_owner', JSON.stringify([{ id: TEAM_A }]))
  rec('w_rb_after', 'org_b_owner', attAfter)
  if (vicAfter !== null) rec('w_vrb_after', 'org_a_owner', vicAfter)
  return {
    round: 0,
    factLog: log,
    mintLedger: [],
    victimCanary: TEAM_A,
    mutationCanary: MUT,
    secondaryFkField: 'team_id',
    arms: {
      victim_setup: 'w_setup',
      attacker_baseline_read: 'w_base',
      readback_before: 'w_rb_before',
      readback_after: 'w_rb_after',
      ...(vicAfter !== null
        ? { victim_readback_before: 'w_vrb_before', victim_readback_after: 'w_vrb_after' }
        : {}),
    },
    hops: [],
    capabilities: [],
    reboundEntityIds: 0,
  }
}

test('witness binding: own readback arms by default; victim pair only when it alone echoes the mutation', () => {
  const both = JSON.stringify([{ title: MUT, team_id: TEAM_A }])
  const own = witnessSecondaryFkBinding(round(both, both))!
  assert.deepEqual(own, {
    secondaryFkField: 'team_id',
    victimFkId: TEAM_A,
    victimSetupExchangeId: 'w_setup',
    attackerBaselineExchangeId: 'w_base',
    beforeReadExchangeId: 'w_rb_before',
    afterReadExchangeId: 'w_rb_after',
  })
  const vic = witnessSecondaryFkBinding(round('[]', both))!
  assert.equal(vic.beforeReadExchangeId, 'w_vrb_before')
  assert.equal(vic.afterReadExchangeId, 'w_vrb_after')
  // Neither pair echoes: the executed own pair still reaches the kernel (its real verdict, never a masked gap).
  assert.equal(witnessSecondaryFkBinding(round('[]', '[]'))!.afterReadExchangeId, 'w_rb_after')
  const { secondaryFkField: _f, ...nonFk } = round(both, null)
  assert.equal(witnessSecondaryFkBinding(nonFk), undefined, 'a non-Mode-3 round has no binding')
})
