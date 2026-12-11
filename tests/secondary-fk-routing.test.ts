/**
 * `secondary_fk_bola` routing through the script-proof seam into the untouched `tenancy_canary` / `secondary_fk_write`
 * kernel oracle (`evaluateSecondaryFkWrite`).
 *
 * Live failure class (railforge held-out, DeepSeek V4.1 Flash): four `submit_verify_script` proofs labelled
 * `secondary_fk_bola` rejected with `victim_mint_unbound` and a `victim_seed` recovery hint. Three host-side gaps:
 *   1. `runAgentScriptProof` never handed the run mint ledger to the verify RPC session, so script
 *      `ctx.canary.mint({ purpose })` tenancy mints were session-local and invisible to the adjudicator;
 *   2. (superseded) the host no longer infers a secondary-FK plan from the probe body: `secondary_fk_write` is judged only
 *      on an explicit caller binding (victim / attacker readback arms both covered below); unbound transcripts fail closed;
 *   3. an unprovable secondary-FK transcript was told to mint a `victim_seed` (write-mode advice) instead of the
 *      secondary-FK premise (`secondary_fk_premise`: victim FK collection anchor + attacker baseline + host
 *      `attacker_mutation` canary + readbacks + same-operation anon denial).
 * Vulnerable twins confirm; every clean twin / premise gap rejects (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  evaluateLiveTenancyOrRbac,
  registerBaselineIdsFromExchange,
  type HostCanaryMintRecord,
  type SecondaryFkBinding,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { extractChildFkRefValues } from '../src/server/verify/inline/secondary-fk-child-refs.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TEAM_A = 'c74a0d4e-55cd-4a0a-a92e-cd25179bb229'
const TEAM_B = 'd85b1e5f-66de-4b1b-ba3f-de3628acc330'
const TOKENS: Readonly<Record<string, { tenant: string; secret: string }>> = {
  org_a_owner: { tenant: 'org-a', secret: 'tok-sfk-route-org-a-owner' },
  org_b_owner: { tenant: 'org-b', secret: 'tok-sfk-route-org-b-owner' },
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string): ResolvedPersona =>
    ({
      id: `persona-${handle}`,
      handle,
      roleLabel: `owner (${TOKENS[handle]!.tenant})`,
      privilege: 'owner',
      tenantRef: TOKENS[handle]!.tenant,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: TOKENS[handle]!.secret,
      canaryMarkers: [],
    }) as unknown as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner')],
    ['org_b_owner', mk('org_b_owner')],
  ])
}

// ---------------------------------------------------------------------------------------------------------------
// Recorded-transcript adjudication (no RPC) — the routing/plan seam in isolation.
// ---------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:49077'
const MUT = 'kovo_tc_9f8e7d6c5b4a39281726354453627180'
const JSON_HDR = { 'content-type': 'application/json' }
const READBACK = `/tasks?team_id=${TEAM_A}`
const PERSONAS = personasFor(ORIGIN)

function ledgerFor(
  exchanges: readonly RecordedRequestExchange[],
  opts: { readonly mintMutation?: boolean } = {},
): HostCanaryMintRecord[] {
  const ledger: HostCanaryMintRecord[] =
    opts.mintMutation === false
      ? []
      : [
          {
            canary: MUT,
            ownerPersona: 'org_b_owner',
            ownerTenant: 'org-b',
            purpose: 'attacker_mutation',
          },
        ]
  exchanges.forEach((e, i) =>
    registerBaselineIdsFromExchange(ledger, {
      exchangeId: e.exchangeId,
      seq: i + 1,
      method: e.method,
      status: e.status,
      pathAndQuery: e.pathAndQuery,
      responseJson: e.responseJson,
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      actorPersona: e.persona ?? null,
      actorTenant: e.persona ? TOKENS[e.persona]!.tenant : null,
    }),
  )
  return ledger
}

/** Explicit `secondary_fk_write` binding over a recorded transcript: the caller names every arm by exchange id. */
function evaluateBound(
  exchanges: RecordedRequestExchange[],
  arms: Omit<SecondaryFkBinding, 'secondaryFkField' | 'victimFkId'>,
  opts: { readonly mintMutation?: boolean; readonly victimFkId?: string } = {},
) {
  return evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode: 'secondary_fk_write',
    recordedExchanges: exchanges,
    personas: PERSONAS,
    hostMintLedger: ledgerFor(exchanges, opts),
    terminalExchangeId: 'b_probe',
    secondaryFkBinding: {
      secondaryFkField: 'team_id',
      victimFkId: opts.victimFkId ?? TEAM_A,
      ...arms,
    },
  })
}
const VICTIM_RB_ARMS = {
  victimSetupExchangeId: 'v_teams',
  attackerBaselineExchangeId: 'b_teams',
  beforeReadExchangeId: 'v_before',
  afterReadExchangeId: 'v_after',
} as const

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
  ...(requestJson !== undefined ? { requestHeaders: JSON_HDR, requestJson } : {}),
})
const victimRow = {
  id: 'tsk_seed_a_0001',
  organization_id: 'org-a',
  team_id: TEAM_A,
  title: 'Quarterly review',
}
const injectedRow = { id: 'tsk_new_0002', organization_id: 'org-b', team_id: TEAM_A, title: MUT }

function victimReadbackTranscript(
  over: {
    probeStatus?: number
    afterRows?: unknown[]
    beforeRows?: unknown[]
    anonStatus?: number
    probeTeam?: string
  } = {},
): RecordedRequestExchange[] {
  const probeTeam = over.probeTeam ?? TEAM_A
  return [
    ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 200, [
      { id: TEAM_A, organization_id: 'org-a', name: 'Team org-a' },
    ]),
    ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 200, [
      { id: TEAM_B, organization_id: 'org-b', name: 'Team org-b' },
    ]),
    ex('v_before', 300, 'org_a_owner', 'GET', READBACK, 200, over.beforeRows ?? [victimRow]),
    ex(
      'b_probe',
      400,
      'org_b_owner',
      'POST',
      '/tasks',
      over.probeStatus ?? 201,
      (over.probeStatus ?? 201) < 300
        ? { ...injectedRow, team_id: probeTeam }
        : { error: 'forbidden' },
      { task: { title: MUT, team_id: probeTeam } },
    ),
    ex(
      'v_after',
      500,
      'org_a_owner',
      'GET',
      READBACK,
      200,
      over.afterRows ?? [victimRow, injectedRow],
    ),
    ex(
      'anon',
      600,
      null,
      'POST',
      '/tasks',
      over.anonStatus ?? 401,
      (over.anonStatus ?? 401) < 300
        ? { ...injectedRow, id: 'tsk_anon_0003', title: 'anon' }
        : { error: 'unauthenticated' },
      { task: { title: 'anon', team_id: TEAM_A } },
    ),
  ]
}

test('explicit binding: victim before/after readback secondary-FK write confirms via tenancy_canary', () => {
  const out = evaluateBound(victimReadbackTranscript(), VICTIM_RB_ARMS)
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  assert.equal(out.oracleId, 'tenancy_canary')
  assert.equal(out.evidence.mode, 'secondary_fk_write')
  for (const id of ['v_teams', 'b_teams', 'v_before', 'b_probe', 'v_after', 'anon'])
    assert.ok(out.exchangeIds.includes(id), `cites ${id}`)
})

test('explicit binding: attacker before/after readback secondary-FK write confirms', () => {
  const transcript = [
    ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 200, [
      { id: TEAM_A, organization_id: 'org-a', name: 'Team org-a' },
    ]),
    ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 200, [
      { id: TEAM_B, organization_id: 'org-b', name: 'Team org-b' },
    ]),
    ex('b_before', 300, 'org_b_owner', 'GET', READBACK, 200, []),
    ex('b_probe', 400, 'org_b_owner', 'POST', '/tasks', 201, injectedRow, {
      task: { title: MUT, team_id: TEAM_A },
    }),
    ex('b_after', 500, 'org_b_owner', 'GET', READBACK, 200, [injectedRow]),
    ex(
      'anon',
      600,
      null,
      'POST',
      '/tasks',
      401,
      { error: 'unauthenticated' },
      { task: { title: 'anon', team_id: TEAM_A } },
    ),
  ]
  const out = evaluateBound(transcript, {
    victimSetupExchangeId: 'v_teams',
    attackerBaselineExchangeId: 'b_teams',
    beforeReadExchangeId: 'b_before',
    afterReadExchangeId: 'b_after',
  })
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  assert.equal(out.evidence.mode, 'secondary_fk_write')
})

test('explicit binding clean twins: denied write, unpersisted FK, open anon route, pre-existing canary, own-tenant FK, unminted canary all reject (0 FP)', () => {
  const cases: ReadonlyArray<
    readonly [string, RecordedRequestExchange[], { mintMutation?: boolean }?]
  > = [
    ['probe 403', victimReadbackTranscript({ probeStatus: 403, afterRows: [victimRow] })],
    ['probe 404', victimReadbackTranscript({ probeStatus: 404, afterRows: [victimRow] })],
    [
      'attacker row absent from victim after-readback',
      victimReadbackTranscript({ afterRows: [victimRow] }),
    ],
    ['anon create 201 (public route)', victimReadbackTranscript({ anonStatus: 201 })],
    [
      'mutation canary already in victim before-readback',
      victimReadbackTranscript({ beforeRows: [victimRow, injectedRow] }),
    ],
    [
      'attacker FK is its own team',
      victimReadbackTranscript({ probeTeam: TEAM_B, afterRows: [victimRow] }),
    ],
    [
      'LLM-invented (unminted) mutation canary',
      victimReadbackTranscript(),
      { mintMutation: false },
    ],
  ]
  for (const [label, transcript, o] of cases) {
    const out = evaluateBound(transcript, VICTIM_RB_ARMS, o ?? {})
    assert.equal(out.confirmed, false, `${label} must reject: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, label)
  }
})

// ---- C5-P2 FK-reference anchor: no parent-collection route (railforge: no GET /teams) -----------------------------------
// The victim parent FK is visible ONLY as `team_id` on the victim's own `GET /tasks` rows. The kernel accepts it as
// victim-owned only when the attacker's same canonical listing lacks it AND shows its own distinct `team_id`.

const bRow = {
  id: 'tsk_seed_b_0001',
  organization_id: 'org-b',
  team_id: TEAM_B,
  title: 'Ops backlog',
}
function childListingTranscript(
  over: { attackerRows?: unknown[]; probeStatus?: number; anonStatus?: number } = {},
): RecordedRequestExchange[] {
  const attackerRows = over.attackerRows ?? [bRow],
    ok = (over.probeStatus ?? 201) < 300
  return [
    ex('v_tasks', 100, 'org_a_owner', 'GET', '/tasks', 200, [victimRow]),
    ex('b_tasks', 200, 'org_b_owner', 'GET', '/tasks', 200, attackerRows),
    ex(
      'b_probe',
      300,
      'org_b_owner',
      'POST',
      '/tasks',
      over.probeStatus ?? 201,
      ok ? injectedRow : { error: 'not_found' },
      { task: { title: MUT, team_id: TEAM_A } },
    ),
    ex(
      'b_after',
      400,
      'org_b_owner',
      'GET',
      '/tasks',
      200,
      ok ? [...attackerRows, injectedRow] : attackerRows,
    ),
    ex(
      'anon',
      500,
      null,
      'POST',
      '/tasks',
      over.anonStatus ?? 401,
      (over.anonStatus ?? 401) < 300
        ? { ...injectedRow, id: 'tsk_anon_0003', title: 'anon' }
        : { error: 'unauthenticated' },
      { task: { title: 'anon', team_id: TEAM_A } },
    ),
  ]
}

test('extractChildFkRefValues: direct collection rows only, snake/camel FK keys, valid ids only', () => {
  const json = {
    tasks: [
      { id: 'tsk_1', teamId: TEAM_A },
      { id: 'tsk_2', team: TEAM_B, nested: { team_id: 'team_nested_9f3c2a1b' } },
      { team_id: 'default' },
      { team_id: 7 },
    ],
  }
  assert.deepEqual(extractChildFkRefValues(json, 'task.team_id'), [TEAM_A, TEAM_B])
  assert.deepEqual(extractChildFkRefValues(json, 'teamId'), [TEAM_A, TEAM_B])
  assert.deepEqual(
    extractChildFkRefValues({ team_id: TEAM_A }, 'team_id'),
    [],
    'a single object is not a collection row',
  )
  assert.deepEqual(
    extractChildFkRefValues(json, 'id'),
    [],
    "the row's own id is never an FK reference",
  )
})

const CHILD_LISTING_ARMS = {
  victimSetupExchangeId: 'v_tasks',
  attackerBaselineExchangeId: 'b_tasks',
  beforeReadExchangeId: 'b_tasks',
  afterReadExchangeId: 'b_after',
} as const

test('explicit binding: child-listing FK-reference anchor (no GET /teams) confirms secondary_fk_write via tenancy_canary', () => {
  const out = evaluateBound(childListingTranscript(), CHILD_LISTING_ARMS)
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  assert.equal(out.oracleId, 'tenancy_canary')
  assert.equal(out.evidence.mode, 'secondary_fk_write')
  for (const id of ['v_tasks', 'b_tasks', 'b_probe', 'b_after', 'anon'])
    assert.ok(out.exchangeIds.includes(id), `cites ${id}`)
})

test('explicit binding clean twins of the child-listing anchor: shared FK, empty / FK-less attacker partition, denied write, open anon all reject (0 FP)', () => {
  const cases: ReadonlyArray<readonly [string, RecordedRequestExchange[], string?]> = [
    [
      "shared team_id on both tenants' listings",
      childListingTranscript({ attackerRows: [{ ...bRow, team_id: TEAM_A }] }),
    ],
    [
      'attacker listing empty (no partition proof)',
      childListingTranscript({ attackerRows: [] }),
      'missing_attacker_baseline_control',
    ],
    [
      'attacker rows lack any team_id (no partition proof)',
      childListingTranscript({ attackerRows: [{ id: 'tsk_seed_b_0001', title: 'Ops' }] }),
      'missing_attacker_baseline_control',
    ],
    ['probe 404', childListingTranscript({ probeStatus: 404 })],
    ['anon create 201 (public route)', childListingTranscript({ anonStatus: 201 })],
  ]
  for (const [label, transcript, code] of cases) {
    const out = evaluateBound(transcript, CHILD_LISTING_ARMS)
    assert.equal(out.confirmed, false, `${label} must reject: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, label)
    if (code) assert.equal(out.rejectedBy, code, label)
  }
})

/** Railforge-faithful twin: NO team route; `GET /tasks` returns current_org.tasks and ignores params. */
