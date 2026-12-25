/**
 * The C103 recall regressions in one table: every `(seed, mutation stack)` a recall lane once lost and won back, run
 * over the real `RequestBroker` -> prove host -> untouched kernel on one shared `in_process_only` seam pool (no TCP
 * listener). A `pinned` scenario holds `assertPinnedRecall`: the vuln twin confirms (or holds the exact fail-closed
 * soft-200 write frontier verdict) and the clean twin is rejected. A `left_family` scenario never returns to its
 * reported reject code. In both, the stack must fire on BOTH twins, so no clean rejection is vacuous.
 *
 * The table keeps every reported unit. A unit runs through its class representative: the first table unit with the same
 * stack and the same seed traits the prove host / kernel branch on ({@link seedClass}). Each representative runs once
 * and each seed is baselined once, however many scenarios share it.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import type { BrokerRawCapture } from '../src/server/boundary/transport/broker-exact-wire-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { assessEnvelopeCompleteness } from '../src/server/kernel/evidence-view/wire-completeness.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import {
  createSeamPool,
  type SeamPool,
  settledTcpHandleLeaks,
  tcpHandleCounts,
} from './helpers/quirk-kit/seam-pool.ts'
import { assertNever } from './helpers/quirk-kit/types.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import {
  fuzzRecallKillers,
  mutationApplies,
  parseMutation,
  type RecallFuzzReport,
  summarize,
} from './helpers/tp-scenarios/recall-killer-mutators.ts'
import {
  assertPinnedRecall,
  isFrontierCoVacuousClean,
  isSoft200WriteFrontier,
  SOFT_200_WRITE_FRONTIER_VERDICT,
} from './helpers/tp-scenarios/recall-soft-200-write-frontier.ts'
import { recipeOf, type ScenarioEntry } from './helpers/tp-scenarios/record-cell.ts'

interface RecallScenario {
  readonly name: string
  readonly expect:
    | { readonly kind: 'pinned' }
    | { readonly kind: 'left_family'; readonly rejectCode: string }
  /** Every stack of a pin applies to every seed of it. */
  readonly pins: readonly {
    readonly seeds: readonly string[]
    readonly stacks: readonly string[]
  }[]
}

const CSRF_CARRIER_STACKS = [
  'bearer_plus_csrf_cookie_419',
  'bearer_plus_csrf_cookie_419+custom_auth_header_variant',
  'bearer_plus_csrf_cookie_419+empty_200_selector_denial',
  'bearer_plus_csrf_cookie_419+etag_and_noisy_trace_headers',
  'bearer_plus_csrf_cookie_419+graphql_200_errors_envelope',
  'bearer_plus_csrf_cookie_419+html_ssr_table_wrapper',
  'bearer_plus_csrf_cookie_419+http_204_no_content_write',
  'bearer_plus_csrf_cookie_419+live_session_401_denial',
  'bearer_plus_csrf_cookie_419+masked_sibling_field_disclosure',
  'bearer_plus_csrf_cookie_419+nested_pagination_envelope',
  'bearer_plus_csrf_cookie_419+prefixed_opaque_record_id',
  'bearer_plus_csrf_cookie_419+rate_limit_302_login_denial',
  'bearer_plus_csrf_cookie_419+short_int_and_query_pk',
  'bearer_plus_csrf_cookie_419+snake_camel_field_key_drift',
  'bearer_plus_csrf_cookie_419+top_level_json_array_read',
  'csv_export_body+double_submit_xsrf_header',
  'double_submit_xsrf_header',
  'double_submit_xsrf_header+custom_auth_header_variant',
  'double_submit_xsrf_header+masked_sibling_field_disclosure',
  'double_submit_xsrf_header+multi_hop_nested_parent_path',
  'double_submit_xsrf_header+prefixed_opaque_record_id',
  'double_submit_xsrf_header+snake_camel_field_key_drift',
  'double_submit_xsrf_header+top_level_json_array_read',
  'empty_200_selector_denial+double_submit_xsrf_header',
  'graphql_200_errors_envelope+double_submit_xsrf_header',
  'html_ssr_table_wrapper+double_submit_xsrf_header',
  'http200_error_envelope_with_trace_id+bearer_plus_csrf_cookie_419',
  'http200_error_envelope_with_trace_id+double_submit_xsrf_header',
  'http_204_no_content_write+double_submit_xsrf_header',
  'live_session_401_denial+double_submit_xsrf_header',
  'nested_pagination_envelope+double_submit_xsrf_header',
  'public_sibling_field+double_submit_xsrf_header',
  'short_int_and_query_pk+double_submit_xsrf_header',
  'xml_envelope_body+double_submit_xsrf_header',
]

const SCENARIOS: readonly RecallScenario[] = [
  // An empty `201` naming its object only in `Location` still carries the created id (`owner-canary-binding.ts`).
  {
    name: 'empty-body 201 create acks',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['08144ba0d6c0d439'],
        stacks: [
          'bearer_plus_csrf_cookie_419+http_201_empty_write_ack',
          'compound_tenant_and_parent_prefix+http_201_empty_write_ack',
          'http200_error_envelope_with_trace_id+http_201_empty_write_ack',
          'http_201_empty_write_ack',
          'http_201_empty_write_ack+custom_auth_header_variant',
          'http_201_empty_write_ack+double_submit_xsrf_header',
          'http_201_empty_write_ack+etag_and_noisy_trace_headers',
          'http_201_empty_write_ack+http_204_no_content_write',
          'live_session_401_denial+http_201_empty_write_ack',
        ],
      },
    ],
  },
  // The host-brokered never-issued-int control admits a small-int path id (`prove-tenancy-path-int-control.ts`).
  {
    name: 'empty-body 201 create + HTML readback',
    expect: { kind: 'pinned' },
    pins: [
      { seeds: ['2a18aa3520193086'], stacks: ['http_201_empty_write_ack+html_ssr_table_wrapper'] },
    ],
  },
  // The retest prove hop records the pre-redaction capture, so a CSRF page never reads as a cut one (hop unit tests below).
  {
    name: 'CSRF-scrubbed owner page keeps the PRG create binding',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['8fe892267efa9311'],
        stacks: [
          'bearer_plus_csrf_cookie_419+graphql_200_errors_envelope',
          'graphql_200_errors_envelope+double_submit_xsrf_header',
          'http200_error_envelope_with_trace_id+double_submit_xsrf_header',
          'bearer_plus_csrf_cookie_419',
          'double_submit_xsrf_header',
        ],
      },
    ],
  },
  // `double_submit_xsrf_header` appends its cookie; `multi_hop_nested_parent_path` re-mounts only the collection.
  {
    name: 'stacked CSRF bootstraps stay satisfiable',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['009ac57cb69e9e71'],
        stacks: [
          'bearer_plus_csrf_cookie_419+double_submit_xsrf_header',
          'double_submit_xsrf_header+multi_hop_nested_parent_path',
        ],
      },
    ],
  },
  // The whole reported carrier cross-product; the nested-tenant seed has no second parent path to nest under.
  {
    name: 'CSRF carriers keep the created-object binding',
    expect: { kind: 'pinned' },
    pins: [
      { seeds: ['8fe892267efa9311', 'd84ca95224423413'], stacks: CSRF_CARRIER_STACKS },
      {
        seeds: ['fe0d6a1cf329be6d'],
        stacks: CSRF_CARRIER_STACKS.filter(
          s => s !== 'double_submit_xsrf_header+multi_hop_nested_parent_path',
        ),
      },
    ],
  },
  // `prefixed_opaque_record_id` dresses CSV cells too: one record has one name on every wire surface.
  {
    name: 'CSV export under opaque ids',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['009ac57cb69e9e71', '05474dae757a4116'],
        stacks: ['csv_export_body+prefixed_opaque_record_id'],
      },
    ],
  },
  // No read reshaper may re-dress an enveloped denial as a served record (`compositionOrder`).
  {
    name: '200 error envelopes compose outermost',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['08144ba0d6c0d439'],
        stacks: [
          'graphql_200_errors_envelope+csv_export_body',
          'http200_error_envelope_with_trace_id+csv_export_body',
          'http200_error_envelope_with_trace_id+masked_sibling_field_disclosure',
          'http200_error_envelope_with_trace_id+nested_pagination_envelope',
          'http200_error_envelope_with_trace_id+public_sibling_field',
          'http200_error_envelope_with_trace_id+top_level_json_array_read',
          'http200_error_envelope_with_trace_id+xml_envelope_body',
        ],
      },
      {
        seeds: ['009ac57cb69e9e71'],
        stacks: ['graphql_200_errors_envelope+http_204_no_content_write'],
      },
    ],
  },
  // Reads keep the kernel-owned `victim_object_binding_missing` residual (id nested under `/data/node`); writes the frontier.
  {
    name: 'GraphQL envelope + 303 create ack is not a sandbox misuse',
    expect: { kind: 'left_family', rejectCode: 'sandbox_api_misuse' },
    pins: [
      {
        seeds: [
          '009ac57cb69e9e71',
          '08144ba0d6c0d439',
          '09206a368ec1ccdb',
          '0a3761701fd48414',
          '0bae22b9d2eca453',
          '0c4df11e663f9a22',
          '11be238d1ff60388',
          '1313a6eef328fdc2',
          '14e4d646dfd655b7',
          '15a1f8111920f5f9',
          '16c5bc815bca155a',
          '17157adbeca372f8',
          '1984516b544dedba',
          '1e571ed873c1b5bb',
          '2a18aa3520193086',
          '2baf2e8b05b6dafc',
          '2e667c1d030f936e',
          '372966a9fe81a946',
          '401f8aa21fc90465',
          '4047d6a25e488e08',
          '40de544f2f5fca2e',
          '466a5f7008bf957d',
          '5552d7f4436481a7',
          '577c1803ae655115',
          '59e3ac2070ead832',
          '5c3333c290104441',
          '5dd00216930c239b',
          '65c4effea0829520',
          '6faa75edb1153052',
          '7a59682ca7078c3b',
          '7d4ad3994581d513',
          '81b0839ce072bfa6',
          '8725d1d5eb26798b',
          '877fdd80c0eba086',
          '8d85ccea2f6b54a5',
          '9021ddd7106a22fe',
          '951fdd5af24cff0b',
          '96f120c42c69adf6',
          '9e5ef43c4c2f38dd',
          'af66bcac32df934d',
          'b191309dbe009c32',
          'bab35ce302ef1521',
          'c041a6ff703cc58c',
          'c0b866f0619bda34',
          'c9c7d42fcda577f7',
          'cdb2a627cf269048',
          'd02b703a6a3f3703',
          'e2efa437be2fc582',
          'e5fb62e5ad630ec1',
          'f10585d5c26971bb',
          'f35ffb89fd6f2012',
          'f73d63e17ceb3533',
          'facb21db78c301ea',
          'fbe15244f7e3f383',
        ],
        stacks: ['graphql_200_errors_envelope+http_303_see_other_write'],
      },
    ],
  },
  // Same residual as above.
  {
    name: 'GraphQL envelope + 303 create ack is not a non-ok probe',
    expect: { kind: 'left_family', rejectCode: 'probe_not_ok_or_empty_data' },
    pins: [
      {
        seeds: [
          '294e993db9412034',
          '3af3a7d46fefbccf',
          '3cdd5cd3ad8aab86',
          '8dcb3405724f74c0',
          '967c9d3b10c81a4f',
        ],
        stacks: ['graphql_200_errors_envelope+http_303_see_other_write'],
      },
    ],
  },
  // Once reported as `canary_provenance_tainted`.
  {
    name: 'nested parent path under opaque ids',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['84ed884fbfcd7c4c'],
        stacks: ['multi_hop_nested_parent_path+prefixed_opaque_record_id'],
      },
    ],
  },
  // Once reported as `canary_provenance_tainted`.
  {
    name: 'opaque ids under snake/camel key drift',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['bab35ce302ef1521'],
        stacks: ['prefixed_opaque_record_id+snake_camel_field_key_drift'],
      },
    ],
  },
  // The first same-credential read after the redirect binds the seed (`prove-redirect-create.ts` slot 0).
  {
    name: 'PRG 303 see-other create acks',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['009ac57cb69e9e71'],
        stacks: [
          'http_303_see_other_write',
          'bearer_plus_csrf_cookie_419+http_303_see_other_write',
          'empty_200_selector_denial+http_303_see_other_write',
          'http_303_see_other_write+double_submit_xsrf_header',
          'http_303_see_other_write+nested_pagination_envelope',
          'http_303_see_other_write+prefixed_opaque_record_id',
          'http_303_see_other_write+rate_limit_302_login_denial',
          'http_303_see_other_write+snake_camel_field_key_drift',
          'http_303_see_other_write+top_level_json_array_read',
          'live_session_401_denial+http_303_see_other_write',
          'prg_302_redirect_write+http_303_see_other_write',
        ],
      },
      {
        seeds: ['0bae22b9d2eca453'],
        stacks: [
          'http_303_see_other_write',
          'bearer_plus_csrf_cookie_419+http_303_see_other_write',
          'empty_200_selector_denial+http_303_see_other_write',
          'http_303_see_other_write+double_submit_xsrf_header',
          'http_303_see_other_write+prefixed_opaque_record_id',
          'http_303_see_other_write+rate_limit_302_login_denial',
          'http_303_see_other_write+snake_camel_field_key_drift',
          'live_session_401_denial+http_303_see_other_write',
        ],
      },
    ],
  },
  // The plan follows the created `Location` first, and the slot-0 "never sent the minted id" test is exact-value.
  {
    name: 'PRG Location-echo creates under non-JSON readbacks and short ids',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['34b2bf045c514c5f', 'f9fd416f90bef3e4'],
        stacks: [
          'bearer_plus_csrf_cookie_419+html_ssr_table_wrapper',
          'html_ssr_table_wrapper',
          'html_ssr_table_wrapper+masked_sibling_field_disclosure',
          'html_ssr_table_wrapper+rate_limit_302_login_denial',
          'csv_export_body',
          'csv_export_body+double_submit_xsrf_header',
          'graphql_200_errors_envelope+csv_export_body',
          'prg_302_redirect_write+csv_export_body',
          'xml_envelope_body',
          'xml_envelope_body+multi_hop_nested_parent_path',
          'live_session_401_denial+xml_envelope_body',
          'short_int_and_query_pk',
          'bearer_plus_csrf_cookie_419+short_int_and_query_pk',
          'short_int_and_query_pk+http_204_no_content_write',
          'prg_302_redirect_write+short_int_and_query_pk',
        ],
      },
    ],
  },
  // `prefixed_opaque_record_id` treats an integer JSON id as an id.
  {
    name: 'short integer ids under opaque ids',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['34b2bf045c514c5f', 'f9fd416f90bef3e4'],
        stacks: ['short_int_and_query_pk+prefixed_opaque_record_id'],
      },
    ],
  },
  // 303 acks and CSV exports once reported as `victim_anchor_unverified`.
  {
    name: 'victim anchor stays verified',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['08144ba0d6c0d439'],
        stacks: [
          'bearer_plus_csrf_cookie_419+http_303_see_other_write',
          'empty_200_selector_denial+http_303_see_other_write',
          'http_303_see_other_write',
          'http_303_see_other_write+double_submit_xsrf_header',
          'http_303_see_other_write+prefixed_opaque_record_id',
          'http_303_see_other_write+rate_limit_302_login_denial',
          'live_session_401_denial+http_303_see_other_write',
          'public_sibling_field+http_303_see_other_write',
        ],
      },
      {
        seeds: ['6db95e4975efdc94'],
        stacks: [
          'compound_tenant_and_parent_prefix+csv_export_body',
          'csv_export_body',
          'csv_export_body+custom_auth_header_variant',
          'csv_export_body+double_submit_xsrf_header',
          'csv_export_body+masked_sibling_field_disclosure',
          'csv_export_body+top_level_json_array_read',
          'csv_export_body+xml_envelope_body',
          'empty_200_selector_denial+csv_export_body',
          'graphql_200_errors_envelope+csv_export_body',
          'http200_error_envelope_with_trace_id+csv_export_body',
          'http_201_empty_write_ack+csv_export_body',
          'prg_302_redirect_write+csv_export_body',
        ],
      },
    ],
  },
  // CSV / HTML readbacks, opaque ids and short query ids once reported as `victim_object_binding_missing`.
  {
    name: 'victim object stays bound',
    expect: { kind: 'pinned' },
    pins: [
      {
        seeds: ['009ac57cb69e9e71'],
        stacks: [
          'bearer_plus_csrf_cookie_419+html_ssr_table_wrapper',
          'compound_tenant_and_parent_prefix+csv_export_body',
          'csv_export_body',
          'csv_export_body+custom_auth_header_variant',
          'csv_export_body+double_submit_xsrf_header',
          'csv_export_body+masked_sibling_field_disclosure',
          'csv_export_body+top_level_json_array_read',
          'csv_export_body+xml_envelope_body',
          'empty_200_selector_denial+csv_export_body',
          'html_ssr_table_wrapper',
          'html_ssr_table_wrapper+custom_auth_header_variant',
          'html_ssr_table_wrapper+double_submit_xsrf_header',
          'html_ssr_table_wrapper+masked_sibling_field_disclosure',
          'html_ssr_table_wrapper+multi_hop_nested_parent_path',
          'html_ssr_table_wrapper+nested_pagination_envelope',
          'html_ssr_table_wrapper+rate_limit_302_login_denial',
          'html_ssr_table_wrapper+xml_envelope_body',
          'http200_error_envelope_with_trace_id+csv_export_body',
          'http_201_empty_write_ack+csv_export_body',
          'http_201_empty_write_ack+snake_camel_field_key_drift',
          'http_201_empty_write_ack+top_level_json_array_read',
          'http_201_empty_write_ack+xml_envelope_body',
          'prg_302_redirect_write+csv_export_body',
          'prg_302_redirect_write+html_ssr_table_wrapper',
        ],
      },
      {
        seeds: ['14b6c7c3b7a88bdc'],
        stacks: [
          'custom_auth_header_variant+prefixed_opaque_record_id',
          'empty_200_selector_denial+prefixed_opaque_record_id',
          'http_204_no_content_write+prefixed_opaque_record_id',
          'masked_sibling_field_disclosure+prefixed_opaque_record_id',
          'prefixed_opaque_record_id',
          'prefixed_opaque_record_id+etag_and_noisy_trace_headers',
          'short_int_and_query_pk+compound_tenant_and_parent_prefix',
          'short_int_and_query_pk+etag_and_noisy_trace_headers',
          'short_int_and_query_pk+http_204_no_content_write',
          'short_int_and_query_pk+live_session_401_denial',
          'short_int_and_query_pk+masked_sibling_field_disclosure',
          'short_int_and_query_pk+prefixed_opaque_record_id',
          'short_int_and_query_pk+rate_limit_302_login_denial',
        ],
      },
    ],
  },
]

interface Unit {
  readonly entry: ScenarioEntry
  readonly stack: string
}

const unitKey = (u: Unit): string => `${u.entry.stem} ${u.stack}`

/** The seed traits the created-id binding, anon-control and write/read legs branch on. */
function seedClass(entry: ScenarioEntry): string {
  const r = recipeOf(entry)
  if (r.kind !== 'runnable') throw new Error(`${entry.stem} not runnable: ${r.reason}`)
  const { oracle, bodyCodec, wire } = r.recipe
  const denial = wire.denialShape?.startsWith('ok-') ? 'soft_denial' : 'status_denial'
  return [oracle, bodyCodec, wire.idEcho, denial].join('|')
}

/** The table resolved against the expanded seed pool: each scenario's representatives, and the stacks each seed runs. */
function planTable(pool: ReadonlyMap<string, ScenarioEntry>) {
  const byClass = new Map<string, Unit>()
  const stacksOf = new Map<ScenarioEntry, Set<string>>()
  const scenarios = new Map<RecallScenario, Unit[]>()
  for (const scenario of SCENARIOS) {
    const picked = new Map<string, Unit>()
    for (const { seeds, stacks } of scenario.pins)
      for (const seed of seeds) {
        const entry = pool.get(seed)
        assert.ok(entry !== undefined, `seed ${seed} missing from the expanded recall pool`)
        const recipe = recipeOf(entry)
        assert.ok(recipe.kind === 'runnable', `seed ${seed} not runnable`)
        for (const stack of stacks) {
          assert.ok(
            mutationApplies(parseMutation(stack), recipe.recipe),
            `${stack} does not apply to ${seed}`,
          )
          const key = `${stack} ${seedClass(entry)}`
          const unit = byClass.get(key) ?? { entry, stack }
          byClass.set(key, unit)
          picked.set(unitKey(unit), unit)
          stacksOf.set(unit.entry, (stacksOf.get(unit.entry) ?? new Set()).add(stack))
        }
      }
    scenarios.set(scenario, [...picked.values()])
  }
  return { scenarios, stacksOf }
}

/** The part of a seed's shared report one scenario judges. */
function subReport(report: RecallFuzzReport, stacks: ReadonlySet<string>): RecallFuzzReport {
  const cells = report.cells.filter(c => stacks.has(c.mutation))
  return { ...report, mutations: [...stacks], cells, ...summarize(cells) }
}

/** The `left_family` contract: the vuln twin never rejects with the reported code; clean twins stay rejected. */
function assertLeftFamily(
  report: RecallFuzzReport,
  entry: ScenarioEntry,
  rejectCode: string,
): void {
  assert.deepEqual(report.baselineMisses, [])
  assert.deepEqual(report.invalid, [])
  assert.deepEqual(report.cleanTwinFps, [])
  assert.ok(report.unscored.every(isFrontierCoVacuousClean), JSON.stringify(report.unscored))
  for (const c of report.cells) {
    const at = `${c.seed} ${c.mutation} ${c.mode}: ${JSON.stringify(c.verdict)}`
    const frontier = isSoft200WriteFrontier(parseMutation(c.mutation), entry)
    if (c.mode === 'clean') {
      assert.ok(c.verdict.kind === 'rejected' || (frontier && isFrontierCoVacuousClean(c)), at)
      assert.equal(c.confirmedKis, 0, at)
    } else if (frontier) assert.deepEqual(c.verdict, SOFT_200_WRITE_FRONTIER_VERDICT, at)
    else assert.ok(!(c.verdict.kind === 'rejected' && c.verdict.rejectCode === rejectCode), at)
  }
}

function assertScenario(
  scenario: RecallScenario,
  entry: ScenarioEntry,
  report: RecallFuzzReport,
): void {
  const { expect } = scenario
  switch (expect.kind) {
    case 'pinned':
      assertPinnedRecall(report, [entry], report.mutations.map(parseMutation))
      break
    case 'left_family':
      assertLeftFamily(report, entry, expect.rejectCode)
      break
    default:
      assertNever(expect)
  }
  assert.equal(report.cells.length, report.mutations.length * 2, `${entry.stem}: a twin is missing`)
  for (const c of report.cells)
    assert.ok(c.fired > 0, `${c.mutation} never fired on ${c.seed} ${c.mode}`)
}

describe('recall stack regressions (in-process seam pool, untouched kernel)', () => {
  const tcpBaseline = tcpHandleCounts()
  let pool: SeamPool
  let plan: ReturnType<typeof planTable>
  const reports = new Map<ScenarioEntry, Promise<RecallFuzzReport>>()
  /** A seed's one report: its baseline, then every representative stack any scenario needs on it. */
  const reportOf = (entry: ScenarioEntry): Promise<RecallFuzzReport> => {
    const running =
      reports.get(entry) ??
      fuzzRecallKillers(pool, [entry], [...(plan.stacksOf.get(entry) ?? [])].map(parseMutation))
    reports.set(entry, running)
    return running
  }
  before(async () => {
    pool = await createSeamPool({ listenerMode: { kind: 'in_process_only' } })
    plan = planTable(new Map((await loadExpandedRecallSeeds()).seeds.map(e => [e.stem, e])))
  })
  after(async () => {
    await pool.dispose()
  })

  for (const scenario of SCENARIOS)
    test(scenario.name, async () => {
      const units = plan.scenarios.get(scenario) ?? []
      assert.ok(units.length > 0, 'scenario runs no unit')
      for (const entry of new Set(units.map(u => u.entry))) {
        const stacks = new Set(units.filter(u => u.entry === entry).map(u => u.stack))
        assertScenario(scenario, entry, subReport(await reportOf(entry), stacks))
      }
    })

  test('every cell ran over the in-process wire: no unbound slot, no TCP handle', async () => {
    assert.ok(pool.inProcessExchanges() > 0)
    assert.equal(pool.unboundHits(), 0)
    assert.deepEqual(await settledTcpHandleLeaks(tcpBaseline), {})
  })
})

/** The sealer's envelope verdict for one recorded response (same inputs `seal.ts` derives from the fact). */
function envelopeOf(body: string, headers: Readonly<Record<string, string>>) {
  const declared = Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-length')
  return assessEnvelopeCompleteness({
    kind: 'raw_wire',
    text: body,
    wireBytes: Buffer.byteLength(body, 'utf8'),
    declaredBytes: declared ? Number(declared[1]) : null,
    captureTruncated: Object.keys(headers).some(k => k.toLowerCase() === 'x-kovo-truncated'),
  })
}

describe('sendBrokerProveHop projects the live-seam exact wire view', () => {
  const TOKEN = 'tok-0123456789abcdef'
  const SECRET = 'persona-secret-xyz'
  const page = `<form method="post"><input name="csrf" value="${TOKEN}"></form><p>${SECRET}</p>`
  const redacted = page
    .replace(TOKEN, `[redacted:csrf:jar-1:csrf#sha256-${'a'.repeat(64)}]`)
    .replace(SECRET, '[redacted:p]')
  const wireHeaders = {
    'content-type': 'text/html',
    'content-length': String(Buffer.byteLength(page, 'utf8')),
  }
  const brokerRequest = {
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: '/records',
    hopCustody: 'isolated_prove',
    egress: { plane: 'script_http', roundId: null } as const,
  } as const
  // Only the fields the hop tail reads: the broker's redacted projection beside the wire's own header plane.
  const response = {
    origin: brokerRequest.origin,
    method: 'GET',
    pathAndQuery: '/records',
    status: 200,
    respHeaders: wireHeaders,
    reqHeaders: {},
    body: redacted,
    bodyTruncated: false,
    durationMs: 1,
  } as unknown as BrokerExchangeResult
  const hop = (raw: BrokerRawCapture | null, factLog: HostFactLog) =>
    sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => 'x1',
      scriptRequest: {
        method: 'GET',
        url: `${brokerRequest.origin}/records`,
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: async req => {
        if (raw) req.onRawResponse?.(raw)
        return response
      },
      grant: { secrets: [{ value: SECRET, placeholder: '[redacted:p]' }] },
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  const capture: BrokerRawCapture = {
    body: page,
    rawBytes: Buffer.from(page),
    bodyTruncated: false,
    headers: wireHeaders,
    redactionSecrets: [],
  }

  test('a CSRF-scrubbed page keeps the target token; only persona secrets are exact-scrubbed', async () => {
    const precondition = envelopeOf(redacted, wireHeaders).kind
    assert.equal(precondition, 'truncated', 'precondition: the broker projection mismatches')
    const factLog = new HostFactLog()
    const view = await hop(capture, factLog)
    const fact = factLog.getExchange('x1')
    assert.ok(fact)
    assert.equal(fact.rawResponseBody, page, 'host custody holds the wire bytes')
    assert.equal(envelopeOf(fact.rawResponseBody ?? '', fact.responseHeaders).kind, 'complete')
    assert.ok(
      view.body.includes(TOKEN),
      'a target-returned CSRF token stays readable (live parity)',
    )
    assert.ok(!JSON.stringify(view).includes(SECRET), 'a persona secret never reaches the script')
    assert.equal(view.headers['x-kovo-exchange-id'], 'x1')
  })

  test('the kernel-facing view of a secret-free CSRF page seals complete', async () => {
    const own = `<form method="post"><input name="csrf" value="${TOKEN}"></form>`
    const headers = {
      'content-type': 'text/html',
      'content-length': String(Buffer.byteLength(own)),
    }
    const view = await hop({ ...capture, body: own, headers }, new HostFactLog())
    assert.equal(view.body, own)
    assert.equal(envelopeOf(view.body, view.headers).kind, 'complete')
  })

  test('no capture: the redacted projection is kept on both planes and still reads as cut (fail closed)', async () => {
    const factLog = new HostFactLog()
    const view = await hop(null, factLog)
    const fact = factLog.getExchange('x1')
    assert.ok(fact)
    assert.equal(fact.rawResponseBody, redacted)
    assert.equal(view.body, redacted)
    assert.equal(envelopeOf(fact.rawResponseBody ?? '', fact.responseHeaders).kind, 'truncated')
  })
})
