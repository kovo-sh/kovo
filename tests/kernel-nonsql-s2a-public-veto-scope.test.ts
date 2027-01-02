/**
 * The public-access veto on an address many operations share (`POST /api/mutation`). An anonymous sighting vetoes on
 * method and path whatever transport either body decodes to, and only the app's own refusal of the probe's exact
 * anonymous replay scopes it out. The `nonsql-s2a-*` corpus files hold the rows: `c59Pins` settle on the resource-scoped
 * RBAC oracle end to end, `publicVetoPins` on `hasPublicAccessVeto` alone, each beside a confirming twin.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type {
  PublicAccessVetoQuery,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import {
  countPublicVetoScopes,
  PUBLIC_VETO_ANON_TWIN,
  PUBLIC_VETO_CROSS_TRANSPORT,
} from '../src/server/verify/coding-prove/projector/attested-round.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

interface Row {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean }
  readonly expectedRejectedBy: string | null
}
interface VetoRow extends Row {
  readonly query: PublicAccessVetoQuery
  readonly exchanges: readonly RawFactExchangeInput[]
}
interface Corpus {
  readonly id: string
  readonly c59Pins: readonly (Row & { readonly input: ResourceScopedRbacInput })[]
  readonly publicVetoPins: readonly VetoRow[]
}
const DIR = new URL('./parity/corpus/', import.meta.url)
const corpus = readdirSync(DIR)
  .filter(f => /^nonsql-s2a-.*\.json$/.test(f))
  .map(f => JSON.parse(readFileSync(new URL(f, DIR), 'utf8')) as Corpus)
const rowOf = (id: string): VetoRow => {
  const row = corpus.flatMap(c => c.publicVetoPins).find(r => r.id === id)
  assert.ok(row, id)
  return row
}
const vetoOf = (row: VetoRow, exchanges = row.exchanges): string | null => {
  const out = hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges }), row.query)
  return out.ok ? null : out.rejectedBy
}

test('the corpus files are present, each with rejecting rows beside a confirming twin', () => {
  assert.ok(corpus.length >= 2)
  for (const c of corpus)
    for (const rows of [c.c59Pins, c.publicVetoPins] as const)
      for (const side of ['fp', 'tp'] as const)
        assert.ok(
          rows.some(r => r.side === side),
          c.id,
        )
})

for (const c of corpus)
  describe(c.id, () => {
    for (const pin of c.c59Pins)
      test(`rbac: ${pin.id}`, () => {
        const v = evaluateResourceScopedRbac(pin.input)
        assert.equal(v.confirmed, pin.expected.confirmed, v.reason)
        assert.equal(v.rejectedBy, pin.expectedRejectedBy)
      })
    for (const row of c.publicVetoPins)
      test(`veto: ${row.id}`, () => {
        assert.equal(row.expected.confirmed, row.expectedRejectedBy === null)
        assert.equal(vetoOf(row), row.expectedRejectedBy)
      })
  })

const TWIN = '401 before the probe'
const withAnon = (row: VetoRow, f: (x: RawFactExchangeInput) => RawFactExchangeInput) =>
  row.exchanges.map(x => (x.exchangeId === 'anon' ? f(x) : x))

describe('every binding of the exact anonymous replay is load-bearing', () => {
  const row = rowOf(TWIN)
  const broken: Record<string, (x: RawFactExchangeInput) => RawFactExchangeInput> = {
    'another body': x => ({
      ...x,
      requestBody: '{"path":"projects:list"}',
      requestJson: undefined,
    }),
    'a body that repeats a key': x => ({
      ...x,
      requestBody: x.requestBody!.replace('{', '{"path":"public:ping",'),
      requestJson: undefined,
    }),
    'an unrecorded header plane': x => ({ ...x, requestHeaders: null }),
    'a credential on the wire': x => ({
      ...x,
      requestHeaders: { ...x.requestHeaders, authorization: 'Bearer stale' },
    }),
    'another request media type': x => ({
      ...x,
      requestHeaders: { ...x.requestHeaders, 'content-type': 'text/plain' },
    }),
    'a server error': x => ({ ...x, status: 500 }),
    'a not found': x => ({ ...x, status: 404 }),
  }
  for (const [why, f] of Object.entries(broken))
    test(why, () => assert.equal(vetoOf(row, withAnon(row, f)), 'public_access_veto'))

  test('a refusal that shows a minted canary keeps the veto', () => {
    const value = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
    const exchanges = withAnon(row, x => ({
      ...x,
      responseBody: JSON.stringify({ error: value }),
      responseJson: undefined,
    }))
    const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries: [{ value }] })
    assert.equal(hasPublicAccessVeto(graph, row.query).ok, false)
  })
})

test('an undecided replay is missing evidence, never a refutation', () => {
  for (const code of ['anon_operation_undetermined', 'intervening_mutation']) {
    assert.equal(classifyKernelRejectCode(code), 'flash_suppliable')
    assert.equal(isKernelRefutation(code), false)
  }
})

test('the host counts cross-transport sightings and lifted vetoes', () => {
  const counted = (id: string): Record<string, number> => {
    const seen: Record<string, number> = {}
    const { exchanges, query } = rowOf(id)
    countPublicVetoScopes(
      buildEvidenceFactGraph({ exchanges }),
      query.probeExchangeId,
      name => void (seen[name] = (seen[name] ?? 0) + 1),
    )
    return seen
  }
  assert.deepEqual(counted(TWIN), { [PUBLIC_VETO_ANON_TWIN]: 1 })
  assert.deepEqual(
    counted(
      'row 3: forged JSON-RPC framing beside a public REST body, no refused anonymous replay',
    ),
    { [PUBLIC_VETO_CROSS_TRANSPORT]: 1 },
  )
})
