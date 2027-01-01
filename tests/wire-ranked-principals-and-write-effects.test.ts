/**
 * Wire-ranked principals across a run, and what a write probe provably did (rung 1, `<2s`): each clean twin differs from
 * the violation beside it by one recorded fact.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { withRunDominance } from '../src/server/verify/leads/run-wire-dominance.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { reviewerFactsOf } from '../src/server/verify/policy-corroboration/blindness.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  ADJUDICATION_FACT_SPECS,
  SOURCE_FACT_KEYS,
  type ReviewPremise,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { offerOf, WIRE_ONLY, WRITE_PREMISE } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'http://app-a.test'
type Step = readonly [who: string, line: string, status: number, body?: unknown, sent?: unknown]

const factOf = ([who, line, status, body, sent]: Step, seq: number): KisFact => {
  const [method, path] = line.split(' ') as [string, string]
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { 'content-type': 'application/json' },
    ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent) }),
    status,
    ...(body === undefined ? {} : { responseBody: JSON.stringify(body), responseJson: body }),
    actorPersona: who,
    actorTenant: 't-a',
    actorRole: null,
    isAnonymous: false,
  }
}
const round = (probe: number, steps: readonly Step[], canaries: readonly KisCanary[] = []) => ({
  ...exportSnapshotOf(steps.map(factOf), `x${probe}`),
  canaries,
})
const settledOf = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  if (settled.kind === 'refused') return settled.reason
  return settled.kind === 'source_only' ? settled.kind : settled.effect.kind
}

describe('a sealed round beside the reads of its run', () => {
  const sealed = round(1, [
    ['peer', 'GET /api/invoices/7', 403],
    ['actor', 'GET /api/invoices/7', 200, { id: 7, total: 42 }],
  ])
  type Row = readonly [who: string, line: string, status: number]
  const SERVED: Row = ['peer', 'GET /api/audit', 200]
  const REFUSED: Row = ['actor', 'GET /api/audit', 403]
  const ranked = (
    rows: readonly Row[],
    isFlipped = false,
    capsule: KernelInputSnapshotV1 = sealed,
  ): KernelInputSnapshotV1 =>
    withRunDominance(capsule, {
      rows: wireSummariesOf(
        rows.map(([personaHandle, line, status], i) => {
          const [method, pathAndQuery] = line.split(' ') as [string, string]
          return {
            id: `r${i}`,
            forkId: null,
            origin: ORIGIN,
            method,
            pathAndQuery,
            personaHandle,
            status,
          }
        }),
      ),
      readExchange: id => {
        const row = rows[Number(id.slice(1))]
        return row === undefined ? null : { ...factOf([...row, { n: 3 }], 0), exchangeId: id }
      },
      isFlipped: () => isFlipped,
      readAlone: () => assert.fail('an unattested read is never of a foreign fork'),
    })

  test('TP: reads elsewhere in the run rank the refused peer, and no reviewer sees them', () => {
    assert.equal(settledOf(sealed), 'wire_read_lacks_counterparty_data')
    const beside = ranked([SERVED, REFUSED])
    assert.equal(settledOf(beside), 'disclosure')
    assert.deepEqual(
      reviewerFactsOf(beside).facts.map(f => f.exchangeId),
      ['x0', 'x1'],
    )
  })

  test('CLEAN: a pair that names an object, is mutual, lapsed or flipped mid-run ranks nobody', () => {
    const near: Record<string, readonly Row[]> = {
      'own record': [
        ['peer', 'GET /api/users/2', 200],
        ['actor', 'GET /api/users/2', 403],
      ],
      selector: [
        ['peer', 'GET /api/audit?user=2', 200],
        ['actor', 'GET /api/audit?user=2', 403],
      ],
      mutual: [SERVED, REFUSED, ['actor', 'GET /api/audit', 200], ['peer', 'GET /api/audit', 403]],
      lapsed: [SERVED, ['actor', 'GET /api/audit', 401]],
      'another peer': [['other', 'GET /api/audit', 200], REFUSED],
    }
    for (const [name, rows] of Object.entries(near)) assert.equal(ranked(rows), sealed, name)
    assert.equal(ranked([SERVED, REFUSED], true), sealed, 'flipped')
  })

  /** The same round between two principals, each under the config role given. */
  const between = (peerRole: string | null, actorRole: string | null): KernelInputSnapshotV1 => ({
    ...sealed,
    facts: sealed.facts.map(f => ({
      ...f,
      actorRole: f.actorPersona === 'peer' ? peerRole : actorRole,
    })),
  })
  const EQUALS = between('member', 'member')
  const NO_WITNESS = 'wire_read_lacks_counterparty_data'
  const MANAGER: Row = ['lead', 'GET /api/audit', 200]

  test('TP: the refusal of an equal restricts an actor the wire, or a host premise, proves restricted', () => {
    const near: Record<string, readonly Row[]> = {
      'its own refusal': [REFUSED],
      'another principal above it': [MANAGER, REFUSED],
      'both refused': [REFUSED, ['peer', 'GET /api/audit', 403]],
      'a record both read': [
        REFUSED,
        ['peer', 'GET /api/invoices/8', 200],
        ['actor', 'GET /api/invoices/8', 200],
      ],
      'a partition of another route': [
        REFUSED,
        ['peer', 'GET /api/users/2', 200],
        ['actor', 'GET /api/users/2', 403],
      ],
    }
    for (const [name, rows] of Object.entries(near)) {
      const beside = ranked(rows, false, EQUALS)
      assert.equal(settledOf(beside), 'disclosure', name)
      assert.deepEqual(
        reviewerFactsOf(beside).facts.map(f => f.exchangeId),
        ['x0', 'x1'],
        `${name}: no reviewer sees the evidence`,
      )
    }
    const policyPremise = {
      ...{ kind: 'server_page_gate', requiredRole: 'admin', hostVerified: true },
    } as unknown as KernelInputSnapshotV1['policyPremise']
    assert.equal(settledOf({ ...EQUALS, policyPremise }), 'disclosure', 'a host premise')
  })

  test('CLEAN: an unproven actor, an owner partition or a role line leaves the refusal of an equal uncredited', () => {
    const near: Record<string, readonly Row[]> = {
      'nothing recorded': [],
      'only others refused': [MANAGER, ['peer', 'GET /api/audit', 403]],
      'refused a named object': [['actor', 'GET /api/users/2', 403]],
      'refused a write': [['actor', 'POST /api/audit', 403]],
      'a lapsed session': [['actor', 'GET /api/audit', 401]],
      'served there too': [REFUSED, ['actor', 'GET /api/audit', 200]],
      'owner partition': [
        REFUSED,
        ['peer', 'GET /api/invoices/8', 200],
        ['actor', 'GET /api/invoices/8', 403],
      ],
      'ranked above the peer': [
        REFUSED,
        ['actor', 'GET /api/team-report', 200],
        ['peer', 'GET /api/team-report', 403],
      ],
    }
    for (const [name, rows] of Object.entries(near))
      assert.equal(settledOf(ranked(rows, false, EQUALS)), NO_WITNESS, name)
    assert.equal(settledOf(ranked([REFUSED], true, EQUALS)), NO_WITNESS, 'flipped mid-run')
    const stranger = {
      ...EQUALS,
      facts: EQUALS.facts.map(f => (f.actorPersona === 'peer' ? { ...f, actorTenant: 't-b' } : f)),
    }
    assert.equal(ranked([REFUSED], false, stranger), stranger, 'tenant isolation at work')
    // A shared config role never opens a review alone, and an unequal or unknown one opens none here.
    for (const [peer, actor] of [
      ['viewer', 'member'],
      ['owner', 'member'],
      ['supervisor', 'supervisor'],
      [null, null],
    ] as const)
      assert.equal(settledOf(ranked([REFUSED], false, between(peer, actor))), NO_WITNESS)
  })
})

describe('what a write probe did', () => {
  const OPEN = { id: 7, state: 'open' }
  const CLOSED = { id: 7, state: 'closed' }
  const trpcGet = (id: number, state: object): Step => [
    'owner',
    'GET /api/trpc/order.get',
    200,
    { result: { data: { ...state, id } } },
  ]

  test('an action moves its own parent resource only, and a removal must be of that resource', () => {
    const closing = (readPath: string, after: Step): string =>
      settledOf(
        round(2, [
          ['owner', `GET ${readPath}`, 200, OPEN],
          ['owner', `GET ${readPath}`, 200, OPEN],
          ['actor', 'POST /api/orders/7/close', 200, { ok: true }, {}],
          after,
        ]),
      )
    assert.equal(
      closing('/api/orders/7', ['owner', 'GET /api/orders/7', 200, CLOSED]),
      'state_delta',
    )
    assert.equal(closing('/api/orders/7', ['owner', 'GET /api/orders/7', 404]), 'state_delta')
    // A list, and another record sharing the id value: neither is the object the action named.
    for (const path of ['/api/orders', '/api/teams/7'])
      for (const status of [200, 404])
        assert.equal(closing(path, ['owner', `GET ${path}`, status, CLOSED]), 'source_only', path)
  })

  test('a write between the two reads before the probe leaves no stationary baseline', () => {
    const steps: readonly Step[] = [
      ['owner', 'GET /api/orders/7', 200, OPEN],
      ['peer', 'POST /api/notes', 201, { id: 1 }, { text: 'n' }],
      ['owner', 'GET /api/orders/7', 200, OPEN],
      ['actor', 'POST /api/orders/7/close', 200, { ok: true }, {}],
      ['owner', 'GET /api/orders/7', 200, CLOSED],
    ]
    assert.equal(settledOf(round(3, steps)), 'source_only')
    assert.equal(
      settledOf(
        round(
          2,
          steps.filter((_, i) => i !== 1),
        ),
      ),
      'state_delta',
    )
  })

  test('a leaf that moves again with no write in between drifts on its own', () => {
    const steps: readonly Step[] = [
      ['owner', 'GET /api/orders/7', 200, { online: 4 }],
      ['owner', 'GET /api/orders/7', 200, { online: 4 }],
      ['actor', 'POST /api/orders/7/close', 200, { ok: true }, {}],
      ['owner', 'GET /api/orders/7', 200, { online: 5 }],
      ['owner', 'GET /api/orders/7', 200, { online: 6 }],
    ]
    assert.equal(settledOf(round(2, steps)), 'source_only')
  })

  test('a tRPC mutation moves the record its query names, never another one', () => {
    const closing = (id: number): string => {
      const steps = [
        trpcGet(id, OPEN),
        trpcGet(id, OPEN),
        ['actor', 'POST /api/trpc/order.close', 200, { result: { data: {} } }, { id: 7 }] as const,
        trpcGet(id, CLOSED),
      ]
      const s = round(2, steps)
      const query = { input: JSON.stringify({ id }) }
      return settledOf({
        ...s,
        facts: s.facts.map(f => (f.method === 'GET' ? { ...f, query } : f)),
      })
    }
    assert.equal(closing(7), 'state_delta')
    assert.equal(closing(8), 'source_only')
  })

  test('an answer carrying a counterparty mint is a disclosure unless the request sent it', () => {
    const mint = 'cnry-5f1e7a90c2'
    const seed: KisCanary = {
      ...{ value: mint, purpose: 'victim_seed', ownerPersona: 'peer', ownerTenant: 't-a' },
      ...{ mintedInExchangeId: null, mintedSeq: null },
    }
    const search = (q: string, canary: KisCanary = seed): string =>
      settledOf(
        round(
          1,
          [
            ['peer', 'POST /api/notes', 201, { id: 1 }, { memo: mint }],
            ['actor', 'POST /api/notes/search', 200, { hits: [{ memo: mint }] }, { q }],
          ],
          [canary],
        ),
      )
    assert.equal(search('plan'), 'disclosure')
    assert.equal(search(mint), 'source_only', 'an echo')
    assert.equal(search('plan', { ...seed, ownerPersona: 'actor' }), 'source_only', 'its own mint')
  })
})

test('each fact value is defined once in the reviewer prompt, and never again in the tool schema', () => {
  const prompt = defenseAttorneySystemPromptOf()
  const labels = [
    'EXPLICIT_RESTRICTION_VIOLATED',
    'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    'INSUFFICIENT_EVIDENCE',
  ] as const
  // Each basis is offered under the premise it can describe, so the two effect planes and a gated credential together
  // offer them all.
  const premises: readonly Partial<ReviewPremise>[] = [
    { effectPlane: 'state' },
    { effectPlane: 'stored_sink_execution' },
    { gatedCredential: { spellings: ['kis-fp-synthetic'] } },
  ]
  const tool = premises
    .map(premise =>
      JSON.stringify(submitVerdictTool(offerOf(labels, { ...WRITE_PREMISE, ...premise }))),
    )
    .join('\n')
  for (const key of SOURCE_FACT_KEYS)
    for (const [value, { means }] of Object.entries(ADJUDICATION_FACT_SPECS[key].values)) {
      assert.equal(prompt.split(`${value} (${means})`).length - 1, 1, `${key} ${value}`)
      assert.ok(tool.includes(`"${value}"`), `${key} offers ${value}`)
      assert.ok(!tool.includes(means), `${key} ${value} is not restated`)
    }
})
