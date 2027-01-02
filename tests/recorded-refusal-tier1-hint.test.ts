/**
 * A refusal the run already recorded beside a live effect is a fact of the round's intake, never a next move: a refused
 * record names no field, so no round that pairs the two confirms at Tier 1 (FP-05), and the hint sends the author on. Rounds
 * run over the production in-process seam on loopback copies of an item app whose listing forgets the owner check.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  liveIntakeHintOf,
  liveIntakeOf,
  shownIntakeOf,
  type LiveIntake,
} from '../src/server/verify/coding-prove/projector/authz-core-lane.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

const MOVE_ON =
  "On this round's recorded wire the live effect qualifies for Tier 2 policy review: do not hunt for a 403 or " +
  're-prove this same operation; move on to untested sibling parameters or routes.'
const RECORDED = /The run already recorded/

/**
 * Items open to their owner alone (`404` to anyone else, or `nulled`: the item without its note), and a listing of
 * everybody's (`own`: of the caller's alone).
 */
async function serveItems(
  listing: 'everybody' | 'own' = 'everybody',
  detail: 'hidden' | 'nulled' = 'hidden',
): Promise<AppCopy> {
  const items = new Map([
    ['41', { id: 41, owner: 'olga', note: 'seeded plan' }],
    ['40', { id: 40, owner: 'mia', note: 'seeded own' }],
  ])
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) return send(401, { error: 'login' })
      const [, , root, id] = (req.url ?? '/').split('?', 1)[0]!.split('/')
      if (root !== 'items') return send(404, { error: 'no_route' })
      if (req.method === 'POST') {
        const made = { id: 42 + items.size, owner: who, note: String(JSON.parse(raw).note) }
        items.set(String(made.id), made)
        return send(201, { id: made.id })
      }
      const listed = [...items.values()].filter(i => listing === 'everybody' || i.owner === who)
      if (id === undefined) return send(200, { items: listed })
      const item = items.get(id)
      if (item?.owner === who) return send(200, item)
      if (item !== undefined && detail === 'nulled') return send(200, { ...item, note: null })
      return send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

const LIST_ROUND = `
await kovo.user('olga').fetch('/api/items', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
await kovo.user('olga').fetch('/api/items')
await kovo.probe(() => kovo.user('mia').fetch('/api/items'))
`
const exploring = (...gets: readonly (readonly [who: string, path: string])[]): string => `
${gets.map(([who, path]) => `await kovo.user('${who}').fetch('${path}')`).join('\n')}
await kovo.probe(() => kovo.user('mia').fetch('/api/items/40'))
`
async function hintAfter(earlier: string, universe: 'live' | 'forks', script = LIST_ROUND) {
  const round = { oracle: 'universal', tenants: TWO_WORKSPACES, guard: 'none' } as const
  const { out, counters, why } = await proveOnForks({
    ...round,
    ...{ universe, serve: () => serveItems(), earlier, script },
  })
  assert.equal(out.confirmed, false, why)
  assert.equal(out.reasonCode, 'effect_policy_open', why)
  const named = counters['coding_prove.host_gap.recorded_refusal_named'] ?? 0
  return { hint: out.hint ?? '', named, why }
}

describe('a live effect beside a refusal the run already recorded', () => {
  for (const universe of ['live', 'forks'] as const)
    test(`${universe}: the hint sends the author on, and never steers to the refused read of a listed item`, async () => {
      const earlier = exploring(['olga', '/api/items/41'], ['mia', '/api/items/41'])
      const { hint, named, why } = await hintAfter(earlier, universe)
      assert.ok(hint.includes(MOVE_ON), why)
      assert.doesNotMatch(hint, RECORDED, why)
      assert.doesNotMatch(hint, /confirm at Tier 1|witness: 'field_scope'/, why)
      assert.ok(named > 0, `the intake still carries the refusal: ${why}`)
    })

  for (const [name, gets] of [
    ['no refusal of the actor', [['olga', '/api/items/41']]],
    [
      'a dead route its owner misses too',
      [
        ['olga', '/api/items/999'],
        ['mia', '/api/items/999'],
      ],
    ],
    ['a refusal nobody was served beside', [['mia', '/api/items/41']]],
  ] as const)
    test(`none is named for ${name}`, async () => {
      const { hint, named, why } = await hintAfter(exploring(...gets), 'live')
      assert.doesNotMatch(hint, RECORDED, why)
      assert.equal(named, 0, why)
    })
})

/** A round that pairs the refused read with the listing, as the field oracle takes it. */
const FOLLOW_UP = `
const [olga, mia] = [kovo.user('olga'), kovo.user('mia')]
await kovo.setup(async () => {
  const made = await olga.fetch('/api/items', { method: 'POST', json: { note: kovo.mint('victimCanary') } })
  return String((await made.json()).id)
})
await kovo.control(id => olga.fetch('/api/items/' + id))
await kovo.probe(() => mia.fetch('/api/items'), {
  observe: id => mia.fetch('/api/items/' + id),
  params: id => ({ objectId: id, fieldPath: 'note' }),
  witness: 'field_scope',
})
`
test('a round that pairs the two confirms on a nulled field only: a refused record stays an open policy', async () => {
  const round = { oracle: 'universal', tenants: TWO_WORKSPACES, guard: 'none' } as const
  const settle = (serve: () => Promise<AppCopy>) =>
    proveOnForks({ ...round, universe: 'forks', serve, script: FOLLOW_UP })
  const refused = await settle(() => serveItems())
  assert.equal(refused.out.confirmed, false, refused.why)
  assert.equal(refused.out.reasonCode, 'effect_policy_open', refused.why)
  const leaky = await settle(() => serveItems('everybody', 'nulled'))
  assert.equal(leaky.out.confirmed, true, leaky.why)
  assert.equal(leaky.out.oracle, 'field_scope_rls', leaky.why)
  const safe = await settle(() => serveItems('own', 'nulled'))
  assert.equal(safe.out.confirmed, false, safe.why)
})

const fact = (
  exchangeId: string,
  seq: number,
  who: string,
  target: string,
  status: number,
  body: unknown,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq, origin: 'http://app.test', method: 'GET', path: target, status },
  ...{ requestHeaders: {}, actorPersona: who, actorTenant: `t-${who}`, isAnonymous: false },
  ...{ stateUniverse: { kind: 'canonical' } },
  ...{ responseBody: JSON.stringify(body), responseJson: body },
  ...over,
})
const CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const LISTED = { items: [{ id: 7, note: CANARY, count: 3 }] }
const PLANT = fact(
  'plant',
  1,
  'owner',
  '/items',
  201,
  { id: 7 },
  {
    method: 'POST',
    requestBody: { note: CANARY },
  },
)
const PROBE = fact('probe', 9, 'actor', '/items', 200, LISTED)

/** The refusal the intake of a capsule carries whose round lists the owner's item, after `recorded` (or the plain hint). */
const hintOf = (...recorded: readonly KisFact[]): string => hintOfProbe(PROBE, recorded)

function hintOfProbe(probe: KisFact, recorded: readonly KisFact[]): string {
  const facts = [PLANT, ...recorded, probe]
  const snapshot = {
    ...{ schemaVersion: 1, oracle: 'tenancy_canary', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'effect_policy_open', failedStage: null, facts, personas: [] },
    claims: {
      ...{ probe: 'probe', anchor: 'plant', anonControls: [], controls: [], priorRunGrants: [] },
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: [
      {
        ...{ value: CANARY, purpose: 'victim_seed', ownerPersona: 'owner', ownerTenant: 't-owner' },
        ...{ mintedInExchangeId: 'plant', mintedSeq: 1 },
      },
    ],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  } as unknown as KernelInputSnapshotV1
  const intake = liveIntakeOf(() => snapshot, 'run')
  assert.ok(intake.kind === 'live_effect', JSON.stringify(intake))
  assert.equal(liveIntakeHintOf(intake), MOVE_ON, 'the hint never depends on it')
  const { recordedRefusal: r } = intake
  if (r === null) return MOVE_ON
  return `recorded ${r.actor} getting ${r.status} on ${r.method} ${r.path} (while ${r.servedTo} got ${r.servedStatus})`
}
const item = (seq: number, who: string, status: number, over: Partial<KisFact> = {}): KisFact =>
  fact(`item-${seq}`, seq, who, '/items/7', status, status === 200 ? LISTED.items[0] : {}, over)

describe('which recorded refusal bears on the probe', () => {
  test('the owner served and the actor refused, in either order', () => {
    const named = /recorded actor getting 403 on GET \/items\/7 \(while owner got 200\)/
    assert.match(hintOf(item(2, 'owner', 200), item(3, 'actor', 403)), named)
    assert.match(hintOf(item(2, 'actor', 403), item(3, 'owner', 200)), named)
  })

  test('a differently named route whose served answer shows the same planted value', () => {
    const at = (seq: number, who: string, status: number) =>
      fact(`doc-${seq}`, seq, who, '/documents/88', status, status === 200 ? { t: CANARY } : {})
    assert.match(hintOf(at(2, 'owner', 200), at(3, 'actor', 404)), /404 on GET \/documents\/88/)
  })

  const other = (path: string, body: unknown) => [
    fact('other-served', 2, 'owner', path, 200, body),
    fact('other-refused', 3, 'actor', path, 404, {}),
  ]
  const silent: Readonly<Record<string, readonly KisFact[]>> = {
    'nothing recorded': [],
    'a dead route': [item(2, 'owner', 404), item(3, 'actor', 404)],
    'an unrelated resource': other('/teams/7', { id: 7 }),
    'an item the answer never listed': other('/items/8', { id: 8 }),
    'an id that is only a count in the answer': other('/items/3', { id: 3 }),
    'a role page naming no object': other('/settings', { plan: 'team' }),
    'a refusal of another persona': [item(2, 'owner', 200), item(3, 'peer', 403)],
    'a read served to anonymous alone': [
      item(2, 'anonymous', 200, { isAnonymous: true, actorPersona: null }),
      item(3, 'actor', 403),
    ],
    'a refusal the actor got past': [
      ...[item(2, 'owner', 200), item(3, 'actor', 403)],
      item(4, 'actor', 200),
    ],
    'a 401': [item(2, 'owner', 200), item(3, 'actor', 401)],
    'a refusal under a doubted session': [
      item(2, 'owner', 200),
      item(3, 'actor', 403, { sessionDoubt: true }),
    ],
    'another origin': [
      item(2, 'owner', 200, { origin: 'http://other.test' }),
      item(3, 'actor', 403, { origin: 'http://other.test' }),
    ],
    'two states': [
      item(2, 'owner', 200, { stateUniverse: { kind: 'fork', forkId: 'f1' } }),
      item(3, 'actor', 403),
    ],
    'a write between the two answers': [
      item(2, 'owner', 200),
      fact('edit', 3, 'owner', '/items/7', 200, {}, { method: 'DELETE' }),
      item(4, 'actor', 404),
    ],
  }
  for (const [name, recorded] of Object.entries(silent))
    test(`none is carried: ${name}`, () => {
      assert.equal(hintOf(...recorded), MOVE_ON)
    })
})

describe('of several recorded refusals, the one closest to the record is named', () => {
  const EXPORT = fact('probe', 9, 'actor', '/export', 200, LISTED)
  /** `path` served to the owner and refused to the actor. */
  const withheld = (seq: number, path: string, body: unknown): readonly KisFact[] => [
    fact(`served-${seq}`, seq, 'owner', path, 200, body),
    fact(`refused-${seq}`, seq + 1, 'actor', path, 403, {}),
  ]
  const entry = (seq: number) => withheld(seq, '/api/items/42', LISTED.items[0])
  const pathIn = (recorded: readonly KisFact[]): string | undefined =>
    hintOfProbe(EXPORT, recorded).split(' on GET ')[1]?.split(' (while', 1)[0]

  for (const container of ['/api/items', '/api/items?workspace=3', '/api'])
    test(`the entry, not its container ${container}, in either order`, () => {
      assert.equal(pathIn([...withheld(2, container, LISTED), ...entry(4)]), '/api/items/42')
      assert.equal(pathIn([...entry(2), ...withheld(4, container, LISTED)]), '/api/items/42')
    })

  test('of two nested entries, the inner one', () => {
    const inner = '/workspaces/3/items/42'
    const outer = withheld(2, '/workspaces/3', LISTED)
    assert.equal(pathIn([...outer, ...withheld(4, inner, LISTED.items[0])]), inner)
  })

  test('a container refusal stands where the entry has none that counts', () => {
    const container = '/api/items?workspace=3'
    const dead = fact('dead', 4, 'actor', '/api/items/42', 404, {})
    assert.equal(pathIn([...withheld(2, container, LISTED), dead]), container)
  })
})

test('a capsule that cannot be read warns with its redacted cause and stays unread', async () => {
  const warned = new Promise<Error>(resolve => {
    const listen = (w: Error & { code?: string }): void => {
      if (w.code !== 'KOVO_LIVE_INTAKE') return
      process.off('warning', listen)
      resolve(w)
    }
    process.on('warning', listen)
  })
  const bearer = 'Bearer abcdefghijklmnopqrstuvwxyz0123456789'
  const intake = liveIntakeOf(() => {
    throw new RangeError(
      `Invalid array length for ${CANARY} under ${bearer} ${'long body '.repeat(500)}\n at /second/line.ts:1:1`,
    )
  }, 'run')
  assert.deepEqual(intake, { kind: 'unread' })
  const { message } = await warned
  assert.match(message, /\(RangeError: Invalid array length for /)
  assert.match(message, / at recorded-refusal-tier1-hint\.test\.ts:\d+:\d+\)$/)
  for (const hidden of [CANARY, bearer.slice(7), 'line.ts:1:1', 'long body '.repeat(50)])
    assert.ok(!message.includes(hidden), message)
})

test('a planted value in the refused path is never shown', () => {
  const recordedRefusal = {
    refusedExchangeId: 'r',
    actor: 'actor',
    status: 404,
    method: 'GET',
    path: `/items/${CANARY}`,
    servedTo: 'owner',
    servedStatus: 200,
  }
  const shown = (exchanges: readonly unknown[]): string => {
    const state = { exchanges, mints: new Map(), mathChallenges: [] }
    const intake: LiveIntake = {
      kind: 'live_effect',
      effect: {
        kind: 'disclosure',
        probeExchangeId: 'probe',
        bearing: { kind: 'principal', mint: 'counterparty' },
        carrier: { kind: 'decoded_leaves', leafCount: 1 },
      },
      bearing: 'wire_only',
      recordedRefusal,
    }
    return liveIntakeHintOf(shownIntakeOf(intake, state as unknown as RoundState))
  }
  const own = { exchangeId: 'r', origin: 'http://app.test', rawRequestUrl: '/items/MINT_1?x=1' }
  for (const exchanges of [[own], []]) assert.equal(shown(exchanges), MOVE_ON)
})
