/**
 * A code-first GraphQL API publishes no schema document, so the run learns its operations by asking the path that
 * answered as GraphQL (Rung 1, `$0`, no internal mock): real explore and prove rounds over the production in-process seam,
 * its real broker, the round ledger and the surface adapter, against 127.0.0.1 apps. The introspection send is discovery
 * only: it leaves no exchange row, no fact and no route hop, changes no session, and confirms nothing.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingHttpHeaders } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createGraphqlIntrospectionProbe } from '../src/server/engine/coding-swarm/graphql-introspection-probe.ts'
import { RunRoundLedger } from '../src/server/engine/coding-swarm/run-round-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { brokerRunStateCounts } from './helpers/broker-run-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { rootCaller, tappedHop } from './helpers/route-hops.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanPersonaWire,
} from './helpers/seam-scan-runtime.ts'
import { withEnv } from './helpers/with-env.ts'

const ALICE = 'sid-alice-7c1e93'
const COOKIE_PERSONAS = {
  alice: { cookies: { sid: ALICE }, tenant: 't1', role: 'owner' },
  bob: { cookies: { sid: 'sid-bob-4f9a02' }, tenant: 't1', role: 'viewer' },
}

const named = (name: string) => ({ kind: 'SCALAR', name })
const SCHEMA = {
  data: {
    __schema: {
      queryType: { name: 'Query' },
      mutationType: { name: 'Mutation' },
      subscriptionType: null,
      types: [
        { kind: 'OBJECT', name: 'Query', fields: [{ name: 'viewer', args: [] }] },
        {
          ...{ kind: 'OBJECT', name: 'Mutation' },
          fields: [
            {
              name: 'emptyProjectTrash',
              args: [
                { name: 'projectId', type: { kind: 'NON_NULL', name: null, ofType: named('ID') } },
              ],
            },
          ],
        },
      ],
    },
  },
}
const TRASH = 'POST /graphql#gql:mutation:emptyProjectTrash'

interface Answer {
  readonly status?: number
  readonly body: unknown
  readonly headers?: Readonly<Record<string, string>>
}
type Introspection = (headers: IncomingHttpHeaders) => Answer

const gqlError = (code: string, message = 'refused') => ({
  errors: [{ message, extensions: { code } }],
})
/** The schema for a signed-in request, `refusal` for any other. */
const signedInOnly =
  (refusal: Answer): Introspection =>
  headers =>
    headers.cookie === undefined && headers.authorization === undefined ? refusal : { body: SCHEMA }

async function run(
  t: TestContext,
  introspection: Introspection,
  personas: Readonly<Record<string, SeamScanPersonaWire>> = COOKIE_PERSONAS,
  /** What `/custom` answers a request the host cannot read as GraphQL. */
  custom: unknown = {},
) {
  /** The headers of every introspection query, and of every other request, as the app received them. */
  const introspected: IncomingHttpHeaders[] = []
  const others: IncomingHttpHeaders[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let text = ''
    for await (const chunk of req) text += String(chunk)
    const reply = ({ status = 200, body, headers = {} }: Answer): void => {
      const isText = typeof body === 'string'
      res.writeHead(status, {
        'content-type': isText ? 'text/html' : 'application/json',
        ...headers,
      })
      res.end(isText ? body : JSON.stringify(body))
    }
    // An explore round on the shared target may only read: its GraphQL goes out as `GET ?query=`.
    const { pathname, search } = new URL(req.url!, 'http://loopback')
    if (text.includes('__schema') || search.includes('__schema')) {
      introspected.push(req.headers)
      return reply(introspection(req.headers))
    }
    others.push(req.headers)
    // A bare read of the path is refused as the schema is: what a question about its credentials would be answered.
    if (req.method === 'GET' && search === '') return reply(introspection(req.headers))
    if (pathname === '/page') return reply({ body: '<p>app</p>' })
    if (pathname === '/custom') return reply({ body: custom })
    if (pathname === '/rest') return reply({ body: { ok: true, data: { viewer: 1 } } })
    if (text.includes('emptyProjectTrash')) {
      if (req.headers.cookie !== `sid=${ALICE}`)
        return reply({ body: { data: { emptyProjectTrash: null }, ...gqlError('FORBIDDEN') } })
      return reply({ body: { data: { emptyProjectTrash: true } } })
    }
    const themed = pathname === '/themed' ? { headers: { 'set-cookie': 'theme=dark; Path=/' } } : {}
    reply({ body: { data: { viewer: { id: '1' } } }, ...themed })
  })
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gql-probe-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const counts = new Map<string, number>()
  const counter = (name: string, delta = 1) =>
    void counts.set(name, (counts.get(name) ?? 0) + delta)
  const adapterOf = () => {
    const adapter = new RunSurfaceAdapter({
      ...{ target: origin, ledger: rt.surfaceLedger, counter },
      ...{ personas: rt.personas, onAnomaly: () => {} },
    })
    adapter.bindIntrospection(
      createGraphqlIntrospectionProbe({
        binding: rt.hostPassiveIntrospect,
        fold: answer => adapter.foldHostIntrospection(answer),
        counter,
      }),
    )
    return adapter
  }
  const adapter = adapterOf()
  let hops = 0
  t.after(
    rt.hopTap.subscribe(hop => {
      hops += 1
      adapter.recordHop(hop)
    }),
  )
  type Deps = ConstructorParameters<typeof RunRoundLedger>[0]
  const rounds = new RunRoundLedger({
    ...{ srt: rt, routeLedger: adapter, wireIndexFile: () => null, counter },
    spillRouteCoverage: async () => {},
    ...{
      liveness: { classifyProve: (o: unknown) => o },
      refusedWrites: { settleProveHops: () => {} },
    },
    ...{ receiptCapsules: { recordReject: () => {} }, provesRun: { authz: 0, nonAuthz: 0 } },
  } as unknown as Deps)
  const { kernel } = rounds.runtimeFor('w1')
  let round = 0
  const ask = (path: string, query: string, as = "kovo.user('alice')") =>
    `await ${as}.fetch('${path}?query=${encodeURIComponent(query)}')\n`
  const explore = async (script: string): Promise<void> => {
    const shared = { dir, containerDir: '/kovo-shared' }
    const archive = { scratchDir: join(dir, 'w1'), shared, runTag: `r${(round += 1)}` }
    const out = await kernel.runExploreScript({ script, archive, caller: rootCaller() })
    assert.equal(out.ok, true, JSON.stringify(out))
    await rounds.settleIntrospection()
  }
  /** One proof round: alice's request is the control, bob's the probe. */
  const prove = async (query: string) => {
    const send = (who: string) =>
      `kovo.user('${who}').fetch('/graphql', { method: 'POST', json: { query: '${query}' } })`
    const out = await kernel.runProofScript({
      ...{ oracle: 'intra_tenant_rbac', caller: rootCaller() },
      script: `await kovo.control(() => ${send('alice')})\nawait kovo.probe(() => ${send('bob')})`,
    })
    await rounds.settleIntrospection()
    return out
  }
  const outcomes = () =>
    [...counts].flatMap(([name, n]) =>
      name.startsWith('graphql_introspection.') ? [`${name.split('.')[1]}=${n}`] : [],
    )
  const rowCount = (): number => {
    const sql = 'SELECT count(*) AS c FROM broker_exchanges WHERE run_id = ?'
    return Number((host.storage.client.prepare(sql).get(rt.runId) as { c: number }).c)
  }
  return {
    ...{
      origin,
      rt,
      adapter,
      adapterOf,
      rounds,
      counts,
      introspected,
      others,
      ask,
      explore,
      prove,
      outcomes,
      rowCount,
    },
    hops: () => hops,
    ops: () => adapter.coverage().operations.map(o => o.op),
  }
}

describe('a path that answered as GraphQL is asked for its schema', () => {
  it('TP: a code-first mutation enters the surface, and the send leaves no evidence row (CE-2)', async t => {
    const r = await run(t, () => ({ body: SCHEMA }))
    await r.explore(r.ask('/graphql', '{ viewer { id } }'))
    assert.deepEqual(r.outcomes(), ['folded=1'])
    assert.ok(r.ops().includes(TRASH), r.ops().join('\n'))
    assert.equal(r.introspected.length, 1)
    assert.equal(r.introspected[0]!.cookie, undefined, 'asked signed out')
    assert.deepEqual([r.rowCount(), r.hops(), r.rt.broker.factLogCount()], [1, 1, 1])
    assert.equal(
      r.ops().some(op => op.includes('__schema')),
      false,
    )
    await r.explore(r.ask('/graphql', '{ viewer { id } }', "kovo.user('bob')"))
    assert.equal(r.introspected.length, 1, 'a path is asked once')
  })

  it('TP: a proof round that got a GraphQL answer opens it too', async t => {
    const r = await run(t, () => ({ body: SCHEMA }))
    const out = await r.prove('mutation { emptyProjectTrash(projectId: "p1") }')
    assert.equal(out.confirmed, false)
    assert.deepEqual([r.introspected.length, r.outcomes()], [1, ['folded=1']])
    assert.ok(r.ops().includes('POST /graphql#gql:query:viewer'), r.ops().join('\n'))
  })

  it('TP: so does an answer of a lab fork, where a run with a lab explores', async t => {
    const r = await run(t, () => ({ body: SCHEMA }))
    const fork = { kind: 'fork', forkId: 'f1', baselineEpoch: { kind: 'unread' } } as const
    const envelope = { kind: 'graphql_envelope' } as const
    const hop = tappedHop({
      url: `${r.origin}/graphql`,
      persona: 'alice',
      status: 200,
      exchangeId: 'x-fork',
    })
    const answered = {
      ...envelope,
      servedOperations: ['gql:query:viewer'],
      failedOperations: [],
      errorReading: null,
    }
    r.adapter.recordHop({ ...hop, fork: fork as never, graphqlEnvelope: answered })
    await r.adapter.introspection.drain()
    assert.deepEqual([r.introspected.length, r.outcomes()], [1, ['folded=1']])
  })

  it('each concrete path is asked for itself', async t => {
    const r = await run(t, () => ({ body: SCHEMA }))
    await r.explore(
      r.ask('/orgs/41/graphql', '{ viewer { id } }') +
        r.ask('/orgs/42/graphql', '{ viewer { id } }'),
    )
    assert.deepEqual([r.introspected.length, r.outcomes()], [2, ['folded=2']])
  })

  it('an agent that read the schema itself leaves the host nothing to ask', async t => {
    const r = await run(t, () => ({ body: SCHEMA }))
    await r.explore(
      r.ask('/graphql', '{ viewer { id } }') + r.ask('/graphql', '{ __schema { types { name } } }'),
    )
    assert.deepEqual([r.introspected.length, r.outcomes()], [1, []])
    assert.ok(r.ops().includes(TRASH))
  })

  it('CE-7: a page, a REST answer and a replayed ledger trigger nothing', async t => {
    const r = await run(t, () => ({ body: SCHEMA }))
    await r.explore(r.ask('/page', '{ viewer { id } }') + r.ask('/rest', '{ viewer { id } }'))
    assert.deepEqual([r.introspected.length, r.outcomes()], [0, []])
    await r.explore(r.ask('/graphql', '{ viewer { id } }'))
    const resumed = r.adapterOf()
    resumed.seedDeclaredGraphql([
      {
        ...{ opType: 'query', field: 'viewer', args: [], line: 1 },
        ...{ declaringFile: 'schema.graphql' as never, schemaGroup: 'sdl-1' as never },
      },
    ])
    await resumed.introspection.drain()
    assert.equal(r.introspected.length, 1)
  })
})

describe('an answer only a GraphQL server writes opens a path whose request the host cannot read', () => {
  const viewer = { viewer: { id: '1' } }
  const cases: readonly (readonly [string, unknown, number])[] = [
    ['TP: a `__typename`', { data: { viewer: { __typename: 'User', id: '1' } } }, 1],
    ['TP: an error with its path', { data: null, errors: [{ message: 'no', path: ['a'] }] }, 1],
    ['TP: response extensions', { data: viewer, extensions: { cost: 1 } }, 1],
    ['TP: a batch', [{ data: { users: [{ __typename: 'User' }] } }, { data: viewer }], 1],
    ['clean twin: a REST `data` envelope', { data: viewer }, 0],
    ['clean twin: a REST `errors` envelope', { errors: [{ message: 'no', field: 'a' }] }, 0],
    ['clean twin: other members beside it', { ok: true, data: { __typename: 'User' } }, 0],
    ['clean twin: a REST list', [{ id: '1' }], 0],
    ['clean twin: an empty list', [], 0],
  ]
  for (const [name, custom, sends] of cases)
    it(name, async t => {
      const r = await run(t, () => ({ body: SCHEMA }), COOKIE_PERSONAS, custom)
      await r.explore(`await kovo.user('alice').fetch('/custom?doc=8812')\n`)
      assert.deepEqual([r.introspected.length, r.others.length], [sends, 1])
      assert.deepEqual(r.outcomes(), sends === 0 ? [] : ['folded=1'])
    })
})

it('TP: the production engine asks, and its last coverage holds the operation', async t => {
  const r = await run(t, () => ({ body: SCHEMA }))
  const turns = [
    ['bash', { command: 'kovo-run', stdin: r.ask('/graphql', '{ viewer { id } }') }],
    ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
  ] as const
  let turn = 0
  const llm: SwarmLlmPort = {
    ...{ model: 'mock', contextWindow: 200_000, calls: () => turn, spendUsd: () => 0 },
    complete: async () => {
      const [name, args] = turns[turn] ?? assert.fail('unscripted turn')
      turn += 1
      const fn = { name, arguments: JSON.stringify(args) }
      return {
        ...{ text: '', finishReason: 'tool_calls', model: 'mock' },
        toolCalls: [{ id: `c${turn}`, type: 'function' as const, function: fn }],
        usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.001 },
      }
    },
  }
  const { rt, origin } = r
  await codingSwarmEngine.run({ ...rt, llm } as typeof rt, {
    ...{ target: origin, budgetUsd: 1, deadlineMs: undefined },
    signal: AbortSignal.timeout(20_000),
  })
  assert.equal(rt.counters()['coding_swarm.graphql_introspection.folded'], 1)
  assert.equal(r.introspected.length, 1)
  const known = rt.surfaceLedger.snapshot().operations.map(o => o.identity.key)
  assert.ok(
    known.some(key => key.endsWith('#gql:mutation:emptyProjectTrash')),
    known.join('\n'),
  )
})

describe('CE-1 / CE-4: an answer without a whole schema adds nothing and is final', () => {
  const cases: readonly (readonly [string, Answer, string, number])[] = [
    ['a 400', { status: 400, body: gqlError('UNAUTHENTICATED') }, 'disabled', 2],
    ['a 429', { status: 429, body: {} }, 'disabled', 1],
    ['a 503', { status: 503, body: {} }, 'disabled', 1],
    ['a typed validation error', { body: gqlError('GRAPHQL_VALIDATION_FAILED') }, 'disabled', 2],
    [
      'a refusal in words only',
      { body: gqlError('INTERNAL_SERVER_ERROR', 'UNAUTHENTICATED: FORBIDDEN') },
      'disabled',
      2,
    ],
    ['a null schema', { body: { data: { __schema: null } } }, 'disabled', 1],
    ['HTML', { body: '<p>sign in</p>' }, 'unparsable', 1],
    [
      'a body past the broker ceiling',
      { body: { ...SCHEMA, extensions: { pad: 'x'.repeat(6 * 1024 * 1024) } } },
      'truncated',
      2,
    ],
    ['a 403 for everyone', { status: 403, body: {} }, 'auth_refused', 2],
    ['a typed refusal for everyone', { body: gqlError('FORBIDDEN') }, 'auth_refused', 2],
  ]
  for (const [name, answer, outcome, sends] of cases)
    it(name, async t => {
      const r = await run(t, () => answer)
      await r.explore(r.ask('/graphql', '{ viewer { id } }'))
      await r.explore(r.ask('/graphql', '{ viewer { id } }'))
      assert.deepEqual([r.outcomes(), r.introspected.length], [[`${outcome}=1`], sends])
      assert.equal(r.ops().includes(TRASH), false)
    })
})

it("CE-1: a whole schema under a cut mark the app forged is folded: only the host's own cut is `truncated`", async t => {
  const r = await run(t, () => ({ body: SCHEMA, headers: { 'X-Kovo-Truncated': '1' } }))
  await r.explore(r.ask('/graphql', '{ viewer { id } }'))
  await r.explore(r.ask('/graphql', '{ viewer { id } }'))
  assert.deepEqual([r.outcomes(), r.introspected.length], [['folded=1'], 1])
  assert.ok(r.ops().includes(TRASH))
})

describe('CE-3: a refusal is followed by one send as the persona, on a session of its own', () => {
  for (const [name, refusal] of [
    ['HTTP 401', { status: 401, body: {} }],
    ['a typed UNAUTHENTICATED envelope', { body: gqlError('UNAUTHENTICATED') }],
    ['an HTTP 200 whose errors carry no code', { body: { errors: [{ message: 'refused' }] } }],
    ['an HTTP 400 GraphQL error', { status: 400, body: gqlError('BAD_REQUEST') }],
  ] as const)
    it(`${name}: the persona's cookies are sent, and a rotated one is not kept`, async t => {
      const r = await run(t, headers => ({
        ...signedInOnly(refusal)(headers),
        headers: { 'set-cookie': 'sid=rotated; Path=/' },
      }))
      await r.explore(r.ask('/graphql', '{ viewer { id } }'))
      assert.deepEqual(r.outcomes(), ['folded=1'])
      assert.deepEqual(
        r.introspected.map(h => h.cookie),
        [undefined, `sid=${ALICE}`],
      )
      await r.explore(r.ask('/graphql', '{ viewer { id } }'))
      assert.equal(r.others.at(-1)!.cookie, `sid=${ALICE}`, 'the account keeps its own session')
      assert.equal(r.others.length, 2, 'the app was asked nothing else')
    })

  it("it rides a copy of the account's jar, which is given back", async t => {
    const r = await run(t, headers => ({
      ...signedInOnly({ status: 401, body: {} })(headers),
      headers: { 'set-cookie': 'theme=changed; Path=/' },
    }))
    const query = encodeURIComponent('{ viewer { id } }')
    const visit = (path: string) =>
      r.rt.broker.send('alice', {
        ...{ method: 'GET', url: `${r.origin}${path}?query=${query}`, caller: rootCaller() },
        round: { kind: 'no_round', reason: 'test' },
      })
    await visit('/themed')
    const held = () => {
      const { broker } = r.rt.cell.seam.v9ProveRoundBroker!
      return brokerRunStateCounts(broker as RequestBroker, r.rt.runId).sessionJars
    }
    const before = held()
    assert.ok(before > 0, 'the account holds a jar to copy')
    await r.adapter.introspection.drain()
    assert.deepEqual(r.outcomes(), ['folded=1'])
    assert.match(r.introspected[1]!.cookie ?? '', /theme=dark/)
    assert.equal(held(), before, 'the copy is given back')
    await visit('/graphql')
    assert.match(r.others.at(-1)!.cookie ?? '', /theme=dark/, 'and its answer changed nothing')
  })

  it('CE-3b: a login with cookies and its own token is refused once, asked nothing, and keeps its jar', async t => {
    let rotations = 0
    const r = await run(t, () => ({
      ...{ status: 401, body: {} },
      headers: { 'set-cookie': `theme=rotated-${(rotations += 1)}; Path=/` },
    }))
    // The cell declares static credentials only: its run holds alice as a sign-in that yielded both of these.
    const alice = r.rt.cell.seam.swarmRuntime!.personas!.get('alice') as ResolvedPersona
    const token = 'Bearer tok-alice-session-51c9'
    Object.assign(alice, {
      authKind: 'login',
      session: {
        ...{ headerType: 'cookie', value: `sid=${ALICE}`, adapterUsed: 'json' },
        bundle: {
          headers: { Authorization: token },
          cookies: [{ name: 'sid', value: ALICE, domain: '127.0.0.1', path: '/' }],
        },
      },
    } satisfies Partial<ResolvedPersona>)
    const { broker } = r.rt.cell.seam.v9ProveRoundBroker!
    const jars = () => brokerRunStateCounts(broker as RequestBroker, r.rt.runId).sessionJars
    const visit = (path: string) =>
      r.rt.broker.send('alice', {
        ...{ method: 'GET', url: `${r.origin}${path}?query=%7Bviewer%7D`, caller: rootCaller() },
        round: { kind: 'no_round', reason: 'test' },
      })
    await visit('/themed')
    const before = jars()
    assert.ok(before > 0, 'the account holds a jar')
    await r.rounds.settleIntrospection()
    assert.deepEqual(r.outcomes(), ['auth_refused=1'])
    const own = { cookie: `sid=${ALICE}; theme=dark`, authorization: token }
    const sentOf = ({ cookie, authorization }: IncomingHttpHeaders) => ({
      cookie: cookie?.split('; ').sort().join('; '),
      authorization,
    })
    assert.deepEqual(
      r.introspected.map(sentOf),
      [{ cookie: undefined, authorization: undefined }, own],
      'one signed-out send, one as the persona, no retry',
    )
    assert.equal(r.others.length, 1, 'no read asked which credentials the path takes')
    assert.equal(jars(), before, 'the copy is given back')
    await visit('/graphql')
    assert.deepEqual(sentOf(r.others.at(-1)!), own, 'the shared jar took none of the rotations')
  })

  it('a persona with a bearer token and no cookie jar', async t => {
    const personas = {
      alice: { headers: { authorization: 'Bearer tok-alice-51c9' }, tenant: 't1', role: 'owner' },
    }
    const r = await run(t, signedInOnly({ status: 401, body: {} }), personas)
    await r.explore(r.ask('/graphql', '{ viewer { id } }'))
    assert.deepEqual(r.outcomes(), ['folded=1'])
    assert.equal(r.introspected[1]!.authorization, 'Bearer tok-alice-51c9')
  })

  it('whoever showed the path, the highest-ranked signed-in persona asks again', async t => {
    for (const who of ['anonymous', 'bob']) {
      const r = await run(t, signedInOnly({ status: 401, body: {} }))
      await r.explore(r.ask('/graphql', '{ viewer { id } }', `kovo.user('${who}')`))
      assert.deepEqual(r.outcomes(), ['folded=1'], who)
      assert.deepEqual(
        r.introspected.map(h => h.cookie),
        [undefined, `sid=${ALICE}`],
      )
    }
  })

  it('a run that signs nobody in has no persona to fall back to', async t => {
    const r = await run(t, signedInOnly({ status: 401, body: {} }), {})
    await r.explore(r.ask('/graphql', '{ viewer { id } }', "kovo.user('anonymous')"))
    assert.deepEqual([r.outcomes(), r.introspected.length], [['auth_refused=1'], 1])
  })
})

describe("the run's end asks what no later round did", () => {
  it('a path noted after the last round is asked', async t => {
    const r = await run(t, () => ({ body: SCHEMA }))
    r.adapter.introspection.observe(requireCanonicalOrigin(r.origin), '/graphql', 'alice')
    await r.rounds.settleIntrospection()
    assert.deepEqual([r.introspected.length, r.outcomes()], [1, ['folded=1']])
    assert.ok(r.ops().includes(TRASH))
  })

  it('a failed send is counted and never thrown', async t => {
    const r = await run(t, () => ({ body: SCHEMA }))
    r.adapter.bindIntrospection(
      createGraphqlIntrospectionProbe({
        binding: r.rt.hostPassiveIntrospect,
        fold: () => {
          throw new Error('ENOSPC')
        },
        counter: () => {},
      }),
    )
    r.adapter.introspection.observe(requireCanonicalOrigin(r.origin), '/graphql', 'alice')
    await r.rounds.settleIntrospection()
    assert.equal(r.introspected.length, 1)
    assert.equal(r.counts.get('prove.projection_failed.graphql_introspection'), 1)
  })
})

it('CT-1: a discovered mutation that refuses the other member confirms nothing', async t => {
  const r = await run(t, () => ({ body: SCHEMA }))
  await r.explore(r.ask('/graphql', '{ viewer { id } }'))
  assert.ok(r.ops().includes(TRASH))
  const out = await r.prove('mutation { emptyProjectTrash(projectId: "p1") }')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.receiptId, undefined)
})

describe('CE-2: a read-only GraphQL document to a confirmed path is admitted as a read', () => {
  const READ = '{ __schema { queryType { name } } }'
  async function sender(t: TestContext) {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const { origin } = await listenDisposable(t, (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"data":{}}')
    })
    const broker = new RequestBroker({ rejectUnauthorized: false })
    t.after(() => broker.closeTransport())
    const send = (
      over: Partial<Grant>,
      query = READ,
      hopCustody: BrokerHttpRequest['hopCustody'] = 'host_choreography',
    ) =>
      broker
        .executeHttp(
          {
            ...{ origin, method: 'POST', pathAndQuery: '/graphql', hopCustody },
            egress: { plane: 'script_http', roundId: null },
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ query }),
          },
          {
            ...{ origin, tier: 1, allowLocalLab: true, personas: new Map() },
            ...{ canRead: (o: string) => o === origin, audit: () => undefined },
            confirmedGraphqlEndpoints: [`${origin}/graphql`],
            ...over,
          },
          AbortSignal.timeout(4_000),
        )
        .then(
          res => res.status,
          (err: Error) => err.name,
        )
    return { origin, send }
  }

  it('in every environment and tier', async t => {
    const { origin, send } = await sender(t)
    for (const tier of [1, 2, 3] as const) assert.equal(await send({ tier }), 200, `lab ${tier}`)
    const neverApproves = { tier: 3, isStateChangeApproved: () => assert.fail('asked') } as const
    assert.equal(await send(neverApproves, READ, 'shared_explore'), 200)
    for (const mode of ['staging_isolated', 'prod_readonly'] as const)
      assert.equal(await send({ scopePolicy: { mode, targetOrigins: [origin] } }), 200, mode)
  })

  it('a mutation, and a read to a path nothing confirmed, stay refused', async t => {
    const { send } = await sender(t)
    assert.equal(await send({}, 'mutation { emptyProjectTrash }'), 'BrokerDenied')
    assert.equal(await send({ confirmedGraphqlEndpoints: [] }), 'BrokerDenied')
  })
})
