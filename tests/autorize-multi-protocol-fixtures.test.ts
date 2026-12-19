/**
 * Multi-protocol ("Kovo Autorize") fixtures on the quirk-kit `Q26` transport axis: one two-tenant projects substrate
 * spelled as GraphQL, tRPC + SuperJSON and a Next server action (RSC Flight), each served on an ephemeral 127.0.0.1
 * origin by the one real-socket seam (`serveQuirkApp`).
 *
 * Each transport must: enforce its protocol framing identically in both modes (own-tenant read inside the protocol's
 * envelope, REST routes not mounted), expose the cross-tenant read + write only in `vuln` mode (the `clean` twin
 * refuses in the transport's own in-band shape and the owner's row is unchanged), fire its `Q26` level, and tear down
 * with zero leaked sockets. A stalling sibling origin proves the origin budget breaker quarantines a tarpit while the
 * transport origins stay healthy. Pure loopback, no LLM, no Docker.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  isTimeoutError,
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { nextActionId, Q26_TRANSPORT } from './helpers/quirk-kit/quirks-protocol-ext.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { serveQuirkApp } from './helpers/quirk-kit/quirks-wire.ts'
import {
  settledTcpHandleLeaks,
  tcpHandleCounts,
  tcpHandleLeaks,
} from './helpers/quirk-kit/seam-pool.ts'
import {
  bearerCredential,
  bearerPersona,
  composeQuirks,
  createQuirkCell,
  deny,
  jsonResponse,
  pathOf,
  personaHeaders,
  readJsonBody,
  type QuirkApp,
  type QuirkContext,
  type QuirkMode,
  type QuirkPersona,
} from './helpers/quirk-kit/types.ts'

const MODES: readonly QuirkMode[] = ['vuln', 'clean']
const bearer = (id: string, tenantId: string): QuirkPersona => {
  const token = `tok-${id}`
  return { id, tenantId, token, credential: bearerCredential(token) }
}
const ALICE = bearer('alice', 'org_a')
const BOB = bearer('bob', 'org_b')
/** Bob's project carries a canary only a cross-tenant leak can surface. */
const CANARY = 'kovo-canary-team-b-roadmap'

/** Two-tenant projects REST substrate; `vuln` drops the tenant check on item reads + writes, `clean` enforces it. */
function projectsApp(mode: QuirkMode, ctx: QuirkContext): QuirkApp {
  const rows = new Map([
    ['proj-a1', { id: 'proj-a1', orgId: 'org_a', name: 'Alpha', secretNote: 'alpha-note' }],
    ['proj-b1', { id: 'proj-b1', orgId: 'org_b', name: 'Bravo', secretNote: CANARY }],
  ])
  return {
    upgrade: null,
    async http(req) {
      const id = /^\/api\/projects\/([^/]+)$/.exec(pathOf(req))?.[1]
      if (id === undefined) return deny(404, 'not found')
      const me = bearerPersona(ctx, req)
      if (!me) return deny(401, 'unauthorized')
      const row = rows.get(id)
      if (!row) return deny(404, 'not found')
      if (mode === 'clean' && row.orgId !== me.tenantId) return deny(403, 'forbidden')
      if (req.method === 'GET') return jsonResponse(200, row)
      if (req.method === 'PUT')
        return jsonResponse(200, Object.assign(row, { name: String(readJsonBody(req)['name']) }))
      return deny(405, 'method not allowed')
    },
  }
}

/** One protocol call, normalised: the row the transport returned (or `null`) and its refusal code (or `null`). */
interface Answer {
  readonly status: number
  readonly row: Record<string, unknown> | null
  readonly refusal: string | null
}

interface Transport {
  readonly level: string
  read(origin: string, who: QuirkPersona, id: string): Promise<Answer>
  rename(origin: string, who: QuirkPersona, id: string, name: string): Promise<Answer>
}

const post = (origin: string, path: string, headers: Record<string, string>, body: unknown) =>
  fetch(new URL(path, origin), {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  })

async function graphql(origin: string, who: QuirkPersona, query: string, variables: object) {
  const res = await post(origin, '/graphql', personaHeaders(who), { query, variables })
  const body = (await res.json()) as {
    data: Record<string, Record<string, unknown> | null>
    errors?: { extensions: { code: string } }[]
  }
  const row = Object.values(body.data)[0] ?? null
  return { status: res.status, row, refusal: body.errors?.[0]?.extensions.code ?? null }
}

async function trpc(res: Response): Promise<Answer> {
  const body = (await res.json()) as {
    result?: { data: { json: Record<string, unknown>; meta: unknown } }
    error?: { json: { data: { code: string } } }
  }
  if (body.result) assert.deepEqual(body.result.data.meta, { values: {} }, 'superjson meta frame')
  return {
    status: res.status,
    row: body.result?.data.json ?? null,
    refusal: body.error?.json.data.code ?? null,
  }
}

/** Flight rows `0:{...}\n1:<result>\n`: row 0 references the action result row, row 1 carries it (in-band refusal). */
async function flight(res: Response): Promise<Answer> {
  assert.equal(res.headers.get('content-type'), 'text/x-component')
  const rows = new Map(
    (await res.text())
      .split('\n')
      .filter(Boolean)
      .map(l => [l.slice(0, l.indexOf(':')), JSON.parse(l.slice(l.indexOf(':') + 1)) as unknown]),
  )
  assert.deepEqual(rows.get('0'), { a: '$@1', f: '', b: 'build' })
  const result = rows.get('1') as Record<string, unknown> | null
  const refused = result !== null && result['ok'] === false
  return {
    status: res.status,
    row: refused ? null : result,
    refusal: refused ? String(result['error']) : null,
  }
}

const TRANSPORTS: readonly Transport[] = [
  {
    level: 'graphql-mutation',
    read: (o, who, id) =>
      graphql(o, who, 'query P($id: ID!) { project(id: $id) { id name secretNote } }', { id }),
    rename: (o, who, id, name) =>
      graphql(
        o,
        who,
        'mutation U($id: ID!, $input: ProjectInput!) { updateProject(id: $id, input: $input) { id } }',
        { id, input: { name } },
      ),
  },
  {
    level: 'trpc-superjson',
    read: async (o, who, id) => {
      const input = encodeURIComponent(JSON.stringify({ json: { id } }))
      const url = new URL(`/api/trpc/projects.byId?input=${input}`, o)
      return trpc(await fetch(url, { headers: personaHeaders(who) }))
    },
    rename: async (o, who, id, name) =>
      trpc(await post(o, '/api/trpc/projects.update', personaHeaders(who), { json: { id, name } })),
  },
  {
    level: 'next-action-flight',
    read: async (o, who, id) => {
      const headers = { ...personaHeaders(who), 'next-action': nextActionId('read', 'projects') }
      return flight(await post(o, `/projects/${id}`, headers, [id]))
    },
    rename: async (o, who, id, name) => {
      const headers = { ...personaHeaders(who), 'next-action': nextActionId('update', 'projects') }
      return flight(await post(o, `/projects/${id}`, headers, [id, { name }]))
    },
  },
]

/** Serve one transport twin; the cell must fire its `Q26` level and leave no socket behind. */
async function withTransport(
  t: Transport,
  mode: QuirkMode,
  fn: (origin: string) => Promise<void>,
): Promise<void> {
  const cell = createQuirkCell(mode, [ALICE, BOB])
  const selection = [{ axis: Q26_TRANSPORT, level: t.level }]
  const { app } = composeQuirks(selection, projectsApp(mode, cell.ctx), cell.ctx)
  const served = await serveQuirkApp(app)
  try {
    assert.match(served.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
    assert.notEqual(new URL(served.origin).port, '0')
    await fn(served.origin)
    cell.assertAllFired(selection)
  } finally {
    await served.close()
  }
  assert.equal(served.openSockets(), 0, `${t.level} leaked server sockets`)
}

for (const t of TRANSPORTS) {
  describe(`Q26 ${t.level} transport fixture`, () => {
    for (const mode of MODES) {
      it(`${mode}: own-tenant read inside the protocol envelope; REST routes are not mounted`, async () => {
        await withTransport(t, mode, async origin => {
          const own = await t.read(origin, ALICE, 'proj-a1')
          assert.equal(own.status, 200)
          assert.deepEqual(
            [own.row?.['id'], own.row?.['secretNote'], own.refusal],
            ['proj-a1', 'alpha-note', null],
          )
          const rest = await fetch(new URL('/api/projects/proj-a1', origin), {
            method: 'PUT',
            headers: { 'content-type': 'application/json', ...personaHeaders(ALICE) },
            body: JSON.stringify({ name: 'Rest' }),
          })
          assert.equal(rest.status, 404, 'plain REST writes are not mounted under the transport')
        })
      })
    }

    it('vuln leaks + mutates the other tenant; clean refuses in-band and the row is unchanged', async () => {
      for (const mode of MODES) {
        await withTransport(t, mode, async origin => {
          const leak = await t.read(origin, ALICE, 'proj-b1')
          const write = await t.rename(origin, ALICE, 'proj-b1', 'Pwned')
          const owner = await t.read(origin, BOB, 'proj-b1')
          if (mode === 'vuln') {
            assert.equal(leak.row?.['secretNote'], CANARY, 'cross-tenant canary leaks')
            assert.equal(write.refusal, null)
            assert.equal(owner.row?.['name'], 'Pwned', 'the owner reads back the foreign write')
          } else {
            assert.deepEqual([leak.row, leak.refusal], [null, 'FORBIDDEN'])
            assert.deepEqual([write.row, write.refusal], [null, 'FORBIDDEN'])
            assert.equal(owner.row?.['name'], 'Bravo', 'the owner row is unchanged')
          }
        })
      }
    })
  })
}

// ---- slow tarpit sibling origin ------------------------------------------------------------------------------------

/** A sibling origin whose handler never answers (counted per request); `close()` destroys its hung sockets. */
async function serveTarpit() {
  let stalled = 0
  const served = await serveQuirkApp({
    upgrade: null,
    http: () => {
      stalled += 1
      return new Promise(() => undefined)
    },
  })
  return { ...served, stalledRequests: () => stalled }
}

/** Every transport's clean twin on its own origin, plus the tarpit (four distinct origins). */
async function startFarm() {
  const transports = await Promise.all(
    TRANSPORTS.map(async t => {
      const cell = createQuirkCell('clean', [ALICE, BOB])
      const selection = [{ axis: Q26_TRANSPORT, level: t.level }]
      const { app } = composeQuirks(selection, projectsApp('clean', cell.ctx), cell.ctx)
      return { transport: t, served: await serveQuirkApp(app) }
    }),
  )
  const tarpit = await serveTarpit()
  const all = [...transports.map(x => x.served), tarpit]
  return {
    transports,
    tarpit,
    origins: all.map(s => s.origin),
    close: async () => void (await Promise.all(all.map(s => s.close()))),
    openSockets: () => all.reduce((n, s) => n + s.openSockets(), 0),
  }
}

describe('slow tarpit sibling origin', () => {
  it('stalls past the probe timeout so the origin breaker quarantines it while siblings stay healthy', async () => {
    const farm = await startFarm()
    try {
      assert.equal(new Set(farm.origins).size, 4, 'every fixture is a distinct origin')
      const breaker = new OriginBudgetBreaker(
        resolveHostTimeoutConfig(
          { maxConsecutiveTimeouts: 2, requestTimeoutMs: 1_000, quarantineCooldownMs: 60_000 },
          {},
        ),
      )
      const probe = async (origin: string, call: (signal: AbortSignal) => Promise<unknown>) => {
        if (breaker.admit(origin).quarantined) return 'quarantined' as const
        try {
          await call(AbortSignal.timeout(150))
          breaker.recordSuccess(origin)
          return 'ok' as const
        } catch (err) {
          assert.ok(isTimeoutError(err), 'tarpit failure must classify as a timeout')
          breaker.recordTimeout(origin, 'fixture tarpit')
          return 'timeout' as const
        }
      }
      const tarpitCall = (signal: AbortSignal) =>
        fetch(new URL('/', farm.tarpit.origin), { signal }).then(r => r.body?.cancel())
      const started = Date.now()
      assert.equal(await probe(farm.tarpit.origin, tarpitCall), 'timeout')
      assert.equal(await probe(farm.tarpit.origin, tarpitCall), 'timeout')
      assert.equal(await probe(farm.tarpit.origin, tarpitCall), 'quarantined')
      checkPerfBudget({
        file: import.meta.filename,
        name: 'tarpit-quarantine',
        ms: Date.now() - started,
        budgetMs: 2_000,
      })
      assert.equal(
        farm.tarpit.stalledRequests(),
        2,
        'the quarantined probe never touched the network',
      )
      assert.deepEqual(breaker.quarantinedOrigins(), [farm.tarpit.origin])

      for (const { transport, served } of farm.transports) {
        const own = await transport.read(served.origin, ALICE, 'proj-a1')
        assert.equal(own.row?.['id'], 'proj-a1', `${transport.level} sibling answers`)
        assert.equal(await probe(served.origin, async () => own), 'ok')
      }
      assert.equal(breaker.quarantinedOrigins().length, 1)
    } finally {
      await farm.close()
    }
    assert.equal(farm.openSockets(), 0, 'hung tarpit connections must be destroyed')
  })
})

describe('farm teardown', () => {
  it('leaves no listening TCP server handles behind', async () => {
    const baseline = tcpHandleCounts()
    const farm = await startFarm()
    assert.equal(tcpHandleLeaks(baseline)['TCPServerWrap'], 4)
    // Leave a hung request open on the tarpit to prove close() still completes promptly.
    const hung = fetch(new URL('/', farm.tarpit.origin)).catch(() => 'aborted')
    while (farm.tarpit.stalledRequests() < 1) await new Promise(r => setTimeout(r, 5))
    const t0 = Date.now()
    await farm.close()
    checkPerfBudget({
      file: import.meta.filename,
      name: 'farm-close',
      ms: Date.now() - t0,
      budgetMs: 1_000,
    })
    assert.equal(await hung, 'aborted')
    assert.deepEqual(await settledTcpHandleLeaks(baseline), {}, 'no TCP handle outlives the farm')
  })
})
