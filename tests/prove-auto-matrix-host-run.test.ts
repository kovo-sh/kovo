/**
 * Rung-1 (<5s, `$0`, loopback) pins for MATRIX-HOST-RUN (a): the host's automatic read-only planted-row matrix inside
 * an access-control proof step. Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection)
 * <- real `CodingProveHost` round -> real `HostFactLog` -> untouched kernel.
 *   a. vulnerable twin, planted rows read by the owner in a plain tenancy proof (no `kovo.matrix`): the host sweeps,
 *      collapses every leaking `(persona, row)` cell into ONE root-cause group and confirms through the kernel, also
 *      when the script's own probe missed;
 *   b. ownership-enforcing clean twin: the sweep runs and yields strict 0 confirmations;
 *   c. safety: GET-only wire, its own request allowance (truncation counted, the script's hops untouched), clean skip
 *      without planted rows and on rows whose every cell an explicit `kovo.matrix` call already settled negative;
 *   d. selection parity with the planted form: the sweep never widens an explicit `kovo.matrix` call (on a row the call
 *      admitted it re-probes only the call's leaked, unsettled cells), and a readback the planted admission rejects
 *      (several owner markers in one response, an owner marker echoed in the request) never spends the allowance.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { AUTO_MATRIX_ROUND_MAX_REQUESTS } from '../src/server/run-safety-budgets.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-3f91c2d7a4' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-8e27b4f0c1' },
  carol: { tenant: 'tenant-c', role: 'member', token: 'sess-carol-5a6d09e3b8' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** Host-planted, owner-exclusive seed markers (host marker grammar): one per planted alice row. */
const ROW_COUNT = 24
const markerOf = (i: number) => `kovo_tc_AuToMx${String(i).padStart(2, '0')}Rw7q2wE9rT5yU1`
const ROW_IDS = Array.from({ length: ROW_COUNT }, (_, i) => String(5100 + i))

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface Hit {
  readonly persona: PersonaId | 'anonymous'
  readonly method: string
  readonly path: string
}

/** Records app: `vulnerable` serves any signed-in principal any record; `clean` enforces tenant ownership (403). */
async function startApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const records = new Map(ROW_IDS.map((id, i) => [id, { tenant: 'tenant-a', note: markerOf(i) }]))
  const hits: Hit[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    hits.push({ persona, method: req.method ?? '', path: url.pathname })
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    const [, api, kind, id = ''] = url.pathname.split('/')
    if (api === 'api' && kind === 'profile') return json(200, { name: persona })
    const rec = api === 'api' && kind === 'records' ? records.get(id) : undefined
    if (!rec) return json(404, { error: 'not_found' })
    if (twin === 'clean' && PERSONAS[persona].tenant !== rec.tenant)
      return json(403, { error: 'forbidden' })
    return json(200, { id, note: rec.note })
  })
  return { origin: listener.origin, hits }
}

function resolvedPersona(id: PersonaId, origin: string, planted: boolean): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: planted && id === 'alice' ? ROW_IDS.map((_, i) => markerOf(i)) : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

function autoMatrixHost(origin: string, planted: boolean) {
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin, planted)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-auto-matrix-host-run',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `auto-matrix:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        ...custodySeedsOf(planted && id === 'alice' ? ROW_IDS.map((_, i) => markerOf(i)) : []),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters }
}

/** A plain tenancy read proof: the owner reads `rows`, then ONE tagged probe (never a `kovo.matrix` call). */
function ownerReadsScript(rows: readonly string[], probe: { persona: PersonaId; url: string }) {
  const reads = rows.map(
    (id, i) =>
      `await kovo.http('alice', { url: '/api/records/${id}'${i === 0 ? ", role: 'victimSetup'" : ''} })`,
  )
  return [
    ...reads,
    `await kovo.http('${probe.persona}', { url: '${probe.url}', role: 'probe' })`,
  ].join('\n')
}

async function prove(
  t: Pick<TestContext, 'after'>,
  opts: {
    readonly twin: 'vulnerable' | 'clean'
    readonly planted: boolean
    readonly script: string
    readonly oracle?: string
  },
) {
  const app = await startApp(t, opts.twin)
  const { host, counters } = autoMatrixHost(app.origin, opts.planted)
  const out = await host.runProofScript(
    opts.oracle === undefined
      ? { oracle: 'tenancy_canary', mode: 'read', script: opts.script }
      : { oracle: opts.oracle, script: opts.script },
  )
  const counter = (name: string) => counters.get(`coding_prove.auto_matrix.${name}`) ?? 0
  // A confirmed proof replays in a second round: every round sweeps once, so counters are compared per sweep.
  const sweeps = counter('triggered')
  return { out, app, counter, sweeps }
}

const TWO_ROWS = ROW_IDS.slice(0, 2)

describe('a) vulnerable twin: the host sweeps planted rows and confirms ONE root-cause group via the kernel', () => {
  it('a plain proof whose probe missed (wrong id) is confirmed by the same-endpoint sweep representative', async t => {
    const script = ownerReadsScript(TWO_ROWS, { persona: 'bob', url: '/api/records/9999' })
    const { out, app, counter, sweeps } = await prove(t, {
      twin: 'vulnerable',
      planted: true,
      script,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.reasonCode, 'kernel_confirmed')
    assert.deepEqual([...new Set(app.hits.map(h => h.method))], ['GET'])
    assert.equal(sweeps, 2, 'both proof rounds swept')
    // 2 planted rows x 2 other personas (bob, carol), all leaking: one root cause per sweep.
    assert.equal(counter('cells_probed'), 4 * sweeps)
    assert.equal(counter('root_cause_groups'), sweeps)
    assert.equal(counter('confirmed'), sweeps)
    assert.equal(counter('adopted'), sweeps)
    const probedRows = new Set(app.hits.filter(h => h.persona === 'carol').map(h => h.path))
    assert.deepEqual([...probedRows].sort(), TWO_ROWS.map(id => `/api/records/${id}`).sort())
  })

  it('a proof that confirms on its own is untouched: no sweep hop in either round', async t => {
    const script = ownerReadsScript(TWO_ROWS, {
      persona: 'bob',
      url: `/api/records/${TWO_ROWS[0]}`,
    })
    const { out, app, counter, sweeps } = await prove(t, {
      twin: 'vulnerable',
      planted: true,
      script,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(sweeps, 0)
    assert.equal(counter('skipped.round_confirmed'), 2)
    assert.equal(app.hits.filter(h => h.persona === 'carol').length, 0)
  })

  it('a representative confirmed on ANOTHER endpoint is counted but never adopted', async t => {
    const script = ownerReadsScript(TWO_ROWS, { persona: 'bob', url: '/api/profile/me' })
    const { out, counter, sweeps } = await prove(t, { twin: 'vulnerable', planted: true, script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(sweeps, 1)
    assert.equal(counter('root_cause_groups'), 1)
    assert.equal(counter('confirmed'), 1)
    assert.equal(counter('adopted'), 0)
    assert.match(
      String(out.hint ?? ''),
      /auto_matrix: .*leaked rows=2 probes=bob,carol kernel=confirmed/u,
    )
  })

  it('an intra-tenant RBAC round sweeps too but never adopts a read confirmation on another endpoint', async t => {
    const script = ownerReadsScript(TWO_ROWS, { persona: 'bob', url: '/api/profile/me' })
    const { out, counter, sweeps } = await prove(t, {
      twin: 'vulnerable',
      planted: true,
      script,
      oracle: 'intra_tenant_rbac',
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(sweeps, 1, JSON.stringify(out))
    assert.equal(counter('root_cause_groups'), 1)
    assert.equal(counter('confirmed'), 1, 'the kernel confirmed the representative read cell')
    assert.equal(counter('adopted'), 0)
    assert.match(String(out.hint ?? ''), /auto_matrix/)
  })
})

describe('b) ownership-enforcing clean twin: strict 0 false confirmations', () => {
  it('the sweep runs, every cross-tenant cell is denied, and nothing confirms', async t => {
    const script = ownerReadsScript(TWO_ROWS, {
      persona: 'bob',
      url: `/api/records/${TWO_ROWS[0]}`,
    })
    const { out, counter, sweeps } = await prove(t, { twin: 'clean', planted: true, script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(sweeps, 1)
    assert.equal(counter('cells_probed'), 4)
    assert.equal(counter('root_cause_groups'), 0)
    assert.equal(counter('confirmed'), 0)
    assert.match(String(out.hint ?? ''), /auto_matrix/)
  })
})

describe('c) safety invariants', () => {
  it('sends GET only and stays inside its own allowance while the script keeps every hop', async t => {
    // Clean twin: the round rejects once (no replay round), so its one sweep is read off the round's own note.
    const script = ownerReadsScript(ROW_IDS, { persona: 'bob', url: '/api/profile/me' })
    const { out, app, counter, sweeps } = await prove(t, { twin: 'clean', planted: true, script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(sweeps, 1)
    assert.deepEqual([...new Set(app.hits.map(h => h.method))], ['GET'])
    const scriptHops = app.hits.slice(0, ROW_COUNT + 1)
    assert.ok(
      scriptHops.slice(0, ROW_COUNT).every(h => h.persona === 'alice'),
      'every script read ran',
    )
    assert.deepEqual(scriptHops.at(-1), { persona: 'bob', method: 'GET', path: '/api/profile/me' })
    const sent = Number(/(\d+) read-only request/u.exec(String(out.hint))?.[1])
    assert.ok(sent > 0 && sent <= AUTO_MATRIX_ROUND_MAX_REQUESTS, `sweep sent ${sent}`)
    assert.ok(app.hits.length - (ROW_COUNT + 1) >= sent)
    assert.equal(counter('truncated.allowance_exhausted'), 1)
    assert.match(String(out.hint), /unswept \(allowance 64 requests\)/u)
    assert.equal(counter('confirmed'), 0)
  })

  it('skips cleanly when no persona has planted rows', async t => {
    const script = ownerReadsScript(TWO_ROWS, {
      persona: 'bob',
      url: `/api/records/${TWO_ROWS[0]}`,
    })
    const { out, app, counter } = await prove(t, { twin: 'vulnerable', planted: false, script })
    assert.equal(counter('skipped.no_planted_rows'), 1)
    assert.equal(counter('triggered'), 0)
    assert.equal(
      app.hits.filter(h => h.persona === 'carol').length,
      0,
      'no sweep probe reached the wire',
    )
    assert.equal(out.confirmed, false)
  })

  it('skips a row whose every cell an explicit kovo.matrix call already settled negative', async t => {
    const script =
      `await kovo.matrix({ template: { url: '/api/records/{{id}}' }, owner: 'alice', ` +
      `rows: [{ id: '${TWO_ROWS[0]}' }] })`
    // Clean twin: both explicit cells are denied, so the round settles unconfirmed and the sweep would otherwise run.
    const { out, app, counter, sweeps } = await prove(t, { twin: 'clean', planted: true, script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counter('row_explicitly_settled'), 1)
    assert.equal(counter('skipped.no_planted_readback'), 1)
    assert.equal(sweeps, 0)
    const hitsOf = (p: PersonaId) =>
      app.hits.filter(h => h.persona === p && h.path === `/api/records/${TWO_ROWS[0]}`).length
    assert.deepEqual(
      [hitsOf('bob'), hitsOf('carol')],
      [1, 1],
      'only the explicit probes reached the wire',
    )
  })
})

/** An explicit planted `kovo.matrix` call over `rows` (`probes` omitted = every other persona). */
function explicitMatrixScript(rows: readonly string[], probes?: readonly PersonaId[]) {
  const rowList = rows.map(id => `{ id: '${id}' }`).join(', ')
  const probeArg = probes === undefined ? '' : `, probes: [${probes.map(p => `'${p}'`).join(', ')}]`
  return (
    `await kovo.matrix({ template: { url: '/api/records/{{id}}' }, owner: 'alice', ` +
    `rows: [${rowList}]${probeArg} })`
  )
}

describe('d) selection parity with the planted matrix form', () => {
  it('a narrowed explicit kovo.matrix call is never widened to the personas it did not probe', async t => {
    // The script's probe set is its claim: a sweep probe of carol would settle a cell the script never asked for.
    const script = explicitMatrixScript([TWO_ROWS[0]!], ['bob'])
    const { out, app, counter, sweeps } = await prove(t, { twin: 'clean', planted: true, script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(sweeps, 0)
    assert.equal(counter('row_explicitly_settled'), 1)
    assert.equal(counter('skipped.no_planted_readback'), 1)
    const hitsOf = (p: PersonaId) =>
      app.hits.filter(h => h.persona === p && h.path === `/api/records/${TWO_ROWS[0]}`).length
    assert.deepEqual([hitsOf('bob'), hitsOf('carol')], [1, 0], 'carol never reached the wire')
  })

  it('an explicit call whose leaked cells the round left unsettled is swept and kernel-settled', async t => {
    // RBAC read round: the explicit leak never confirms the round itself, so only the sweep can settle it; its
    // same-endpoint kernel-confirmed representative stands for the read round (and its replay round sweeps again).
    const script = `${explicitMatrixScript([TWO_ROWS[0]!], ['bob'])}
await kovo.http('alice', { url: '/api/records/${TWO_ROWS[1]}' })`
    const { out, app, counter, sweeps } = await prove(t, {
      twin: 'vulnerable',
      planted: true,
      script,
      oracle: 'intra_tenant_rbac',
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(sweeps, 2, JSON.stringify(out))
    assert.equal(counter('adopted'), sweeps)
    assert.equal(counter('row_explicitly_settled'), 0)
    // The explicit row re-probes only its leaked bob cell; the script-only row gets {bob, carol}.
    assert.equal(counter('cells_probed'), 3 * sweeps)
    assert.equal(counter('root_cause_groups'), sweeps)
    assert.equal(counter('confirmed'), sweeps, 'the kernel confirmed the representative read cell')
    const carolRows = new Set(app.hits.filter(h => h.persona === 'carol').map(h => h.path))
    assert.deepEqual(
      [...carolRows],
      [`/api/records/${TWO_ROWS[1]}`],
      'the explicit row is never widened',
    )
    const bobOnExplicitRow = app.hits.filter(
      h => h.persona === 'bob' && h.path === `/api/records/${TWO_ROWS[0]}`,
    )
    assert.equal(
      bobOnExplicitRow.length,
      2 * sweeps,
      'explicit leak + its sweep re-probe, per round',
    )
  })

  it('echoed readbacks never spend the allowance the leaking row needs', async t => {
    // More rejected-at-admission readbacks than the allowance holds, ahead of the one admissible leaking row.
    const echoes = Array.from(
      { length: AUTO_MATRIX_ROUND_MAX_REQUESTS },
      (_, i) =>
        `await kovo.http('alice', { url: '/api/records/${TWO_ROWS[1]}?page=${i}&echo=${markerOf(5)}' })`,
    )
    const script = [
      ...echoes,
      `await kovo.http('alice', { url: '/api/records/${TWO_ROWS[1]}?echo=${markerOf(5)}' })`,
      `await kovo.http('alice', { url: '/api/records/${TWO_ROWS[0]}', role: 'victimSetup' })`,
      `await kovo.http('bob', { url: '/api/profile/me', role: 'probe' })`,
    ].join('\n')
    const { out, app, counter, sweeps } = await prove(t, {
      twin: 'vulnerable',
      planted: true,
      script,
    })
    assert.ok(sweeps >= 1, JSON.stringify(out))
    assert.equal(
      counter('readback_ineligible.marker_echoed_in_request'),
      (AUTO_MATRIX_ROUND_MAX_REQUESTS + 1) * sweeps,
    )
    assert.equal(counter('truncated.allowance_exhausted'), 0)
    assert.equal(counter('cells_probed'), 2 * sweeps, 'one admissible row x {bob, carol}')
    assert.equal(counter('confirmed'), sweeps)
    const sweepPaths = new Set(app.hits.filter(h => h.persona === 'carol').map(h => h.path))
    assert.deepEqual([...sweepPaths], [`/api/records/${TWO_ROWS[0]}`])
  })
})
