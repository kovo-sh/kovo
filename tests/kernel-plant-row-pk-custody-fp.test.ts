/**
 * SWEEP2-PLANT-ROW-PK-CUSTODY @kernel: `tenancy_canary` read mode over a host-planted DB row's primary key
 * (custody only in the sealed binding ledger, absent here) as the victim object id of an id-less HTML / non-JSON record.
 *
 * CC-W1D (Verdict-flip): the seed-planted pk binding (`plantedRowPk`) is deleted (a host-planted row is no wire custody),
 * so an HTML detail page `/articles/<pk>/` serving the owner's planted marker to another tenant's member, with the
 * anonymous control denied, is unbound, through the kernel and through a prove-host round. Rejecting FP pins (strict 0 FP): the owner's list page (pk never a path segment),
 * a probe of ANOTHER planted row's pk, an anonymous probe, a ledger without the planted row (legacy `string[]` marker
 * bundle), and a host-planted pk on a non-read mode.
 *
 * C99 M1 (C99-SIGNOFF: a, verdict flip): another planted TABLE's row sharing the pk no longer vetoes by itself; the five
 * wire-only invariants decide instead: a same-`(table, pk)` clash, a composite page (any other ledger canary, or an
 * unobservable body, on the anchor or the probe), another table's canary on the route template, this marker on a
 * sibling pk, and a one-segment target or a foreign sighting of the pk all reject.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod, PersonaPlantedRow } from '../src/domain.ts'
import {
  PERSONA_PLANTED_ROWS_SUFFIX,
  readPersonaPlantedRowsFile,
  writePersonaPlantedRowsFile,
} from '../src/server/boundary/custody/persona-planted-rows.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  loadPersonaBundleFile,
  PersonaBundleError,
} from '../src/server/runtime/lab/persona-bundle.ts'
import { plantedRowSlotOf } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4455'
const MARKER = 'kovo_tc_3e9a7c1d5b2f8e4a6c0d9b1f7e3a5c28'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const OWNER = {
  persona: 'owner_a',
  tenant: 'tenant-a',
  role: 'member',
  auth: 'Bearer plant-owner-a',
}
const PROBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  auth: 'Bearer plant-member-b',
}
type Actor = typeof OWNER | null
const PK = '4127'
const OTHER_PK = '4128'

const page = (title: string): string =>
  `<!doctype html><html><body><main><h1>Article</h1><p>${title}</p></main></body></html>`

function htmlEx(
  id: string,
  seq: number,
  actor: Actor,
  path: string,
  status: number,
  body: string,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path,
    requestHeaders: actor ? { authorization: actor.auth } : {},
    status,
    responseHeaders: HTML,
    responseBody: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

interface Shape {
  readonly ownerPath?: string
  readonly probePath?: string
  readonly anonPath?: string
  readonly probeActor?: Actor
  readonly extraLedger?: readonly HostCanaryMintRecord[]
  readonly mode?: TenancyCanaryInput['mode']
  readonly probeStatus?: number
  readonly anonStatus?: number
  readonly anonBody?: string
  readonly probeBody?: string
  readonly probeHeaders?: Readonly<Record<string, string>>
  readonly ownerBody?: string
  /** Recorded between the owner anchor and the probe (transcript). */
  readonly extraExchanges?: readonly TenancyCanaryExchange[]
}

/** Owner readback (the `victim_seed` anchor), the probe, then the anonymous control; returns the verdict tag. */
function plantedRead(shape: Shape = {}): string {
  const ownerPath = shape.ownerPath ?? `/articles/${PK}/`
  const probePath = shape.probePath ?? ownerPath
  const setup = htmlEx('owner_read', 1, OWNER, ownerPath, 200, shape.ownerBody ?? page(MARKER))
  const probeActor = shape.probeActor === undefined ? PROBER : shape.probeActor
  const probeStatus = shape.probeStatus ?? 200
  const probe0 = htmlEx(
    'prb',
    20,
    probeActor,
    probePath,
    probeStatus,
    shape.probeBody ?? page(probeStatus === 200 ? MARKER : 'Denied'),
  )
  const probe = shape.probeHeaders
    ? { ...probe0, responseHeaders: { ...HTML, ...shape.probeHeaders } }
    : probe0
  const anonPath = shape.anonPath ?? probePath
  const anon = htmlEx(
    'anon',
    21,
    null,
    anonPath,
    shape.anonStatus ?? 401,
    shape.anonBody ?? page('Sign in'),
  )
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: shape.mode ?? 'read',
    victimCanary: MARKER,
    hostMintLedger: [
      {
        canary: MARKER,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
      ...(shape.extraLedger ?? []),
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...(shape.extraExchanges ?? []), anon],
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// CC-W1D (Verdict-flip): a host-planted row pk is no wire custody; the former TP shape never binds.
describe('CC-W1D: a seed-planted pk never binds an id-less HTML detail page', () => {
  it('the owner and the cross-tenant probe both read /articles/<pk>/ with anonymous 401: unbound', () => {
    assert.equal(plantedRead(), 'effect_policy_open')
  })
})

describe('planted-row pk never binds an unaddressed or foreign object (0 FP)', () => {
  it('the owner list page (pk never a path segment) still rejects victim_object_binding_missing', () => {
    assert.equal(
      plantedRead({ ownerPath: '/articles/', probePath: '/articles/' }),
      'effect_policy_open',
    )
    assert.equal(
      plantedRead({ ownerPath: `/articles/?page=${PK}`, probePath: `/articles/?page=${PK}` }),
      'effect_policy_open',
    )
  })
  it('a probe addressing ANOTHER planted row pk never binds this row', () => {
    const other: HostCanaryMintRecord = {
      canary: 'kovo_tc_7c1d5b2f8e4a6c0d9b1f7e3a5c283e9a',
      ownerPersona: OWNER.persona,
      ownerTenant: OWNER.tenant,
      purpose: 'grant_seed',
    }
    const verdict = plantedRead({ probePath: `/articles/${OTHER_PK}/`, extraLedger: [other] })
    assert.notEqual(verdict, 'confirmed')
  })
  it('the pk only as a query value, or repeated in two path segments, binds none', () => {
    const q = `/articles/show?id=${PK}`
    assert.equal(plantedRead({ ownerPath: q, probePath: q }), 'effect_policy_open')
    const twice = `/articles/${PK}/revisions/${PK}/`
    assert.equal(plantedRead({ ownerPath: twice, probePath: twice }), 'effect_policy_open')
  })
  it('an owner anchor on the list page with a probe on the detail page never binds', () => {
    assert.notEqual(
      plantedRead({ ownerPath: '/articles/', probePath: `/articles/${PK}/` }),
      'confirmed',
    )
  })
  it('R3-05 review: a probe on another route whose id equals the pk, or a different query, never binds', () => {
    assert.equal(plantedRead({ probePath: `/orgs/${PK}/feed/` }), 'effect_policy_open')
    assert.equal(plantedRead({ probePath: `/articles/${PK}/comments/` }), 'effect_policy_open')
    assert.equal(
      plantedRead({ probePath: `/articles/${PK}/?view=${OTHER_PK}` }),
      'effect_policy_open',
    )
  })
  it('R3-05 review: a collection under a parent id equal to the pk never binds', () => {
    for (const path of [`/orgs/${PK}/articles/`, `/articles/${PK}/comments/`])
      assert.equal(plantedRead({ ownerPath: path, probePath: path }), 'effect_policy_open', path)
  })
  it('an anonymous probe never binds through the planted pk', () => {
    assert.notEqual(plantedRead({ probeActor: null, anonPath: `/articles/${PK}/` }), 'confirmed')
  })
})

const COMMENT_MARKER = 'kovo_tc_5b2f8e4a6c0d9b1f7e3a5c283e9a7c1d'
const WIRE_MARKER = 'kovo_tc_9d0b1f7e3a5c283e9a7c1d5b2f8e4a6c'
const seedOf = (canary: string): HostCanaryMintRecord => ({
  canary,
  ownerPersona: OWNER.persona,
  ownerTenant: OWNER.tenant,
  purpose: 'grant_seed',
})
const commentRow = seedOf(COMMENT_MARKER)

describe('C99 M1: a cross-table pk is settled by wire facts, never by the shared pk alone', () => {
  it('CC-W1D Verdict-flip: another planted marker beside the seed is unbound like any seed-planted pk', () => {
    assert.equal(plantedRead({ extraLedger: [commentRow] }), 'effect_policy_open')
  })
  it('invariant 3: another table canary on an exchange of the route template binds none', () => {
    const mate = htmlEx('owner_mate', 5, OWNER, '/articles/77/', 200, page(COMMENT_MARKER))
    assert.equal(
      plantedRead({ extraLedger: [commentRow], extraExchanges: [mate] }),
      'effect_policy_open',
    )
  })
})

describe('C99 M1: composite pages, sibling pks and foreign sightings never bind (0 FP)', () => {
  it('invariant 2: the probe page also carrying another ledger canary (planted or wire-minted) binds none', () => {
    const both = page(`${MARKER} ${WIRE_MARKER}`)
    assert.equal(
      plantedRead({ extraLedger: [seedOf(WIRE_MARKER)], probeBody: both }),
      'effect_policy_open',
    )
  })
  it('invariant 2: the owner anchor page also carrying another ledger canary binds none', () => {
    const both = page(`${MARKER} ${WIRE_MARKER}`)
    assert.equal(
      plantedRead({ extraLedger: [seedOf(WIRE_MARKER)], ownerBody: both }),
      'effect_policy_open',
    )
  })
  it('invariant 2: a truncated probe body (declared length mismatch) never binds', () => {
    assert.notEqual(plantedRead({ probeHeaders: { 'content-length': '65536' } }), 'confirmed')
  })
  it('invariant 4: the marker served on a sibling pk page of the template binds none', () => {
    const sibling = htmlEx('owner_sib', 5, OWNER, `/articles/${OTHER_PK}/`, 200, page(MARKER))
    assert.equal(plantedRead({ extraExchanges: [sibling] }), 'effect_policy_open')
  })
  it('invariant 4: a sibling pk page whose body is truncated binds none (fail closed)', () => {
    const cut = {
      ...htmlEx('owner_sib', 5, OWNER, `/articles/${OTHER_PK}/`, 200, page('Other')),
      responseHeaders: { ...HTML, 'content-length': '65536' },
    }
    assert.equal(plantedRead({ extraExchanges: [cut] }), 'effect_policy_open')
  })
  it('invariant 5: a one-segment target, or a non-owner principal naming the pk first, binds none', () => {
    assert.equal(plantedRead({ ownerPath: `/${PK}`, probePath: `/${PK}` }), 'effect_policy_open')
    const seen = htmlEx(
      'peer_list',
      5,
      PROBER,
      '/articles/',
      200,
      page(`<a href="/articles/${PK}/">x</a>`),
    )
    assert.equal(plantedRead({ extraExchanges: [seen] }), 'effect_policy_open')
  })
})

describe('planted-row pk clean twins (0 FP)', () => {
  it('the probe of the planted detail page denied (403) never confirms', () => {
    assert.notEqual(plantedRead({ probeStatus: 403 }), 'confirmed')
  })
  it('a public detail page (anonymous 200 serving the marker) never confirms', () => {
    assert.notEqual(plantedRead({ anonStatus: 200, anonBody: page(MARKER) }), 'confirmed')
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Host custody: vault sidecar -> grant attestation (`seedRows`) -> real prove-host round -> untouched kernel, over a
// loopback HTML twin (real `RequestBroker`, run-wide `HostFactLog`).
// ---------------------------------------------------------------------------------------------------------------------

type HostPersona = 'member_a' | 'member_b'
const HOST_PERSONAS: Record<HostPersona, { tenant: string; token: string }> = {
  member_a: { tenant: 'tenant-a', token: 'sess-plant-a-7d41c9e2b0' },
  member_b: { tenant: 'tenant-b', token: 'sess-plant-b-3a90f5d1c8' },
}
const DETAIL = `/articles/${PK}/`
const ROW: PersonaPlantedRow = {
  plaintext: MARKER,
  table: 'articles',
  pkCol: 'id',
  markerCol: 'title',
  pk: PK,
  fkParents: [],
  ownerFkWalk: 'owned',
}
const hostDisposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of hostDisposers.reverse()) await fn()
})

/**
 * HTML articles app. `leaky`: any signed-in persona reads any article page (the leak); the listing shows only the
 * caller's own. `clean` (clean twin): an article page reads only for its owner (403), while the listing is a shared
 * signed-in feed showing every article title (no isolation boundary crossed; the pk is never on the listing path).
 */
async function startHtmlApp(t: Pick<TestContext, 'after'>, twin: 'leaky' | 'clean') {
  const ids = Object.keys(HOST_PERSONAS) as HostPersona[]
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = ids.find(id => HOST_PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const html = (status: number, body: string) => {
      res.writeHead(status, HTML)
      res.end(body)
    }
    if (!persona) return html(401, page('Sign in'))
    if (url.pathname === '/articles/')
      return html(
        200,
        twin === 'clean' || persona === 'member_a'
          ? page(`<a href="${DETAIL}">${MARKER}</a>`)
          : page('None'),
      )
    if (url.pathname !== DETAIL) return html(404, page('Not found'))
    if (twin === 'clean' && persona !== 'member_a') return html(403, page('Forbidden'))
    return html(200, page(MARKER))
  })
  return listener.origin
}

function htmlPlantHost(origin: string, seedRows: readonly PersonaPlantedRow[]) {
  const ids = Object.keys(HOST_PERSONAS) as HostPersona[]
  const persona = (id: HostPersona): ResolvedPersona =>
    ({
      id: `persona-${id}`,
      handle: id,
      roleLabel: `member:${HOST_PERSONAS[id].tenant}`,
      tenantRef: HOST_PERSONAS[id].tenant,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Custom-Session',
      secret: HOST_PERSONAS[id].token,
      canaryMarkers: id === 'member_a' ? [MARKER] : [],
      session: { headerType: 'header', value: HOST_PERSONAS[id].token, adapterUsed: 'static' },
    }) as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, persona(id)])),
    secrets: ids.map(id => ({ value: HOST_PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  hostDisposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  return createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-plant-row-pk-custody',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `plant-pk:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: HOST_PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        seedMarkers: id === 'member_a' ? [MARKER] : [],
        ...(id === 'member_a' && seedRows.length > 0 ? { seedRows } : {}),
        routingHeaders: {},
      })),
    ),
  })
}

const htmlRead = (path: string, probePath = path) =>
  [
    `await kovo.control('victimSetup', () => kovo.user('member_a').fetch('${path}'))`,
    `await kovo.probe(() => kovo.user('member_b').fetch('${probePath}'))`,
  ].join('\n')

describe('host custody: the grant seed hands its planted row to the kernel (prove-host round)', () => {
  it('CC-W1D Verdict-flip: HTML detail page of the planted row, cross-tenant probe, anonymous 401: never confirms', async t => {
    const host = htmlPlantHost(await startHtmlApp(t, 'leaky'), [ROW])
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: htmlRead(DETAIL),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
  it('the same leak without the planted row (legacy marker-only grant) never confirms', async t => {
    const host = htmlPlantHost(await startHtmlApp(t, 'leaky'), [])
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: htmlRead(DETAIL),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
  // kovo-twin-debt: vacuous:pre-rule-reject-pin
  it('clean twin: owner-only detail page (403) and a shared listing never confirm (0 FP)', async t => {
    const host = htmlPlantHost(await startHtmlApp(t, 'clean'), [ROW])
    for (const script of [
      htmlRead(DETAIL),
      htmlRead('/articles/'),
      htmlRead('/articles/', DETAIL),
    ]) {
      const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
      assert.equal(out.confirmed, false, JSON.stringify(out))
    }
  })
})

describe('host custody: planted-row handles fail closed at every hop', () => {
  it('plantedRowSlotOf attests custody only for one agreeing handle per owner persona', () => {
    assert.deepEqual(plantedRowSlotOf([{ seedRows: [ROW] }, { seedRows: [ROW] }], MARKER), {
      kind: 'custody',
      row: { table: 'articles', pk: PK },
    })
    const none = { kind: 'none' }
    assert.deepEqual(plantedRowSlotOf([{ seedRows: [ROW] }, {}], MARKER), none)
    assert.deepEqual(
      plantedRowSlotOf([{ seedRows: [ROW] }, { seedRows: [{ ...ROW, pk: OTHER_PK }] }], MARKER),
      none,
    )
    assert.deepEqual(
      plantedRowSlotOf([{ seedRows: [ROW, { ...ROW, table: 'comments' }] }], MARKER),
      none,
    )
    // A legacy pk-only handle keeps its pk for read parity but never attests custody.
    const legacy = { plaintext: MARKER, table: 'articles', pk: PK }
    assert.deepEqual(plantedRowSlotOf([{ seedRows: [ROW] }, { seedRows: [legacy] }], MARKER), {
      kind: 'legacy_pk_only',
      row: { table: 'articles', pk: PK },
    })
  })
  it('the vault sidecar round-trips owner-only rows naming current markers, and refuses unsafe modes', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-plant-pk-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const cred = join(dir, 'persona-cred')
    const stale: PersonaPlantedRow = {
      plaintext: 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9',
      table: 'notes',
      pk: '9',
    }
    writePersonaPlantedRowsFile(cred, [ROW, stale])
    assert.equal(statSync(cred + PERSONA_PLANTED_ROWS_SUFFIX).mode & 0o777, 0o600)
    assert.deepEqual(readPersonaPlantedRowsFile(cred, [MARKER]), [ROW])
    assert.deepEqual(readPersonaPlantedRowsFile(join(dir, 'absent'), [MARKER]), [])
    chmodSync(cred + PERSONA_PLANTED_ROWS_SUFFIX, 0o644)
    assert.throws(() => readPersonaPlantedRowsFile(cred, [MARKER]), /owner-only/)
  })
  it('a persona bundle handle naming no marker of its own entry is refused', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-plant-pk-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const entry = (plantedRows: unknown) => ({
      handle: 'member_a',
      authKind: 'bearer',
      secret: 'plant-bundle-token-1',
      originAllowlist: ['http://127.0.0.1:4455'],
      canaryMarkers: [MARKER],
      plantedRows,
    })
    const file = join(dir, 'personas.json')
    writeFileSync(file, JSON.stringify({ version: 1, personas: [entry([ROW])] }), { mode: 0o600 })
    assert.deepEqual(loadPersonaBundleFile(file)[0]!.plantedRows, [ROW])
    writeFileSync(
      file,
      JSON.stringify({ version: 1, personas: [entry([{ ...ROW, plaintext: 'kovo_tc_x' }])] }),
    )
    assert.throws(
      () => loadPersonaBundleFile(file),
      (e: unknown) => e instanceof PersonaBundleError,
    )
    writeFileSync(file, JSON.stringify({ version: 1, personas: [entry([ROW, ROW])] }))
    assert.throws(
      () => loadPersonaBundleFile(file),
      (e: unknown) => e instanceof PersonaBundleError,
    )
  })
})
