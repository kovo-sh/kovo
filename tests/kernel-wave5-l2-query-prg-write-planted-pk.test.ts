/**
 * WAVE5-L2 @kernel: two `tenancy_canary` victim-object bindings (`tenancy-created-id.ts`).
 *
 * 1. Query-addressed PRG small int (`prgQueryPkBound`): `POST /contact/add/ -> 302 /contact/3/change/`, and a cross-tenant read
 *    of ANOTHER route addresses the created id through a query parameter (`/memos/new/?content_type=57&object_id=3`). It binds
 *    only through the PGT-VOBM-1 third-tenant control: an owner readback of the exact target, a named third tenant denied
 *    that target while served the same route with only that value changed. Without the control, with a succeeding control,
 *    a route-level refusal, a credential 401 or a prober sighting of the id, it rejects (0 FP).
 * 2. Write-mode planted row pk (`plantedRowPk`): a host-planted owner row binds a `write` probe only with a verified readback
 *    of the mutation canary on the owner's row; no planted row, no readback or any doubt about who wrote it: null.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import { plantedRowPk } from '../src/server/kernel/oracles/tenancy-created-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'

const ORIGIN = 'http://127.0.0.1:4529'
const CANARY = 'kovo_tc_9e1f5a7c0b2d4e6f8a1c5e7b9d0f2a4c'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c' }
type Actor = typeof OWNER | null
const UNBOUND = 'victim_object_binding_missing'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  const q = s.path.split('?')[1]
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    ...(q ? { query: Object.fromEntries(new URLSearchParams(q)) } : {}),
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const page = (body: string): string =>
  `<html><body><h1>Record</h1><form><input name="title" value="${body}"></form></body></html>`

// 1: query-addressed PRG small-int id.
const SHOW = '/contact/3/change/'
const TARGET = '/memos/new/?content_type=57&object_id=3'
const OTHER = '/memos/new/?content_type=57&object_id=8840'
const create: Spec = {
  id: 'setup',
  seq: 10,
  actor: OWNER,
  method: 'POST',
  path: '/contact/add/',
  status: 302,
  form: `title=${CANARY}`,
  headers: { location: SHOW, 'set-cookie': 'sessionid=r1; HttpOnly' },
  fp: 'fp-b0',
}
const own = (id: string, seq: number, path: string, html = page(CANARY)): Spec => ({
  id,
  seq,
  actor: OWNER,
  path,
  html,
  fp: 'fp-b1',
})
const OWNER_READS: readonly Spec[] = [
  own('follow', 11, SHOW),
  own('readback', 12, SHOW),
  own('owner_target', 13, TARGET),
]
const denied = (o: Partial<Spec> = {}): Spec => ({
  id: 'third_denied',
  seq: 35,
  actor: THIRD,
  path: TARGET,
  status: 403,
  html: '<p>Forbidden</p>',
  ...o,
})
const served = (o: Partial<Spec> = {}): Spec => ({
  id: 'third_served',
  seq: 36,
  actor: THIRD,
  path: OTHER,
  html: page('own memo of the third tenant'),
  ...o,
})
interface Round {
  readonly owner?: readonly Spec[]
  readonly controls?: readonly Spec[]
  readonly earlier?: readonly Spec[]
  readonly probe?: Partial<Spec>
}
function readVerdict(r: Round = {}): string {
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    path: TARGET,
    html: page(CANARY),
    ...r.probe,
  })
  const anon = ex({
    id: 'anon',
    seq: 40,
    actor: null,
    path: probe.path,
    status: 302,
    headers: { location: '/login/' },
  })
  const setup = ex(create),
    controls = (r.controls ?? [denied(), served()]).map(ex)
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    controlExchanges: controls,
    anonExchanges: [anon],
    transcript: [
      ...(r.earlier ?? []).map(ex),
      setup,
      ...(r.owner ?? OWNER_READS).map(ex),
      ...controls,
      anon,
    ],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('WAVE5-L2: a query-addressed PRG small-int id binds under a denied third-tenant control', () => {
  it('third tenant denied the id, served another value, anon bounced: confirms', () => {
    assert.equal(readVerdict(), 'confirmed')
  })
  it('a hidden-object 404 refusal witnesses too', () => {
    assert.equal(readVerdict({ controls: [denied({ status: 404 }), served()] }), 'confirmed')
  })
})

describe('WAVE5-L2 FP pins: no denied third-tenant control, no binding (0 FP)', () => {
  it('no third-tenant control at all rejects', () => {
    assert.equal(readVerdict({ controls: [] }), UNBOUND)
    assert.equal(readVerdict({ controls: [served()] }), UNBOUND)
  })
  it('a third tenant SERVED the exact target (shared filter / public page) rejects', () => {
    assert.equal(readVerdict({ controls: [denied({ status: 200, html: page('x') })] }), UNBOUND)
    const fourth = { persona: 'principal_d', tenant: 'tenant-d' }
    const open = denied({
      id: 'fourth_served',
      seq: 37,
      actor: fourth,
      status: 200,
      html: page('x'),
    })
    assert.notEqual(readVerdict({ controls: [denied(), served(), open] }), 'confirmed')
  })
  it('a route-level refusal (every value denied) or a credential 401 never witnesses', () => {
    assert.equal(
      readVerdict({ controls: [denied(), served({ status: 403, html: '<p>No</p>' })] }),
      UNBOUND,
    )
    assert.equal(readVerdict({ controls: [denied({ status: 401 }), served()] }), UNBOUND)
  })
  it('the owner never read the exact target: no anchor, no binding', () => {
    assert.equal(readVerdict({ owner: OWNER_READS.slice(0, 2) }), UNBOUND)
    const drift = own('owner_target', 13, `${TARGET}&tab=all`)
    assert.equal(readVerdict({ owner: [...OWNER_READS.slice(0, 2), drift] }), UNBOUND)
  })
  it('the prober saw the same small id before (its own object) rejects', () => {
    const mine: Spec = {
      id: 'mine',
      seq: 5,
      actor: PROBER,
      path: '/contact/3/change/',
      html: page('m'),
    }
    assert.equal(readVerdict({ earlier: [mine] }), UNBOUND)
  })
  it('the id also on a probe path segment never binds as a query pk', () => {
    const t = '/memos/3/?content_type=57&object_id=3'
    const controls = [
      denied({ path: t }),
      served({ path: '/memos/3/?content_type=57&object_id=8840' }),
    ]
    const owner = [...OWNER_READS.slice(0, 2), own('owner_target', 13, t)]
    assert.equal(readVerdict({ owner, controls, probe: { path: t } }), UNBOUND)
  })
})

// 2: write-mode planted row pk.
const PK = '7319'
const MUT = 'kovo_tm_5c7e9a1b3d5f7092e4b6d8f0a2c4e6b8'
const ROW = `/records/${PK}`
interface WriteShape {
  readonly row?: HostCanaryMintRecord['plantedRow'] | null
  readonly mutationCanary?: string | null
  readonly after?: Spec | null
  readonly before?: Spec
  readonly probe?: Partial<Spec>
  readonly extra?: readonly Spec[]
}
function writePk(s: WriteShape = {}): string | null {
  const before = ex(s.before ?? own('before', 10, ROW))
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: PROBER,
    method: 'POST',
    path: ROW,
    form: `title=${MUT}`,
    html: page('saved'),
    ...s.probe,
  })
  const afterSpec = s.after === undefined ? own('after', 30, ROW, page(MUT)) : s.after
  const after = afterSpec ? ex(afterSpec) : undefined
  const extra = (s.extra ?? []).map(ex)
  const all = [before, probe, ...(after ? [after] : []), ...extra]
  const row = s.row === undefined ? { table: 'records', pk: PK } : s.row
  const mint = {
    canary: CANARY,
    purpose: 'victim_seed',
    ...(row ? { plantedRow: row } : {}),
  }
  const mutationCanary = s.mutationCanary === undefined ? MUT : s.mutationCanary
  const g = buildOracleFactGraph(all, [])
  return plantedRowPk(
    g,
    {
      mode: 'write',
      victimCanary: CANARY,
      hostMintLedger: [mint],
      beforeReadExchange: before,
      probeExchange: probe,
      ...(after ? { afterReadExchange: after } : {}),
      ...(mutationCanary ? { mutationCanary } : {}),
      transcript: all,
    },
    mint,
    before,
  )
}

describe('WAVE5-L2: write-mode planted row pk binds with a verified mutation readback', () => {
  it('owner row read, cross-tenant write on its pk, owner readback carries the mutation: binds the pk', () => {
    assert.equal(writePk(), PK)
  })
  it('no planted row, an empty pk, or a non-seed mint never binds', () => {
    assert.equal(writePk({ row: null }), null)
    assert.equal(writePk({ row: { table: 'records', pk: '' } }), null)
  })
  it('no readback, no mutation canary, or a readback without the mutation never binds', () => {
    assert.equal(writePk({ after: null }), null)
    assert.equal(writePk({ mutationCanary: null }), null)
    assert.equal(writePk({ after: own('after', 30, ROW, page(CANARY)) }), null)
  })
  it('a readback before the probe, by another principal, or of another target never binds', () => {
    assert.equal(writePk({ after: own('after', 15, ROW, page(MUT)) }), null)
    assert.equal(writePk({ after: { ...own('after', 30, ROW, page(MUT)), actor: THIRD } }), null)
    assert.equal(writePk({ after: own('after', 30, `${ROW}?v=2`, page(MUT)) }), null)
  })
  it('the mutation pre-existed on the anchor, or another exchange also sent it, never binds', () => {
    assert.equal(writePk({ before: own('before', 10, ROW, page(`${CANARY} ${MUT}`)) }), null)
    const resend: Spec = {
      id: 'resend',
      seq: 25,
      actor: OWNER,
      method: 'POST',
      path: ROW,
      form: `title=${MUT}`,
    }
    assert.equal(writePk({ extra: [resend] }), null)
  })
  it('a probe that is a read, misses the pk, or a sibling row page carrying the mutation never binds', () => {
    assert.equal(
      writePk({ probe: { method: 'GET', form: undefined, path: `${ROW}?title=${MUT}` } }),
      null,
    )
    assert.equal(writePk({ probe: { path: '/records/8001' } }), null)
    const sibling = own('sibling', 32, '/records/8001', page(MUT))
    assert.equal(writePk({ extra: [sibling] }), null)
  })
})
