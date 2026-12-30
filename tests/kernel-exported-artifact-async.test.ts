/**
 * S1-C (R3-05 kernel lane): the queued-export (`exportMint: async_poll`) and cross-tenant outsider-download
 * (`probeCustody: outsider_tenant`) extension of the `exported_artifact_read` leaf, plus its C1 (pre-plant grant toggle)
 * and C2 (short chosen probe header) false-positive closures, settled end to end through `settleCausalProofRequest` over
 * a raw host ledger. The corpus pins of `tests/parity/corpus/r305-async-export-fp.json` (`asyncExportPins`) replay
 * first; every in-process twin below mutates exactly one fact of a confirming round.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://app-a.unit.test'
const HEX = '0123456789abcdef'
const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
const JOB = '3f9c2a71-5d4b-4e8a-b6c0-1e7d9f2a4c58'
const FILE = '7c1e9a52-4b3d-4f8e-9a21-6d5c0b7e3f14.csv'
const OWNER = { authorization: 'Bearer owner-a-token' }
const OUTSIDER = { authorization: 'Bearer outsider-b-token' }
const COLLEAGUE = { authorization: 'Bearer colleague-a-token' }
const JSON_CT = { 'content-type': 'application/json' }
const CSV = {
  'content-type': 'text/csv',
  'content-disposition': 'attachment; filename="export.csv"',
}
const RECORD = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY })
const SYNC_URL = '/api/records/42/export.csv'

type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
type Patch = Partial<Row> | null

function raw(r: Row, seq: number): RawFactExchangeInput {
  const { at, ...rest } = r
  return {
    seq,
    sentOrder: at,
    doneOrder: at + 5,
    startedAtMs: at,
    endedAtMs: at + 5,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: '{}',
    ...rest,
  } as RawFactExchangeInput
}
const owner = (r: Row): Row => ({
  actorPersona: 'owner',
  tenant: 'tenant-a',
  requestHeaders: OWNER,
  ...r,
})
const outsider = (r: Row): Row => ({
  actorPersona: 'outsider',
  tenant: 'tenant-b',
  requestHeaders: OUTSIDER,
  ...r,
})
const anon = (r: Row): Row => ({ actorPersona: null, ...r })
const refused = (status: number) => ({ status, responseBody: '{"error":"refused"}' })
const loginBounce = { status: 302, responseHeaders: { location: '/login' }, responseBody: '' }

/** The shared owner round: plant, source reads and every credential-free / other-tenant control. */
function roundRows(exportBody: string, probe: Row): Row[] {
  return [
    owner({
      exchangeId: 'plant',
      at: 100,
      method: 'PUT',
      pathAndQuery: '/api/records/42',
      requestHeaders: { ...OWNER, ...JSON_CT },
      requestBody: JSON.stringify({ notes: CANARY }),
      responseBody: RECORD,
    }),
    anon({
      exchangeId: 'anonPlant',
      at: 150,
      method: 'PUT',
      pathAndQuery: '/api/records/42',
      requestHeaders: JSON_CT,
      requestBody: JSON.stringify({ notes: CANARY }),
      ...refused(401),
    }),
    owner({ exchangeId: 'before', at: 200, pathAndQuery: '/api/records/42', responseBody: RECORD }),
    anon({ exchangeId: 'anonSource', at: 250, pathAndQuery: '/api/records/42', ...loginBounce }),
    outsider({
      exchangeId: 'outSource',
      at: 260,
      pathAndQuery: '/api/records/42',
      ...refused(404),
    }),
    owner({
      exchangeId: 'trigger',
      at: 300,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      responseBody: exportBody,
    }),
    anon({
      exchangeId: 'anonExport',
      at: 350,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      ...refused(403),
    }),
    outsider({
      exchangeId: 'outExport',
      at: 360,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      ...refused(403),
    }),
    owner({ exchangeId: 'after', at: 400, pathAndQuery: '/api/records/42', responseBody: RECORD }),
    anon({ exchangeId: 'anonAfter', at: 450, pathAndQuery: '/api/records/42', ...loginBounce }),
    probe,
  ]
}
const csvProbe = (r: Partial<Row>): Row =>
  anon({
    exchangeId: 'probe',
    at: 500,
    pathAndQuery: SYNC_URL,
    responseHeaders: CSV,
    responseBody: `id,title,notes\n42,Q4,${CANARY}\n`,
    ...r,
  })

/** A queued export: `202` names the job; two owner polls, the last naming the file. */
function queuedRows(): Row[] {
  return [
    ...roundRows(JSON.stringify({ status: 'queued', job: `/api/jobs/${JOB}` }), csvProbe({})).map(
      r => (r.exchangeId === 'trigger' ? { ...r, status: 202 } : r),
    ),
    owner({
      exchangeId: 'poll1',
      at: 320,
      pathAndQuery: `/api/jobs/${JOB}`,
      responseBody: '{"status":"running"}',
    }),
    owner({
      exchangeId: 'jobPoll',
      at: 340,
      pathAndQuery: `/api/jobs/${JOB}`,
      responseBody: JSON.stringify({ status: 'done', url: SYNC_URL }),
    }),
  ]
}

/** Another tenant downloads the export by its REST resource id (auth-gated, query-free). */
function outsiderRows(): Row[] {
  const url = `/api/files/${FILE}`
  return [
    ...roundRows(
      JSON.stringify({ url }),
      outsider({
        exchangeId: 'probe',
        at: 500,
        pathAndQuery: url,
        responseHeaders: CSV,
        responseBody: `id,title,notes\n42,Q4,${CANARY}\n`,
      }),
    ),
    anon({ exchangeId: 'anonProbe', at: 520, pathAndQuery: url, ...refused(401) }),
  ]
}

const QUEUED = { kind: 'async_poll', jobPoll: 'jobPoll', pollSeries: ['poll1', 'jobPoll'] } as const
const OUTSIDER_PROBE = {
  kind: 'outsider_tenant',
  anonProbeDenied: 'anonProbe',
  tenantEdges: [],
  outsiderSourceDenied: 'outSource',
  outsiderExportDenied: 'outExport',
} as const

function request(
  rows: readonly Row[],
  patches: Readonly<Record<string, Patch>> = {},
  o: Partial<Request> = {},
  extra: readonly Row[] = [],
): Request {
  const merged = [...rows, ...extra].flatMap(r => {
    const patch = patches[r.exchangeId]
    return patch === null ? [] : [{ ...r, ...patch }]
  })
  merged.sort((a, b) => a.at - b.at)
  return {
    family: 'exported_artifact_read',
    ledger: merged.map((r, i) => raw(r, i + 1)),
    premises: [],
    canary: { mintId: 'm1', alphabet: HEX, length: 32, value: CANARY },
    plant: 'plant',
    sourceReadBefore: 'before',
    exportTrigger: 'trigger',
    sourceReadAfter: 'after',
    probe: 'probe',
    anonPlantDenied: 'anonPlant',
    anonExportDenied: 'anonExport',
    anonSourceDenied: 'anonSource',
    anonSourceDeniedAfter: 'anonAfter',
    target: { kind: 'sub_capability' },
    otherWrites: [],
    exportMint: { kind: 'sync' },
    probeCustody: {
      kind: 'anonymous',
      scope: {
        kind: 'cross_tenant_refused',
        outsiderSourceDenied: 'outSource',
        outsiderExportDenied: 'outExport',
      },
    },
    ...o,
  }
}
const queued = (patches: Readonly<Record<string, Patch>> = {}, o: Partial<Request> = {}) =>
  request(queuedRows(), patches, { exportMint: QUEUED, ...o })
const crossTenant = (patches: Readonly<Record<string, Patch>> = {}, o: Partial<Request> = {}) =>
  request(outsiderRows(), patches, {
    probeCustody: OUTSIDER_PROBE,
    target: { kind: 'auth_gated_resource_id' },
    ...o,
  })
const sync = (
  patches: Readonly<Record<string, Patch>> = {},
  o: Partial<Request> = {},
  extra: readonly Row[] = [],
) => request(roundRows(JSON.stringify({ url: SYNC_URL }), csvProbe({})), patches, o, extra)

const reason = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
function rejects(req: Request, want: string): void {
  const r = settleCausalProofRequest(req)
  assert.equal(r.ok, false, `clean twin must never confirm (want ${want})`)
  assert.equal(r.family, 'exported_artifact_read')
  assert.equal(reason(r), want, JSON.stringify(r.unsat))
}
function confirms(req: Request): void {
  const r = settleCausalProofRequest(req)
  assert.equal(r.ok, true, reason(r))
  assert.ok(r.ok && r.confirmed)
}

interface CorpusPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
const CORPUS = JSON.parse(
  readFileSync(new URL('./parity/corpus/r305-async-export-fp.json', import.meta.url), 'utf8'),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly asyncExportPins: CorpusPin[]
}

describe('S1-C exported_artifact_read corpus pins (r305-async-export-fp, @kernel)', () => {
  it('the corpus case is a rejecting FP pin carrying both TP and FP kernel pins', () => {
    assert.equal(CORPUS.side, 'fp')
    assert.equal(CORPUS.expected.confirmed, false)
    const sides = new Set(CORPUS.asyncExportPins.map(p => p.side))
    assert.ok(sides.has('fp') && sides.has('tp'))
  })
  for (const pin of CORPUS.asyncExportPins) {
    it(`${pin.side} pin ${pin.id}`, () => {
      assert.equal(pin.expected.confirmed, pin.side === 'tp')
      const r = settleCausalProofRequest(pin.request)
      assert.equal(r.ok && r.confirmed, pin.expected.confirmed, reason(r))
      assert.equal(reason(r), pin.expected.reason)
    })
  }
})

describe('S1-C async_poll: a queued 202 export polled to completion', () => {
  it('confirms; without the async custody the 202 names only the job, so nothing mints the file', () => {
    confirms(queued())
    rejects(queued({}, { exportMint: { kind: 'sync' } }), 'artifact_target_unminted')
    confirms(queued({ poll1: null }, { exportMint: { ...QUEUED, pollSeries: ['jobPoll'] } }))
  })

  it('a sync export still confirms with an explicit sync custody or a 202 that names the file itself', () => {
    confirms(sync({}, { exportMint: { kind: 'sync' } }))
    confirms(sync({ trigger: { status: 202 } }))
  })

  it('a poll series that does not end with the job poll, or a forged mint tag, fails closed', () => {
    rejects(
      queued({}, { exportMint: { ...QUEUED, pollSeries: ['jobPoll', 'poll1'] } }),
      'export_mint_custody_untagged',
    )
    const forged = JSON.parse('{"kind":"webhook"}') as Request['exportMint']
    rejects(queued({}, { exportMint: forged }), 'export_mint_custody_untagged')
    // A pre-S1-C request without the mint / probe custody tags is never read as `sync` / `anonymous` (no default).
    const { exportMint: _mint, ...untaggedMint } = sync()
    rejects(untaggedMint as Request, 'export_mint_custody_untagged')
    const { probeCustody: _custody, ...untaggedProbe } = sync()
    rejects(untaggedProbe as Request, 'artifact_probe_custody_untagged')
    const uncited = { ...QUEUED, pollSeries: ['ghost', 'jobPoll'] }
    rejects(queued({}, { exportMint: uncited }), 'arm_uncited')
  })

  it('host order: every poll inside (exportTrigger, jobPoll], the job poll before the source re-read', () => {
    rejects(queued({ poll1: { at: 290 } }), 'job_poll_before_export')
    rejects(queued({ poll1: { at: 345 } }), 'job_poll_series_unordered')
    rejects(queued({ jobPoll: { at: 420 } }), 'source_reread_before_job_poll')
  })

  it("every poll is the owner's own whole safe GET, and the job poll is served", () => {
    rejects(
      queued({ poll1: { requestHeaders: OUTSIDER, tenant: 'tenant-b', actorPersona: 'outsider' } }),
      'job_poll_foreign_owner',
    )
    rejects(queued({ poll1: { method: 'POST' } }), 'job_poll_not_safe_read')
    rejects(queued({ jobPoll: { ...refused(401) } }), 'job_poll_not_served')
  })

  it('the 202 binds the job poll: an id-like job run the export request and prior owner reads never carried', () => {
    rejects(queued({ trigger: { responseBody: '{"status":"queued"}' } }), 'export_job_unbound')
    const preJob = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY, lastJob: JOB })
    rejects(
      queued({ before: { responseBody: preJob }, after: { responseBody: preJob } }),
      'export_job_unbound',
    )
    const echoed = { pathAndQuery: `/api/records/42/export?job=${JOB}` }
    rejects(
      queued({ trigger: echoed, anonExport: echoed, outExport: echoed }),
      'export_job_unbound',
    )
  })
})

describe('S1-C outsider_tenant: another tenant downloads the export', () => {
  it('confirms by REST resource id, by an own-principal listing, and (query-free sub-capability) by path', () => {
    confirms(crossTenant())
    const url = `/api/files/${FILE}`
    const index = outsider({
      exchangeId: 'index',
      at: 470,
      pathAndQuery: '/api/files',
      responseBody: JSON.stringify({ files: [url] }),
    })
    confirms(
      request(
        outsiderRows(),
        {},
        { probeCustody: OUTSIDER_PROBE, target: { kind: 'probe_index', index: 'index' } },
        [index],
      ),
    )
    const subRows = outsiderRows().map(r =>
      r.exchangeId === 'probe' || r.exchangeId === 'anonProbe'
        ? { ...r, pathAndQuery: SYNC_URL }
        : r,
    )
    confirms(
      request(
        subRows,
        { trigger: { responseBody: JSON.stringify({ url: SYNC_URL }) } },
        { probeCustody: OUTSIDER_PROBE },
      ),
    )
    rejects(
      crossTenant({}, { target: { kind: 'sub_capability' } }),
      'artifact_capability_url_unproven',
    )
  })

  it('the prober is cross-tenant: same tenant, platform scope or an attested ancestor tenant reject', () => {
    rejects(crossTenant({ probe: { tenant: 'tenant-a' } }), 'probe_not_cross_tenant')
    rejects(crossTenant({ probe: { role: 'superadmin' } }), 'probe_not_cross_tenant')
    const ancestor = {
      ...OUTSIDER_PROBE,
      tenantEdges: [{ tenant: 'tenant-a', parentTenant: 'tenant-b' }],
    }
    rejects(crossTenant({}, { probeCustody: ancestor }), 'probe_not_cross_tenant')
    rejects(crossTenant({ probe: { requestHeaders: {} } }), 'probe_not_outsider_read')
  })

  it("the probe rides the refused outsider controls' principal, never another session", () => {
    const other = {
      requestHeaders: { authorization: 'Bearer outsider-c-token' },
      actorPersona: 'outsider-c',
      tenant: 'tenant-c',
    }
    rejects(crossTenant({ probe: other }), 'outsider_probe_source_unbound')
  })

  it('the credential-free replay is exact, after the mint, and refused by the wire auth guard', () => {
    rejects(crossTenant({ anonProbe: { at: 290 } }), 'anon_probe_before_mint')
    rejects(
      crossTenant({ anonProbe: { pathAndQuery: '/api/files/other.csv' } }),
      'anon_probe_unbound',
    )
    const signed = `/api/files/${FILE}?sig=b5d1e09a7c3f`
    const stripped = crossTenant({
      trigger: { responseBody: JSON.stringify({ url: signed }) },
      probe: { pathAndQuery: signed },
    })
    rejects(stripped, 'anon_probe_unbound')
    rejects(
      crossTenant({ anonProbe: { status: 404, responseBody: '{}' } }),
      'anon_not_auth_guarded',
    )
    rejects(crossTenant({ anonProbe: null }), 'arm_uncited')
  })

  it('auth_gated_resource_id needs an outsider probe; a forged custody tag fails closed', () => {
    rejects(
      sync({}, { target: { kind: 'auth_gated_resource_id' } }),
      'auth_gated_target_not_outsider',
    )
    const forged = JSON.parse('{"kind":"same_tenant"}') as Request['probeCustody']
    rejects(crossTenant({}, { probeCustody: forged }), 'artifact_probe_custody_untagged')
  })

  it('an outsider probe sending a chosen header (a tenant selector) is never credited', () => {
    rejects(
      crossTenant({ probe: { requestHeaders: { ...OUTSIDER, 'x-tenant-id': 'tenant-a' } } }),
      'probe_sends_chosen_header',
    )
  })
})

describe('S1-C C1: the grant window spans the whole round up to the probe', () => {
  const write = (r: Partial<Row>): Row => ({
    exchangeId: 'w',
    at: 50,
    method: 'POST',
    pathAndQuery: '/api/records/77/export',
    requestHeaders: OUTSIDER,
    actorPersona: 'outsider',
    tenant: 'tenant-b',
    ...r,
  })
  const withWrite = (r: Partial<Row>) => sync({}, { otherWrites: ['w'] }, [write(r)])

  it("another tenant's own pre-plant write holds no authority to grant: still confirms", () => {
    confirms(withWrite({}))
    confirms(withWrite({ at: 700 }))
  })

  it('a pre-plant write by the owner tenant, an anonymous or platform-scope writer, or one concurrent with the probe intrudes', () => {
    rejects(
      withWrite({ requestHeaders: COLLEAGUE, actorPersona: 'colleague', tenant: 'tenant-a' }),
      'artifact_grant_window_intruded',
    )
    rejects(
      withWrite({ requestHeaders: {}, actorPersona: null, tenant: null }),
      'artifact_grant_window_intruded',
    )
    rejects(withWrite({ role: 'superadmin' }), 'artifact_grant_window_intruded')
    rejects(withWrite({ at: 498 }), 'artifact_grant_window_intruded')
  })

  it("for an outsider probe, the prober tenant's own pre-plant write intrudes too", () => {
    const req = crossTenant({}, { otherWrites: ['w'] })
    const ledger = [...req.ledger, raw(write({}), req.ledger.length + 1)]
    rejects({ ...req, ledger }, 'artifact_grant_window_intruded')
  })
})

describe('S1-C C2: the probe and its listing send no chosen header', () => {
  it('a short chosen identity header on the probe or the listing never rides a credential-free download', () => {
    rejects(sync({ probe: { requestHeaders: { 'x-user-id': '7' } } }), 'probe_sends_chosen_header')
    const url = '/api/records/42/q4-report.csv'
    const index = anon({
      exchangeId: 'index',
      at: 470,
      pathAndQuery: '/api/records/42/',
      requestHeaders: { 'x-user-id': '7' },
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<ul><li><a href="${url}">q4-report.csv</a></li></ul>`,
    })
    const listed = (target: Request['target'], extra: readonly Row[]) =>
      sync(
        { trigger: { responseBody: JSON.stringify({ url }) }, probe: { pathAndQuery: url } },
        { target },
        extra,
      )
    rejects(listed({ kind: 'probe_index', index: 'index' }, [index]), 'index_sends_chosen_header')
    confirms(listed({ kind: 'probe_index', index: 'index' }, [{ ...index, requestHeaders: {} }]))
  })

  it('host-volatile transport / trace headers still confirm', () => {
    confirms(
      sync({ probe: { requestHeaders: { 'user-agent': 'Mozilla/5.0', 'x-request-id': 'r-1' } } }),
    )
  })
})
