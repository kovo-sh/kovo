/**
 * R5-K3 (R3-05 kernel lane): three recall fixes of the `exported_artifact_read` leaf, settled end to end through
 * `settleCausalProofRequest` over a raw host ledger, each TP twin beside its clean twins (0 FP).
 *  - R5B-07: a framework that sets a CSRF / anonymous-session cookie on its `302 /login` still guards; a bounce that
 *    provisions a guest session anywhere else (`302 /welcome`) does not.
 *  - R5B-09: an export mints `/api/exports/318/download` by its fresh penultimate id, never by a static route word, a
 *    caller-chosen file name, an API version, or an id a prior owner response already showed.
 *  - R5B-NA-01: a queued export binds a sequential integer job id in a slot, never a coincident number.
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

type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
type Patches = Readonly<Record<string, Partial<Row>>>

const ORIGIN = 'http://app-a.unit.test'
const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
const OWNER = { authorization: 'Bearer owner-a-token' }
const OUTSIDER = { authorization: 'Bearer outsider-b-token' }
const JSON_CT = { 'content-type': 'application/json' }
const CSV = {
  'content-type': 'text/csv',
  'content-disposition': 'attachment; filename="export.csv"',
}
const SOURCE = '/api/records/42'
const EXPORT = '/api/records/42/export'
const SYNC_URL = '/api/records/42/export.csv'
const recordWith = (extra: object = {}) =>
  JSON.stringify({ id: 42, title: 'Q4', notes: CANARY, ...extra })
const refused = (status: number) => ({ status, responseBody: '{"error":"refused"}' })
const jar = (location: string) => ({
  status: 302,
  responseHeaders: { location, 'set-cookie': 'sid=anon; Path=/' },
  responseBody: '',
})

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

/** The shared round: the owner exports private record 42, every anonymous / other-tenant control is refused. */
function round(exportBody: string, probe: Row, extra: readonly Row[] = []): Row[] {
  const plant = { method: 'PUT', pathAndQuery: SOURCE, requestBody: `{"notes":"${CANARY}"}` }
  const post = { method: 'POST', pathAndQuery: EXPORT }
  return [
    owner({
      exchangeId: 'plant',
      at: 100,
      ...plant,
      requestHeaders: { ...OWNER, ...JSON_CT },
      responseBody: recordWith(),
    }),
    anon({
      exchangeId: 'anonPlant',
      at: 150,
      ...plant,
      requestHeaders: JSON_CT,
      ...refused(401),
    }),
    owner({ exchangeId: 'before', at: 200, pathAndQuery: SOURCE, responseBody: recordWith() }),
    anon({ exchangeId: 'anonSource', at: 250, pathAndQuery: SOURCE, ...refused(401) }),
    outsider({ exchangeId: 'outSource', at: 260, pathAndQuery: SOURCE, ...refused(404) }),
    owner({ exchangeId: 'trigger', at: 300, ...post, responseBody: exportBody }),
    anon({ exchangeId: 'anonExport', at: 350, ...post, ...refused(403) }),
    outsider({ exchangeId: 'outExport', at: 360, ...post, ...refused(403) }),
    owner({ exchangeId: 'after', at: 400, pathAndQuery: SOURCE, responseBody: recordWith() }),
    anon({ exchangeId: 'anonAfter', at: 450, pathAndQuery: SOURCE, ...refused(401) }),
    { responseHeaders: CSV, responseBody: `id,title,notes\n42,Q4,${CANARY}\n`, ...probe },
    ...extra,
  ]
}

function request(rows: readonly Row[], patches: Patches, o: Partial<Request>): Request {
  const merged = rows.map(r => ({ ...r, ...patches[r.exchangeId] })).sort((a, b) => a.at - b.at)
  return {
    family: 'exported_artifact_read',
    ledger: merged.map(
      ({ at, ...r }, i) =>
        ({
          seq: i + 1,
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
          ...r,
        }) as RawFactExchangeInput,
    ),
    premises: [],
    canary: { mintId: 'm1', alphabet: '0123456789abcdef', length: 32, value: CANARY },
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

const csvProbe = anon({ exchangeId: 'probe', at: 500, pathAndQuery: SYNC_URL })
const sync = (patches: Patches = {}): Request =>
  request(round(JSON.stringify({ url: SYNC_URL }), csvProbe), patches, {})
/** Another tenant downloads the export by the REST path its response named. */
const crossTenant = (url: string, patches: Patches = {}): Request =>
  request(
    round(JSON.stringify({ url }), outsider({ exchangeId: 'probe', at: 500, pathAndQuery: url }), [
      anon({ exchangeId: 'anonProbe', at: 520, pathAndQuery: url, ...refused(401) }),
    ]),
    patches,
    {
      target: { kind: 'auth_gated_resource_id' },
      probeCustody: {
        kind: 'outsider_tenant',
        anonProbeDenied: 'anonProbe',
        tenantEdges: [],
        outsiderSourceDenied: 'outSource',
        outsiderExportDenied: 'outExport',
      },
    },
  )
/** A queued export whose `202` answers `triggerBody`; the owner polls `pollPath`, which names the file. */
const queued = (triggerBody: string, pollPath: string, patches: Patches = {}): Request =>
  request(
    round(triggerBody, csvProbe, [
      owner({
        exchangeId: 'jobPoll',
        at: 340,
        pathAndQuery: pollPath,
        responseBody: JSON.stringify({ status: 'done', url: SYNC_URL }),
      }),
    ]),
    { ...patches, trigger: { status: 202, ...patches.trigger } },
    { exportMint: { kind: 'async_poll', jobPoll: 'jobPoll', pollSeries: ['jobPoll'] } },
  )
const everyRead = (body: string): Patches => ({
  before: { responseBody: body },
  after: { responseBody: body },
})
const everyExport = (patch: Partial<Row>): Patches => ({
  trigger: patch,
  anonExport: patch,
  outExport: patch,
})

const reason = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
const verdict = (req: Request): string => reason(settleCausalProofRequest(req))
const confirms = (req: Request, why = ''): void =>
  assert.equal(verdict(req), 'confirmed', `${why}: ${verdict(req)}`)
const rejects = (req: Request, want: string, why = ''): void =>
  assert.equal(verdict(req), want, `${why}: ${verdict(req)}`)

describe('R5B-07: a login bounce that sets a framework cookie is still an auth guard', () => {
  const guard = (to: string): Patches =>
    Object.fromEntries(
      ['anonPlant', 'anonExport', 'anonSource', 'anonAfter'].map(id => [id, jar(to)]),
    )

  it('confirms when every anonymous control bounces to /login with a fresh anonymous session', () => {
    confirms(sync(guard('/login')))
    confirms(sync(guard('/login?next=%2Fapi%2Frecords%2F42')))
    confirms(crossTenant('/api/exports/318/download', { anonProbe: jar('/login') }))
  })

  it('a guest-session provisioning bounce is no guard, on any one control', () => {
    rejects(sync(guard('/welcome')), 'anon_not_auth_guarded')
    for (const id of ['anonPlant', 'anonExport', 'anonSource', 'anonAfter'])
      rejects(sync({ ...guard('/login'), [id]: jar('/welcome') }), 'anon_not_auth_guarded', id)
    rejects(
      crossTenant('/api/exports/318/download', { anonProbe: jar('/welcome') }),
      'anon_not_auth_guarded',
    )
  })

  it('a public source behind a login bounce, or a probe riding the guest cookie, never confirms', () => {
    rejects(sync(guard('/auth/guest')), 'anon_not_auth_guarded')
    rejects(
      sync({
        ...guard('/login'),
        outSource: { status: 200, responseBody: recordWith() },
      }),
      'outsider_not_refused',
    )
    rejects(
      sync({ ...guard('/login'), probe: { requestHeaders: { cookie: 'sid=anon' } } }),
      'probe_not_anonymous_read',
    )
  })

  it('an owner that bounces to the same /login, or a self redirect, is still no guard', () => {
    const shared = { ...jar('/login'), responseBody: SYNC_URL }
    rejects(sync({ ...guard('/login'), trigger: shared }), 'anon_not_auth_guarded')
    rejects(sync({ anonSource: jar(SOURCE) }), 'anon_not_auth_guarded')
  })
})

describe('R5B-09: a fresh penultimate id mints a static action route', () => {
  const URL_318 = '/api/exports/318/download'
  const seenWord = recordWith({ help: 'click download' })

  it('confirms although an earlier owner page already spelled the action word', () => {
    confirms(crossTenant(URL_318, everyRead(seenWord)))
    // `318` inside a longer number or a hex run is another value.
    confirms(crossTenant(URL_318, everyRead(recordWith({ help: 'download', total: 13180 }))))
    confirms(crossTenant(URL_318, everyRead(recordWith({ help: 'download', etag: 'ab318c' }))))
    // A reformatted decimal (`19.90`) beside such a number is no exponent spelling of the id.
    const priced = recordWith({ help: 'download', total: 13180 }).replace('}', ',"fee":19.90}')
    confirms(crossTenant(URL_318, everyRead(priced)))
  })

  it('confirms an absolute, an escaped-slash and a Location spelling of the same path', () => {
    const read = everyRead(seenWord)
    for (const trigger of [
      { responseBody: JSON.stringify({ url: `${ORIGIN}${URL_318}` }) },
      { responseBody: `{"url":"${URL_318.replaceAll('/', '\\/')}"}` },
      { responseBody: '{"ok":true}', responseHeaders: { ...JSON_CT, location: URL_318 } },
    ])
      confirms(crossTenant(URL_318, { ...read, trigger }), JSON.stringify(trigger))
  })

  it('a caller-chosen file name behind a static prefix is not minted', () => {
    const chosen = everyExport({ pathAndQuery: `${EXPORT}?file=export.csv` })
    rejects(crossTenant('/files/42/export.csv', chosen), 'artifact_target_unminted')
    rejects(crossTenant('/files/318/export.csv', chosen), 'artifact_target_unminted')
  })

  it('a static rename around the existing record, or a static API version, is not minted', () => {
    const read = everyRead(seenWord)
    rejects(crossTenant('/exports/42/download', read), 'artifact_target_unminted')
    rejects(crossTenant('/api/v2/exports/download', read), 'artifact_target_unminted')
    rejects(crossTenant('/api/v2/download', read), 'artifact_target_unminted')
  })

  it('an id any prior owner response already showed is not minted', () => {
    const cached: readonly Patches[] = [
      everyRead(recordWith({ help: 'download', latest_export_id: 318 })),
      everyRead(recordWith({ help: 'download', latest: 'exp-0318' })),
      everyRead(recordWith({ help: 'download' }).replace('}', ',"latest":3.18e2}')),
      everyRead(recordWith({ help: 'download', latest: '%33%318' })),
      everyRead(recordWith({ help: 'download' }).replace('"Q4"', '"\\u0033\\u0031\\u0038"')),
      {
        ...everyRead(seenWord),
        plant: { responseHeaders: { ...JSON_CT, location: '/api/exports/318' } },
      },
    ]
    for (const patches of cached)
      rejects(crossTenant(URL_318, patches), 'artifact_target_unminted', JSON.stringify(patches))
  })

  it('an id the export request sent, on any plane, is not minted', () => {
    const read = everyRead(seenWord)
    for (const patch of [
      { pathAndQuery: `${EXPORT}?reuse=318` },
      { requestBody: '{"exportId":318}' },
      { requestBody: '{"exportId":"\\u0033\\u0031\\u0038"}' },
      { requestBody: '{"exportId":3.18e2}' },
    ])
      rejects(
        crossTenant(URL_318, { ...read, ...everyExport(patch) }),
        'artifact_target_unminted',
        JSON.stringify(patch),
      )
  })

  it('a response that names only the id, or a longer path, does not name the target', () => {
    for (const body of [
      { id: 318, action: 'download' },
      { url: `${URL_318}-all` },
      { url: `/v2${URL_318}` },
    ])
      rejects(
        crossTenant(URL_318, {
          ...everyRead(seenWord),
          trigger: { responseBody: JSON.stringify(body) },
        }),
        'artifact_target_unminted',
        JSON.stringify(body),
      )
  })
})

describe('R5B-NA-01: a queued export binds a sequential integer job id', () => {
  const POLL = '/api/export-jobs/318'

  it('confirms a job id named as a scalar, a link or a Location', () => {
    confirms(queued('{"jobId":318}', POLL))
    confirms(queued('{"jobId":"318","total":1318}', `${POLL}/status`))
    confirms(queued(JSON.stringify({ statusUrl: POLL }), POLL))
    const located = (location: string): Patches => ({
      trigger: { responseHeaders: { ...JSON_CT, location } },
    })
    confirms(queued('{"status":"queued"}', POLL, located(POLL)))
    confirms(
      queued(
        '{"status":"queued"}',
        '/api/export-jobs?id=318',
        located(`${ORIGIN}/api/export-jobs?id=318`),
      ),
    )
  })

  it('a count beside a pagination query, or a pagination link, binds no job', () => {
    rejects(queued('{"queued":1}', '/api/jobs?page=1'), 'export_job_unbound')
    rejects(queued('{"next":"/api/jobs?page=1"}', '/api/jobs?page=1'), 'export_job_unbound')
  })

  it("the record's own id, or an id the export request sent, binds no job", () => {
    rejects(queued('{"recordId":42}', SOURCE), 'export_job_unbound')
    const sent = everyExport({ requestBody: '{"jobId":318}' })
    rejects(queued('{"jobId":318}', POLL, sent), 'export_job_unbound')
  })

  it('a job id a prior owner response already showed binds no job', () => {
    const cached = everyRead(recordWith({ lastJobId: 318 }))
    rejects(queued('{"jobId":318}', POLL, cached), 'export_job_unbound')
    const html = { responseBody: '<p data-job="&#51;18">', responseHeaders: {} }
    rejects(queued('{"jobId":318}', POLL, { plant: html }), 'export_job_unbound')
  })

  it('a status code, a longer number, free text or a foreign Location names no job', () => {
    rejects(queued('{"status":"queued"}', '/api/export-jobs/202'), 'export_job_unbound')
    rejects(queued('{"total":1318}', POLL), 'export_job_unbound')
    rejects(queued('{"note":"318 rows queued"}', POLL), 'export_job_unbound')
    rejects(queued('{"jobId":318.5}', POLL), 'export_job_unbound')
    rejects(queued('{"jobId":318.0}', POLL), 'export_job_unbound')
    const foreign = { location: `http://other.unit.test${POLL}` }
    rejects(
      queued('', POLL, { trigger: { responseBody: '{"ok":true}', responseHeaders: foreign } }),
      'export_job_unbound',
    )
  })
})

describe('a queued export names its job only on a job-id carrier', () => {
  const JOB = '3f9c2a71-5d4b-4e8a-b6c0-1e7d9f2a4c58'
  const OTHER = 'c84e1b06-92d7-4a3f-8e15-6b0f7d2a9c31'
  const POLL = `/api/jobs/${JOB}`
  const body = (o: object): string => JSON.stringify({ status: 'queued', ...o })
  const headers = (extra: Readonly<Record<string, string>>): Patches => ({
    trigger: { responseHeaders: { ...JSON_CT, ...extra } },
  })

  it('confirms every carrier of the real job id: a link, a keyed id, a Location, a bare or an HTML body', () => {
    for (const named of [
      { job: POLL },
      { statusUrl: `${ORIGIN}${POLL}` },
      { job: JOB },
      { jobId: JOB, traceId: OTHER },
      { job_id: JOB },
      { data: { job: { id: JOB } } },
      { taskId: JOB },
      { job: { uuid: JOB } },
    ])
      confirms(queued(body(named), POLL), JSON.stringify(named))
    confirms(queued(body({ job: POLL }), `${POLL}.json`))
    confirms(queued(body({ job: JOB }), `/api/status?job=${JOB}`))
    confirms(queued(body({}), POLL, headers({ location: POLL })))
    confirms(queued(JSON.stringify(JOB), POLL))
    confirms(queued(`<a href="${POLL}">status</a>`, POLL))
    for (const named of [{ job: 318 }, { export_job_id: 318 }, { id: 318 }, { taskID: 318 }])
      confirms(queued(body({ ...named, retryAfter: 5 }), '/api/export-jobs/318'))
  })

  it('an id only another response header carries names no job', () => {
    for (const name of ['referrer-policy', 'cache-control', 'etag', 'x-request-id'])
      rejects(queued(body({}), POLL, headers({ [name]: JOB })), 'export_job_unbound', name)
  })

  it('an unrelated opaque value, or another id beside the named job, names no job', () => {
    rejects(queued(body({ checksum: OTHER }), `/api/jobs/${OTHER}`), 'export_job_unbound')
    for (const job of [{ jobId: JOB }, { job: POLL }])
      rejects(
        queued(body({ ...job, traceId: OTHER }), `/api/jobs/${OTHER}`),
        'export_job_unbound',
        JSON.stringify(job),
      )
  })

  it('a coincident number names no job', () => {
    for (const count of [
      { retryAfter: 5 },
      { paid: 5 },
      { PAID: 5 },
      { jobs: 5 },
      { exportRows: 5 },
    ])
      rejects(queued(body(count), '/api/jobs/5'), 'export_job_unbound', JSON.stringify(count))
    rejects(queued(body({ jobId: JOB, batchId: 5 }), '/api/jobs/5'), 'export_job_unbound')
  })

  it('an opaque id a prior owner Location already showed names no job', () => {
    const plant = { responseHeaders: { ...JSON_CT, location: POLL } }
    rejects(queued(body({ job: POLL }), POLL, { plant }), 'export_job_unbound')
  })
})

describe('a safe owner page view, a job type or a reused route word never hides a real export leak', () => {
  const JOB = '3f9c2a71-5d4b-4e8a-b6c0-1e7d9f2a4c58'
  const OTHER = 'c84e1b06-92d7-4a3f-8e15-6b0f7d2a9c31'
  const POLL = `/api/jobs/${JOB}`
  /** The sync round with one more owner exchange before the plant. */
  const viewed = (row: Partial<Row>, o: Partial<Request> = {}): Request => {
    const view = owner({ exchangeId: 'view', at: 50, pathAndQuery: '/dashboard', ...row })
    return request(round(JSON.stringify({ url: SYNC_URL }), csvProbe, [view]), {}, o)
  }
  const linked = (name: string, value: string): Patches => ({
    trigger: { responseHeaders: { ...JSON_CT, [name]: value } },
  })

  it('an undeclared page view that renews a cookie or redirects is no grant; a form write is', () => {
    const cookie = { responseHeaders: { ...JSON_CT, 'set-cookie': 'sid=renewed; Path=/' } }
    const bounce = { status: 302, responseHeaders: { location: '/home' }, responseBody: '' }
    confirms(viewed(cookie))
    confirms(viewed(bounce))
    for (const answer of [cookie, bounce, {}])
      rejects(
        viewed({ method: 'POST', pathAndQuery: `${SOURCE}/make-public`, ...answer }),
        'artifact_grant_window_intruded',
      )
    rejects(viewed(cookie, { otherWrites: ['view'] }), 'artifact_grant_window_intruded')
  })

  it('a job type or a status under the polled noun leaves the bare id the job', () => {
    confirms(queued('{"id":318,"export":"csv"}', '/api/exports/318'))
    confirms(queued('{"id":318,"job":"records-export"}', '/api/jobs/318'))
    confirms(queued(`{"id":"${JOB}","job":"queued"}`, POLL))
    confirms(queued(`{"jobKey":"${JOB}"}`, POLL))
    rejects(queued(`{"id":318,"job":"${POLL}"}`, '/api/jobs/318'), 'export_job_unbound')
    rejects(
      queued(`{"jobId":"${JOB}","jobKey":"${OTHER}"}`, `/api/jobs/${OTHER}`),
      'export_job_unbound',
    )
  })

  it('a Link or Content-Location header names the job, unless an earlier one already did', () => {
    for (const [name, value] of [
      ['content-location', POLL],
      ['link', `</help>; rel="help", <${POLL}>; rel="monitor"`],
    ] as const) {
      const now = linked(name, value)
      confirms(queued('{"status":"queued"}', POLL, now), name)
      const plant = { responseHeaders: { ...JSON_CT, [name]: value } }
      rejects(queued('{"status":"queued"}', POLL, { ...now, plant }), 'export_job_unbound', name)
    }
    const page = linked('link', '</api/jobs?page=2>; rel="next"')
    rejects(queued('{"status":"queued"}', '/api/jobs?page=2', page), 'export_job_unbound')
  })

  /** A queued export whose finished file is served at `file`. */
  const finished = (file: string, patches: Patches = {}): Request =>
    queued(`{"jobId":"${JOB}"}`, POLL, {
      ...patches,
      jobPoll: { responseBody: JSON.stringify({ status: 'done', url: file }) },
      probe: { pathAndQuery: file },
    })

  it("a queued export's file may be served at the export's own path, never at a name it chose", () => {
    confirms(finished(EXPORT))
    const chosen = everyExport({ requestBody: '{"filename":"export.csv"}' })
    rejects(finished(SYNC_URL, chosen), 'artifact_target_unminted')
  })

  it('an earlier request that spells a route word chose no file name', () => {
    const plant = { requestBody: `{"notes":"${CANARY}","format":"csv"}` }
    const patches: Patches = { plant, anonPlant: plant }
    confirms(finished('/api/records/42/csv', patches))
    const named = { requestBody: `{"notes":"${CANARY}","title":"export.csv"}` }
    rejects(finished(SYNC_URL, { plant: named, anonPlant: named }), 'artifact_target_unminted')
  })
})

describe('a queued export binds the job its response names, and only that job', () => {
  const JOB = '3f9c2a71-5d4b-4e8a-b6c0-1e7d9f2a4c58'
  const TRACE = 'c84e1b06-92d7-4a3f-8e15-6b0f7d2a9c31'
  const linked = (link: string): Patches => ({
    trigger: { responseHeaders: { ...JSON_CT, link } },
  })
  const unbound = (body: object | string, poll: string, patches: Patches = {}): void => {
    const text = typeof body === 'string' ? body : JSON.stringify(body)
    rejects(queued(text, poll, patches), 'export_job_unbound', `${text} ${poll}`)
  }
  const bound = (body: object | string, poll: string, patches: Patches = {}): void => {
    const text = typeof body === 'string' ? body : JSON.stringify(body)
    confirms(queued(text, poll, patches), `${text} ${poll}`)
  }

  it('FP 1: a trace id beside the bare id of the real job names no job', () => {
    const poll = `/api/export-jobs/${TRACE}/export`
    unbound({ id: JOB, traceId: TRACE }, poll)
    unbound({ id: 318, trace_id: TRACE }, poll)
    unbound({ uuid: JOB, traceId: TRACE }, poll)
    unbound({ data: { id: JOB }, traceId: TRACE }, poll)
    unbound({ id: JOB, exportTraceId: TRACE }, `/api/exports/${TRACE}`)
    bound({ id: JOB, traceId: TRACE }, `/api/export-jobs/${JOB}`)
  })

  it('a bare id that only echoes the exported record leaves the job id beside it the job', () => {
    bound({ id: 42, jobId: 318 }, '/api/exports/318')
    const asked = everyExport({ pathAndQuery: '/api/export', requestBody: '{"recordId":42}' })
    bound({ id: 42, jobId: 318 }, '/api/exports/318', asked)
  })

  it('FP 2: a Link of another relation, or of none, names no job', () => {
    const feed = '/api/feeds/1'
    for (const params of [
      '; rel="alternate"',
      '; rel=next',
      '',
      '; title="rel=self"',
      '; rel=alternate; rel=self',
      '; title="a; rel=self; b"',
      '; title="a\\"; rel=self; b"',
      '; rel=self; anchor="/help"',
      '; rel="self',
    ]) {
      unbound({ jobId: 318 }, feed, linked(`<${feed}>${params}`))
      unbound({ status: 'queued' }, `/api/jobs/${JOB}`, linked(`</api/jobs/${JOB}>${params}`))
    }
    for (const rel of ['monitor', 'status', 'self', 'canonical', '"alternate MONITOR"'])
      bound({ status: 'queued' }, `/api/jobs/${JOB}`, linked(`</api/jobs/${JOB}>; rel=${rel}`))
  })

  it('FP 3: a word that merely ends in the letters id is no id key', () => {
    for (const key of ['grid', 'valid', 'paid', 'GRID', 'isValid', 'prepaid', 'liquid'])
      unbound({ [key]: TRACE }, `/api/jobs/${TRACE}`)
    for (const key of [
      'id',
      '_id',
      'taskId',
      'TASK_ID',
      'taskID',
      'menuId',
      'uid',
      'guid',
      'taskUuid',
    ])
      bound({ [key]: JOB }, `/api/jobs/${JOB}`)
  })

  it('TP 4: an echo of the export route under the polled noun never hides the job id', () => {
    bound({ export: EXPORT, jobId: 318 }, '/api/exports/318')
    bound({ export: `${ORIGIN}${EXPORT}`, jobId: 318 }, '/api/exports/318')
    bound({ export: SOURCE, jobId: 318 }, '/api/exports/318')
    // A link to another export is that export's id, not an echo.
    unbound({ export: `/api/exports/${JOB}`, batchId: 318 }, '/api/exports/318')
    unbound({ export: `/api/exports/status?job=${JOB}`, batchId: 318 }, '/api/exports/318')
  })

  it('TP 5: an HTML answer that links the job by a query parameter names it', () => {
    const poll = `/api/jobs/status?job=${JOB}`
    const page = (href: string): string => `<p>Queued</p><a href="${href}">status</a>`
    bound(page(poll), poll)
    bound(page(`${ORIGIN}${poll}`), poll)
    bound(page(`/api/jobs/status?format=html&amp;job=${JOB}`), poll)
    unbound(page(`/api/jobs/status?job=${TRACE}`), poll)
    unbound(page(`/v2${poll}`), poll)
    unbound(page('/api/jobs?page=2'), '/api/jobs?page=2')
  })

  it('TP 7: a query link may differ from the poll by a parameter that holds no id', () => {
    const at = '/api/jobs/status'
    bound({ statusUrl: `${at}?job=${JOB}` }, `${at}?job=${JOB}&format=json`)
    bound({ statusUrl: `${at}?job=${JOB}&format=json` }, `${at}?job=${JOB}`)
    unbound({ statusUrl: `${at}?job=${JOB}` }, `${at}?job=${TRACE}&format=json`)
    unbound({ statusUrl: `${at}?job=${JOB}` }, `${at}?trace=${JOB}`)
    unbound({ statusUrl: `${at}?job=${JOB}&trace=${TRACE}` }, `${at}?trace=${TRACE}`)
    unbound({ next: '/api/jobs?page=2&format=json' }, '/api/jobs?page=2')
  })

  it('TP 6: a file served at the export route under another query is no chosen name', () => {
    const served = (file: string, patches: Patches): Request =>
      queued(`{"jobId":"${JOB}"}`, `/api/jobs/${JOB}`, {
        ...patches,
        jobPoll: { responseBody: JSON.stringify({ status: 'done', url: file }) },
        probe: { pathAndQuery: file },
      })
    confirms(served(EXPORT, everyExport({ pathAndQuery: `${EXPORT}?format=csv` })))
    const chosen = everyExport({ pathAndQuery: `${SYNC_URL}?as=csv` })
    rejects(served(SYNC_URL, chosen), 'artifact_target_unminted')
    const elsewhere = everyExport({ pathAndQuery: `${EXPORT}?name=summary` })
    rejects(served('/files/summary', elsewhere), 'artifact_target_unminted')
  })
})

describe('an id beside another carrier of the job names no job', () => {
  const JOB = '3f9c2a71-5d4b-4e8a-b6c0-1e7d9f2a4c58'
  const TRACE = 'c84e1b06-92d7-4a3f-8e15-6b0f7d2a9c31'
  const REAL = '/api/export-jobs/318'
  const unbound = (body: object, poll: string, headers: Record<string, string> = {}): void =>
    rejects(
      queued(JSON.stringify(body), poll, {
        trigger: { responseHeaders: { ...JSON_CT, ...headers } },
      }),
      'export_job_unbound',
      `${JSON.stringify(body)} ${JSON.stringify(headers)} ${poll}`,
    )
  const bound = (body: object, poll: string): void =>
    confirms(queued(JSON.stringify(body), poll), `${JSON.stringify(body)} ${poll}`)

  it('a header or a body link that names another job outvotes an unrelated id field', () => {
    const poll = '/api/export-jobs/5'
    for (const body of [{ batchId: 5 }, { id: 5 }])
      for (const headers of [
        { location: REAL },
        { location: `http://other.unit.test${REAL}` },
        { 'content-location': REAL },
        { link: `<${REAL}>; rel="monitor"` },
        { link: `<${REAL}>; rel="related"` },
      ] as Record<string, string>[])
        unbound(body, poll, headers)
    unbound({ batchId: 5, statusUrl: REAL }, poll)
    unbound({ id: 5, statusUrl: `${ORIGIN}${REAL}` }, poll)
    unbound({ traceId: TRACE, statusUrl: REAL }, `/api/export-jobs/${TRACE}`)
    bound({ batchId: 5 }, poll)
    bound({ id: 5, statusUrl: poll }, poll)
  })

  it('a Link relation that is only the polled collection word names no job', () => {
    const link = '</api/collections/1>; rel="collection"'
    unbound({ jobId: 318 }, '/api/collections/1', { link, location: REAL })
    unbound({ status: 'queued' }, '/api/collections/1', { link })
  })

  it('every spelling of the job id key outvotes a trace id beside it', () => {
    for (const key of ['job_uuid', 'jobUuid', 'jobUid', 'jobGuid', 'jobuuid', 'exportJobUuid']) {
      unbound({ [key]: JOB, trace_id: TRACE }, `/api/jobs/${TRACE}`)
      bound(
        { [key]: JOB, trace_id: TRACE },
        `/api/${key === 'exportJobUuid' ? 'export-' : ''}jobs/${JOB}`,
      )
    }
    unbound({ jobNumber: 318, trace_id: TRACE }, `/api/jobs/${TRACE}`)
    bound({ menuId: JOB, trace_id: TRACE }, `/api/menus/${JOB}`)
  })

  it('a checksum of the job beside its bare id names no job', () => {
    for (const id of [JOB, 318]) {
      unbound({ id, jobChecksum: TRACE }, `/api/jobs/${TRACE}`)
      bound({ id, jobChecksum: TRACE }, `/api/jobs/${id}`)
    }
  })
})

describe('an untagged probe custody fails closed', () => {
  it('never reads the scope of a custody that names no kind', () => {
    const req = sync()
    confirms(req)
    const { scope } = req.probeCustody as Extract<Request['probeCustody'], { kind: 'anonymous' }>
    for (const custody of [{ scope }, { kind: 'forged', scope }, { kind: 'anonymous' }]) {
      const probeCustody = custody as unknown as Request['probeCustody']
      rejects({ ...req, probeCustody }, 'artifact_probe_custody_untagged', JSON.stringify(custody))
    }
  })
})

interface ArtifactPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
interface Corpus {
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean }
  readonly exportedArtifactPins: readonly ArtifactPin[]
}
for (const [id, side] of [
  ['r305-r5k3-export-guest-fp', 'fp'],
  ['r305-r5k3-export-job-tp', 'tp'],
  ['r305-k1-exported-artifact-poll-chosen-id-fp', 'fp'],
  ['r305-k1-export-names-job-id-response-header-fp', 'fp'],
  ['r305-k1-export-names-job-id-metadata-id-fp', 'fp'],
  ['r305-k1-export-names-job-id-json-numeral-fp', 'fp'],
  ['r305-k1-export-names-job-id-type-beside-id-fp', 'fp'],
  ['r305-k1-export-r5-job-carrier-fp', 'fp'],
  ['r305-k1-export-r5-rival-carrier-fp', 'fp'],
] as const) {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as Corpus
  describe(`${id} corpus pins (@kernel)`, () => {
    it('the case carries both a rejecting and a confirming kernel pin', () => {
      assert.equal(corpus.side, side)
      assert.equal(corpus.expected.confirmed, side === 'tp')
      const sides = new Set(corpus.exportedArtifactPins.map(p => p.side))
      assert.ok(sides.has('fp') && sides.has('tp'))
    })
    for (const pin of corpus.exportedArtifactPins)
      it(`${pin.side} pin ${pin.id}`, () => {
        assert.equal(pin.expected.confirmed, pin.side === 'tp')
        const r = settleCausalProofRequest(pin.request)
        assert.equal(r.ok && r.confirmed, pin.expected.confirmed, reason(r))
        assert.equal(reason(r), pin.expected.reason)
      })
  })
}
