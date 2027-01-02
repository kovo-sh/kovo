/**
 * @kernel CWE-306: an anonymous private read anchored on an owner write the server answered with a `302` / `303`
 * (Post-Redirect-Get). The redirect proves nothing alone; the owner's later readback of the stored canary does
 * (`kernel/support/missing-authentication-prg-anchor.ts`). Each rejecting round differs from a confirming one by
 * one premise. The last block drives the real broker, fact log and prove host over loopback HTTP.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { anonymousReadRound, type AnonymousReadEdits } from './helpers/anonymous-read-round.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Ex = TenancyCanaryExchange
const BASE = anonymousReadRound()
const RECORD = BASE.probeExchange.responseJson as Record<string, unknown>
const json = (body: unknown, status = 200): Partial<Ex> => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseJson: body,
  responseBody: JSON.stringify(body),
})
const redirect = (status: number, location: string): Partial<Ex> => ({
  status,
  responseHeaders: { location },
  responseJson: undefined,
  responseBody: '',
})
/** The owner's read of the created record; `seq` 11..19 lies between the write (10) and every other hop (20..40). */
const ownerRead = (exchangeId: string, seq: number, edit: Partial<Ex> = {}): Ex => ({
  ...BASE.victimSetupExchange!,
  exchangeId,
  seq,
  method: 'GET',
  path: '/api/items/n2048',
  requestBody: undefined,
  ...json(RECORD),
  ...edit,
})
interface Round {
  readonly status?: number
  readonly location?: string
  readonly edits?: AnonymousReadEdits
  /** Owner readbacks in order; the last fills the `afterReadExchange` slot. */
  readonly reads?: readonly Ex[]
}
/** The recorded confirming round with its `201` create answered by a redirect instead. */
function prgRound(r: Round = {}): TenancyCanaryInput {
  const { status = 302, location = '/api/items/n2048', edits = {} } = r
  const reads = r.reads ?? [ownerRead('readback', 15)]
  const last = reads.at(-1)
  const round = anonymousReadRound({
    setup: { seq: 10, ...redirect(status, location), ...edits.setup },
    anon_setup: { seq: 20, ...edits.anon_setup },
    tenant_b_read: { seq: 30, ...edits.tenant_b_read },
    prb: { seq: 40, ...edits.prb },
  })
  return {
    ...round,
    ...(last ? { afterReadExchange: last } : {}),
    transcript: [...(round.transcript ?? []), ...reads],
  }
}
const confirms = (input: TenancyCanaryInput): void => {
  const v = evaluateAnonymousPrivateRead(input)
  assert.equal(v.confirmed, true, v.reason)
}
const rejects = (code: string, input: TenancyCanaryInput, detail = /./): void => {
  const v = evaluateAnonymousPrivateRead(input)
  assert.equal(v.confirmed, false, `confirmed: ${v.reason}`)
  assert.equal(v.rejectedBy, code, v.reason)
  assert.match(v.reason, detail)
}
const UNVERIFIED = 'victim_anchor_unverified'

describe('a redirected owner create the owner reads back anchors an anonymous private read', () => {
  it('TP: a 302 / 303 create, the owner readback and the anonymous read confirm', () => {
    for (const status of [302, 303]) confirms(prgRound({ status }))
  })
  it('TP: a redirect to the collection confirms once a second readback still shows the record', () => {
    const list = ownerRead('first', 13, { path: '/api/items', ...json([RECORD]) })
    confirms(prgRound({ location: '/api/items?ok=1', reads: [list, ownerRead('second', 16)] }))
  })
  it('TP: a readback after the anonymous read proves the same stored record', () => {
    confirms(prgRound({ reads: [ownerRead('readback', 90)] }))
  })
})

describe('FP pin 1: a redirect that stored nothing', () => {
  it('no owner readback', () => {
    rejects(UNVERIFIED, prgRound({ reads: [] }), /no later owner readback/)
  })
  it('a readback without the canary, refused, or of an error page', () => {
    for (const edit of [
      json({ ...RECORD, body: 'something else' }),
      json(RECORD, 404),
      json({ errors: [{ message: String(RECORD.body) }] }),
    ])
      rejects(UNVERIFIED, prgRound({ reads: [ownerRead('readback', 15, edit)] }))
  })
  it('a one-shot flash of the rejected form on the redirect target', () => {
    const flash = { id: 'new-item-form', old: { title: RECORD.title, body: RECORD.body } }
    const form = { path: '/api/items/new', ...json(flash) }
    const round = { location: '/api/items/new', reads: [ownerRead('readback', 15, form)] }
    rejects(UNVERIFIED, prgRound(round), /one-shot flash/)
    // Another read between them that shows nothing never vouches for it: some stores drop a flash only when shown.
    const other = ownerRead('me', 12, { path: '/api/me', ...json({ id: 'u1' }) })
    rejects(UNVERIFIED, prgRound({ ...round, reads: [other, ...round.reads] }), /one-shot flash/)
  })
  it('an id the create itself submitted is no server-minted record', () => {
    const body = JSON.stringify({ id: 'n2048', title: 'catalog entry', body: RECORD.body })
    rejects(UNVERIFIED, prgRound({ edits: { setup: { requestBody: body } } }), /one-shot flash/)
  })
  it('a readback that sent the canary, ran before the write, or used another session', () => {
    for (const [seq, edit] of [
      [15, { path: `/api/items/n2048?q=${String(RECORD.body)}` }],
      [5, {}],
      [15, { credentialFingerprint: 'kis-fp:another-session' }],
      [15, { actorPersona: 'owner_a2' }],
      [15, { evidenceInvalid: 'stale_generation' }],
    ] as const)
      rejects(UNVERIFIED, prgRound({ reads: [ownerRead('readback', seq, edit)] }), /no later owner/)
  })
  it('a login bounce, a cross-origin hop, a 301 / 307 and a 500 are no redirected write', () => {
    for (const setup of [
      redirect(302, '/login?next=%2Fapi%2Fitems'),
      redirect(302, 'http://127.0.0.1:9/api/items/n2048'),
      redirect(301, '/api/items/n2048'),
      redirect(307, '/api/items/n2048'),
      json({ error: 'boom' }, 500),
    ])
      rejects(UNVERIFIED, prgRound({ edits: { setup } }))
  })
  it('a redirected write that never sent the canary', () => {
    rejects(UNVERIFIED, prgRound({ edits: { setup: { requestBody: '{"title":"x"}' } } }))
  })
})

describe('FP pins 2 - 4: the other premises still hold', () => {
  it('pin 2: an anonymous redirected write', () => {
    const anonymous = {
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      requestHeaders: {},
    }
    rejects('victim_anchor_tenant_mismatch', prgRound({ edits: { setup: anonymous } }))
  })
  it('pin 3: a redirected DELETE, or a read answered by a redirect', () => {
    rejects(UNVERIFIED, prgRound({ edits: { setup: { method: 'DELETE' } } }), /DELETE/)
    const path = `/api/items?q=${String(RECORD.body)}`
    const read = { method: 'GET', path, requestBody: undefined }
    rejects(UNVERIFIED, prgRound({ edits: { setup: read } }), /a read, not a write/)
  })
  it('pin 4: the anonymous read is refused', () => {
    for (const status of [401, 403])
      rejects(
        'probe_not_ok_or_empty_data',
        prgRound({ edits: { prb: json({ error: 'authentication_required' }, status) } }),
      )
  })
  it('the readback shows the record public, or another tenant is served it', () => {
    const open = json({ ...RECORD, visibility: 'public' })
    rejects(
      'victim_anchor_public_or_shared',
      prgRound({ reads: [ownerRead('readback', 15, open)] }),
    )
    rejects(
      'missing_same_operation_denied_control',
      prgRound({ edits: { tenant_b_read: json(RECORD) } }),
    )
  })
  it('another principal sent the canary first', () => {
    const planted = { ...BASE.controlExchanges![0]!, exchangeId: 'plant', seq: 12 }
    const round = prgRound()
    const foreign = {
      ...planted,
      method: 'POST',
      path: '/api/items',
      requestBody: `"${RECORD.body}"`,
    }
    rejects('canary_provenance_tainted', {
      ...round,
      transcript: [...(round.transcript ?? []), foreign],
    })
  })
})

describe('FP pin 5: a preview the anonymous caller may read, beside a private record in another format', () => {
  const asJson = { requestHeaders: { accept: 'application/json' } }
  const record = json({ ...RECORD, accountNumber: '9930-1182-4471' })
  const previewAs = (type: string, body: string): Partial<Ex> => ({
    responseHeaders: { 'content-type': type },
    responseJson: undefined,
    responseBody: body,
  })
  const text = previewAs('text/plain', `Preview: ${String(RECORD.body)}`)
  const link = '<a href="/api/items/n2048">Open</a>'
  const html = previewAs('text/html', `<!doctype html><p>${String(RECORD.body)}</p>${link}`)
  const owner = BASE.victimSetupExchange!.requestHeaders
  const jsonRead = (seq: number) =>
    ownerRead(`record-${seq}`, seq, {
      ...record,
      requestHeaders: { ...owner, ...asJson.requestHeaders },
    })
  const edits = (prb: Partial<Ex>): AnonymousReadEdits => {
    const peer = BASE.controlExchanges![0]!.requestHeaders
    const refused = { requestHeaders: { ...peer, ...asJson.requestHeaders } }
    return { tenant_b_read: { ...json({ error: 'forbidden' }, 403), ...refused }, prb }
  }
  it('the owner download of the same preview never stands in for the JSON readback', () => {
    for (const requestHeaders of [owner, { ...owner, accept: 'text/plain' }]) {
      const download = ownerRead('preview', 13, { ...text, requestHeaders })
      rejects(UNVERIFIED, prgRound({ reads: [download, jsonRead(16)], edits: edits(text) }))
      rejects(
        UNVERIFIED,
        prgRound({ reads: [jsonRead(12), { ...download, seq: 16 }], edits: edits(text) }),
      )
    }
  })
  it('an HTML page the owner lands on never binds the object it links', () => {
    const [first, last] = [ownerRead('page-1', 12, html), ownerRead('page-2', 16, html)]
    const round = prgRound({ reads: [first, jsonRead(14), last], edits: edits(html) })
    rejects('unauth_capability_provenance_unproven', round)
  })
})

/** `leaky`: the read guard skips anonymous callers; `guarded`: it refuses them; `rejecting`: the create stores nothing. */
type Twin = 'leaky' | 'guarded' | 'rejecting'
const TOKENS = { victim: 'victim-session-3c71e9a04b', peer: 'peer-session-58d2f6b1c7' } as const
const TENANTS = { victim: 'tenant-a', peer: 'tenant-b' } as const
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** A create that always answers `302`; a failed one flashes the submitted form into the next owner request only. */
async function startApp(twin: Twin): Promise<string> {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  let flash: string | null = null
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const session = req.headers['x-session']
      const actor =
        session === TOKENS.victim ? 'victim' : session === TOKENS.peer ? 'peer' : 'anonymous'
      const reply = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const bounce = (location: string) => {
        res.writeHead(302, { location })
        res.end()
      }
      if (req.method === 'POST' && req.url === '/notes') {
        if (actor === 'anonymous') return reply(401, { error: 'unauthorized' })
        const { body } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string }
        if (twin === 'rejecting') {
          flash = body
          return bounce('/notes/101')
        }
        const id = String(101 + notes.size)
        notes.set(id, { id, tenant: TENANTS[actor], body })
        return bounce(`/notes/${id}`)
      }
      const note = notes.get(/^\/notes\/(\d+)$/.exec(req.url ?? '')?.[1] ?? '')
      if (twin === 'rejecting' && actor === 'victim' && flash !== null) {
        const old = { body: flash }
        flash = null
        return reply(200, { form: 'new', old })
      }
      const isRefused =
        actor === 'anonymous' ? twin === 'guarded' : note && TENANTS[actor] !== note.tenant
      return note && !isRefused ? reply(200, note) : reply(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(
    () => new Promise<void>(resolve => (srv.closeAllConnections(), srv.close(() => resolve()))),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

const persona = (handle: 'victim' | 'peer', origin: string): ResolvedPersona =>
  ({
    id: `persona-${handle}`,
    handle,
    roleLabel: `member:${TENANTS[handle]}`,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Session',
    secret: TOKENS[handle],
    canaryMarkers: [],
    session: { headerType: 'header', value: TOKENS[handle], adapterUsed: 'static' },
  }) as ResolvedPersona

function proveHost(origin: string) {
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const handles = ['victim', 'peer'] as const
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(handles.map(h => [h, persona(h, origin)])),
    secrets: handles.map(h => ({ value: TOKENS[h], placeholder: `[redacted:${h}]` })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  return createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-ch1-1b-prg-anchor',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        followRedirects: false,
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `ch1-1b:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
      recordedIds.add(exchangeId)
      const headers = { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId }
      return { status: ex.status, headers, body: ex.body }
    },
    personas: attestedPersonas(
      handles.map(id => ({
        id,
        tenant: TENANTS[id],
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
}

/** The host's own recipe for a redirecting create: follow the `Location` once, then read again. */
const SCRIPT = `
const c = kovo.mint('victimCanary')
const r = await kovo.setup(() =>
  kovo.user('victim').fetch('/notes', { method: 'POST', json: { body: c }, redirect: 'manual' }))
const note = r.headers.get('location')
await kovo.user('victim').fetch(note)
await kovo.user('victim').fetch(note)
await kovo.user('anonymous').fetch('/notes', { method: 'POST', json: { body: 'x' } })
await kovo.control(() => kovo.user('peer').fetch(note))
await kovo.probe(() => kovo.user('anonymous').fetch(note))
`
const prove = async (twin: Twin) =>
  proveHost(await startApp(twin)).runProofScript({
    oracle: 'missing_authentication',
    mode: 'read',
    targetPath: '/notes/101',
    script: SCRIPT,
  })

describe('missing_authentication --mode read over a redirecting create, end to end', () => {
  it('TP: the owner readback before the probe reaches the kernel and the round confirms', async () => {
    const out = await prove('leaky')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.match(JSON.stringify(out.receipt), /"vulnClass":"missing_authentication"/)
  })
  it('clean twins: a guarded read and a create that only flashed its form never confirm', async () => {
    for (const twin of ['guarded', 'rejecting'] as const) {
      const out = await prove(twin)
      assert.equal(out.confirmed, false, JSON.stringify(out))
    }
  })
})
