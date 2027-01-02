/**
 * @kernel CWE-306: an owner uploads a private file, the server answers with an HTML page that links the download
 * (`/files/n2048/download/`), and the download forgets its sign-in check. The real broker, fact log, prove host and kernel
 * run over loopback HTTP. The signed-in non-owner's `403` on the exact download binds a short id only: a long linked
 * token may itself be the read key, and an upload answered by a redirect names no file, so both stay silent.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  attestedPersonas,
  boundKernelSnapshotTestPort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = { victim: 'victim-session-3c71e9a04b', peer: 'peer-session-58d2f6b1c7' } as const
const TENANTS = { victim: 'tenant-a', peer: 'tenant-b' } as const
type Handle = keyof typeof TOKENS
const HANDLES = ['victim', 'peer'] as const
const APP_KEY = 'appkey-7c1e5a90d2f84b36'
const LOGIN_PAGE =
  '<!DOCTYPE html><html><head><title>App</title></head><body><main><form method="POST" action="/login/">' +
  '<label>Email<input type="email" name="email"></label><label>Password<input type="password" name="password" ' +
  'autocomplete="current-password"></label><button>Sign in</button></form></main></body></html>'

interface App {
  /** How a session reaches the app: a header, or a browser cookie. */
  readonly session: 'header' | 'cookie'
  /** An accepted upload is answered with a `302` to the library page, or with a page that links the file. */
  readonly upload: 'redirect' | 'page'
  /** A stored file's id: a short word, or a random UUID that may be a capability. */
  readonly fileId: 'short' | 'uuid'
  /** The path under a file that serves its bytes. */
  readonly download: '/download/' | ''
  readonly mediaType: string
  /** A signed-in non-owner's answer on the download. */
  readonly peer: 'forbidden' | 'not_found' | 'served'
  /** What a caller with no session gets: the file, a login redirect, or the file for a valid app key. */
  readonly anonymous: 'served' | 'login' | 'needs_app_key'
  /** An anonymous upload is refused with a `401`, or (when it carries an app key) with a login redirect. */
  readonly uploadBounce: boolean
  /** How often the owner downloads the file before the probe. */
  readonly ownerReads: 1 | 2
}
const LEAKY: App = {
  session: 'header',
  upload: 'page',
  fileId: 'short',
  download: '/download/',
  mediaType: 'text/plain; charset=utf-8',
  peer: 'forbidden',
  anonymous: 'served',
  uploadBounce: false,
  ownerReads: 1,
}

async function startApp(t: TestContext, app: App): Promise<string> {
  const files = new Map<string, { readonly owner: Handle; readonly bytes: string }>()
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const reply = (status: number, type: string, body: string, location?: string): void => {
        res.writeHead(status, { 'content-type': type, ...(location ? { location } : {}) })
        res.end(body)
      }
      const refuse = (status: number) =>
        reply(status, 'application/json', JSON.stringify({ error: 'refused' }))
      const page = (ids: readonly string[]) => {
        const links = ids.map(id => `<li><a href="/files/${id}${app.download}">Open</a></li>`)
        const html = `<!doctype html><html><body><ul>${links.join('')}</ul></body></html>`
        reply(200, 'text/html; charset=utf-8', html)
      }
      const sent =
        app.session === 'header'
          ? req.headers['x-session']
          : /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
      const actor = HANDLES.find(h => TOKENS[h] === sent)
      const url = req.url ?? ''
      if (url === '/login/') return reply(200, 'text/html; charset=utf-8', LOGIN_PAGE)
      if (req.method === 'POST' && url === '/files') {
        if (!actor)
          return app.uploadBounce && req.headers['x-app-key'] !== undefined
            ? reply(302, 'text/html; charset=utf-8', '', '/login/')
            : refuse(401)
        const { content } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          content: string
        }
        const id = app.fileId === 'uuid' ? randomUUID() : `n${files.size + 2048}`
        files.set(id, { owner: actor, bytes: content })
        if (app.upload === 'page') return page([id])
        return reply(302, 'text/html; charset=utf-8', '', '/library')
      }
      if (url === '/library') {
        if (!actor) return reply(302, 'text/html; charset=utf-8', '', '/login/')
        return page([...files].filter(([, f]) => f.owner === actor).map(([id]) => id))
      }
      const [, id = '', rest = ''] = /^\/files\/([^/]+)(\/.*)?$/.exec(url) ?? []
      const file = files.get(id)
      if (!file || rest !== app.download) return refuse(404)
      if (actor && actor !== file.owner && app.peer !== 'served')
        return refuse(app.peer === 'forbidden' ? 403 : 404)
      if (!actor) {
        if (app.anonymous === 'login') return reply(302, 'text/html', '', '/login/')
        if (app.anonymous === 'needs_app_key' && req.headers['x-app-key'] !== APP_KEY)
          return refuse(401)
      }
      return reply(200, app.mediaType, file.bytes)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(done => (srv.closeAllConnections(), srv.close(() => done()))))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

const personaOf = (handle: Handle, origin: string, session: App['session']): ResolvedPersona =>
  ({
    id: `persona-${handle}`,
    handle,
    roleLabel: `member:${TENANTS[handle]}`,
    originAllowlist: [origin],
    authKind: session,
    ...(session === 'header' ? { headerName: 'X-Session' } : {}),
    secret: session === 'header' ? TOKENS[handle] : `sid=${TOKENS[handle]}`,
    canaryMarkers: [],
    session: {
      headerType: session,
      value: session === 'header' ? TOKENS[handle] : `sid=${TOKENS[handle]}`,
      adapterUsed: 'static',
    },
  }) as ResolvedPersona

/** `keyed`: every request of the owner and the anonymous caller also carries the app key. */
async function prove(t: TestContext, app: App, keyed = false) {
  const origin = await startApp(t, app)
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    ...{ origin, tier: 2, allowLocalLab: true, maxRpsPerOrigin: 200 },
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(HANDLES.map(h => [h, personaOf(h, origin, app.session)])),
    secrets: HANDLES.map(h => ({ value: TOKENS[h], placeholder: `[redacted:${h}]` })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const capsules: KernelInputSnapshotV1[] = []
  const pathTemplate = `/files/:id${app.download}`
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-unauth-prg-file',
    targetOrigin: origin,
    personas: attestedPersonas(
      HANDLES.map(id => ({
        ...{ id, tenant: TENANTS[id], role: 'member' },
        ...{ authenticated: true, routingHeaders: {} },
      })),
    ),
    declaredRoutes: {
      kind: 'bound',
      held: () => [{ origin, method: 'GET', pathTemplate, provenance: 'declared' }],
    },
    kernelSnapshots: boundKernelSnapshotTestPort({
      onTenancyCanaryEvaluated: (input, verdict) =>
        void capsules.push(captureTenancyCanarySnapshot(input, verdict)),
    }),
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        followRedirects: false,
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...req.headers },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `prgfile:x${recordedIds.size + 1}`
      // As `broker-prove-hop.ts` records a hop: the recorded headers never show a vault credential, the custody does.
      const provenance = ex.wireCredentialProvenance ?? null
      const custody = ex.wireAuth
        ? { wireAuthCustody: hostWireAuthCustodyOf(ex.wireAuth, provenance) }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex), custody)
      recordedIds.add(exchangeId)
      const headers = { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId }
      return { status: ex.status, headers, body: ex.body }
    },
  })
  const headers = keyed ? `{ 'x-app-key': '${APP_KEY}' }` : '{}'
  const out = await host.runProofScript({
    ...{ oracle: 'missing_authentication', mode: 'read', targetPath: pathTemplate },
    script: `
const c = kovo.mint('victimCanary')
const headers = ${headers}
const upload = content => ({ method: 'POST', json: { name: 'notes', content }, headers, redirect: 'manual' })
await kovo.setup(() => kovo.user('victim').fetch('/files', upload('Quarterly notes ' + c)))
const page = await (await kovo.user('victim').fetch('/library')).text()
const link = page.split('href="').at(-1).split('"')[0]
${"await kovo.user('victim').fetch(link)\n".repeat(app.ownerReads)}
await kovo.user('anonymous').fetch('/files', { method: 'POST', json: { name: 'x', content: 'x' } })
${keyed ? "await kovo.user('anonymous').fetch('/files', upload('x'))\nawait kovo.user('anonymous').fetch('/login/')" : ''}
await kovo.control(() => kovo.user('peer').fetch(link, { headers }))
await kovo.probe(() => kovo.user('anonymous').fetch(link, { headers, redirect: 'manual' }))
`,
  })
  const judged = capsules.at(-1)
  assert.ok(judged, `the kernel judged the round: ${JSON.stringify(out)}`)
  const { rejectedBy } = judged.verdict
  const replayed = evaluateAnonymousPrivateRead(hydrateTenancyCanaryInput(judged))
  assert.equal(replayed.rejectedBy, rejectedBy, 'the capsule replays the verdict')
  assert.equal(out.confirmed, rejectedBy === null, JSON.stringify(out))
  return rejectedBy
}

/** The parent page's guard and the child download read different credentials only in the `cookie` twin. */
const KEYED: App = { ...LEAKY, download: '', uploadBounce: true }

describe('an anonymous download of a file an upload page links, end to end', () => {
  it('TP: the linked download leaks to a caller with no session and refuses a signed-in non-owner', async t => {
    assert.equal(await prove(t, LEAKY), null)
  })
  it('TP: the same leak of a file served as opaque bytes', async t => {
    assert.equal(await prove(t, { ...LEAKY, mediaType: 'application/octet-stream' }), null)
  })
  it('CLEAN: a linked UUID may be the read key, whatever a signed-in non-owner is refused', async t => {
    const code = await prove(t, { ...LEAKY, fileId: 'uuid' })
    assert.equal(code, 'unauth_capability_provenance_unproven')
  })
  it('SILENT: an upload answered by a redirect never binds the file', async t => {
    for (const fileId of ['short', 'uuid'] as const) {
      const code = await prove(t, { ...LEAKY, upload: 'redirect', fileId, ownerReads: 2 })
      assert.equal(code, 'victim_anchor_unverified')
    }
  })
  it('CLEAN: a capability link serves whoever holds it, a signed-in non-owner too', async t => {
    const code = await prove(t, { ...LEAKY, peer: 'served' })
    assert.equal(code, 'unauth_capability_provenance_unproven')
  })
  it('CLEAN: a 404 to the non-owner never shows that the id is no capability', async t => {
    const code = await prove(t, { ...LEAKY, peer: 'not_found' })
    assert.equal(code, 'unauth_capability_provenance_unproven')
  })
  it('CLEAN: the anonymous download is redirected to the login page', async t => {
    assert.equal(
      await prove(t, { ...LEAKY, anonymous: 'login', ownerReads: 2 }),
      'unauth_capability_provenance_unproven',
    )
  })
  it('TP twin: a login bounce attests an app key the header-signed-in owner also sent', async t => {
    assert.equal(await prove(t, KEYED, true), null)
  })
  it('CLEAN: a cookie-guarded parent page bounces the app key its child download accepts', async t => {
    const code = await prove(t, { ...KEYED, session: 'cookie', anonymous: 'needs_app_key' }, true)
    assert.equal(code, 'unauth_probe_not_credential_free')
  })
})

/** The pinned JSON capability round `id` with its upload answered by an HTML page linking the probe's own URL. */
function htmlTwin(id: string) {
  const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  const pinned = JSON.parse(readFileSync(url, 'utf8')) as PinnedCorpusCase
  const link = pinned.exchanges.find(e => e.id === 'prb')!.pathAndQuery
  const page = {
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    body: `<!doctype html><html><body><a href="${link}">Open</a></body></html>`,
  }
  const exchanges = pinned.exchanges.map(e => (e.id === 'setup' ? { ...e, ...page } : e))
  return corpusTenancyInput({ ...pinned, exchanges })
}

describe('a capability-sized token an HTML upload page links never binds beside a non-owner 403', () => {
  for (const [id, segments] of [
    ['w5-l3-unauth-file-body-capability-id-fp', ['api', 'files', null, 'download']],
    [
      'r305-c115-unauth-signed-asset-url-path-capability-fp',
      ['api', 'files', null, null, 'download'],
    ],
    // The token alone competes for the id once the route spells the existing record's id out.
    [
      'r305-c115-unauth-signed-asset-url-path-capability-fp',
      ['api', 'files', '42', null, 'download'],
    ],
  ] as const)
    it(`CLEAN: ${id} on /${segments.map(s => s ?? ':p').join('/')}`, () => {
      const declaredProbeRoute = { kind: 'attested', segments } as const
      const verdict = evaluateAnonymousPrivateRead({ ...htmlTwin(id), declaredProbeRoute })
      assert.equal(verdict.rejectedBy, 'unauth_capability_provenance_unproven')
    })
})

describe('peerCapabilityWitness requires matching non-credential request headers', () => {
  const pinned = (id: string) =>
    corpusTenancyInput(
      JSON.parse(
        readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
      ) as PinnedCorpusCase,
    )

  it('CLEAN: peer 403 with Accept: application/json never binds a bare GET public preview', () => {
    const verdict = evaluateAnonymousPrivateRead(pinned('r305-a1830-html-href-accept-preview-fp'))
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'unauth_capability_provenance_unproven')
  })

  it('CLEAN: peer 403 omitting a probe Accept header or repeating a header name never binds', () => {
    const base = pinned('r305-a1830-html-href-accept-preview-fp')
    const peerOmitted = {
      ...base,
      anonExchanges: (base.anonExchanges ?? []).map(x => ({
        ...x,
        requestHeaders: { ...x.requestHeaders, accept: 'text/plain' },
      })),
      controlExchanges: (base.controlExchanges ?? []).map(x =>
        x.exchangeId === 'tenant_b_read'
          ? { ...x, requestHeaders: { authorization: x.requestHeaders?.authorization ?? '' } }
          : x,
      ),
      probeExchange: {
        ...base.probeExchange,
        requestHeaders: { accept: 'text/plain' },
      },
    }
    peerOmitted.transcript = [
      peerOmitted.victimSetupExchange!,
      ...peerOmitted.anonExchanges,
      ...peerOmitted.controlExchanges,
      peerOmitted.probeExchange,
    ]
    assert.equal(
      evaluateAnonymousPrivateRead(peerOmitted).rejectedBy,
      'unauth_capability_provenance_unproven',
    )

    const repeated = {
      ...base,
      controlExchanges: (base.controlExchanges ?? []).map(x =>
        x.exchangeId === 'tenant_b_read'
          ? {
              ...x,
              requestHeaders: {
                authorization: x.requestHeaders?.authorization ?? '',
                Accept: 'application/json',
                accept: 'text/plain',
              },
            }
          : x,
      ),
    }
    repeated.transcript = [
      repeated.victimSetupExchange!,
      ...(repeated.anonExchanges ?? []),
      ...repeated.controlExchanges,
      repeated.probeExchange,
    ]
    const repeatedVerdict = evaluateAnonymousPrivateRead(repeated)
    assert.equal(repeatedVerdict.confirmed, false)
    assert.equal(repeatedVerdict.rejectedBy, 'transcript_integrity_failed')
  })

  it('TP: matching non-credential headers beside volatile trace headers confirm on a declared download route', () => {
    const verdict = evaluateAnonymousPrivateRead(
      pinned('r305-a1830-html-href-declared-download-noisy-tp'),
    )
    assert.equal(verdict.confirmed, true, verdict.reason)
  })
})
