/**
 * Rung-1 (<30s, `$0`, loopback only): a token one user minted (`kovo.jar({ bearer, from })`) as a principal of its own.
 *
 *   CUSTODY   the header its token rides in, and the `401` after which its account is suspended, from the first new request
 *             on, until the very same token is proven again. One round over the real `RequestBroker`.
 *   DENIALS   what the application refused the token reaches the case file of the probe that rode it, as its own. The
 *             production prove host seals the round, and `observedDenialsReaderOf` reads the run back from the store.
 *
 * A scope the application enforces as documented is no defect: nothing here is ever confirmed on wire proof.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import {
  brokerRoundIdOf,
  roundSessionBrokerHandle,
} from '../src/server/boundary/auth/broker-session-keys.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RedeemedForkScope } from '../src/server/boundary/transport/broker-redeemed-tokens.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  type ObservedWireRow,
  relabelJarAccountDenialRows,
  settlingReadsOf,
} from '../src/server/orchestration/jar-denial-relabel.ts'
import { readRunEvidence } from '../src/server/orchestration/run-evidence.ts'
import { observedDenialsReaderOf } from '../src/server/orchestration/run-session-judged.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { ANONYMOUS_PERSONA } from '../src/server/verify/coding-prove/persona-aliases.ts'
import {
  openRoundAuthJars,
  sealAuthJarTransition,
} from '../src/server/verify/coding-prove/prove-auth-jar-transition.ts'
import { bindDiffPageResponse } from '../src/server/verify/coding-prove/prove-diff.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { factHostPersonaOf } from '../src/server/verify/coding-prove/prove-host-persona-attribution.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { normalizeUserFetchCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import { isCredentialFree } from '../src/server/verify/policy-corroboration/credential-free.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VAULT = 'vault-credential-a-7f3a91'
const ITEM = '/api/v1/items/42'
const TOKENS = '/api/v1/tokens'

/** Which operations a build refuses a token on, whatever scope the token states. */
type Refuses = (route: string) => boolean

interface AppOptions {
  readonly header?: string | undefined
  readonly refuses?: Refuses | undefined
  /** The auth-scheme the build reads a token under (`null`: alone in its header). */
  readonly scheme?: string | null
  /** The form a mint hands a token out in. */
  readonly servedAs?: (token: string) => string
}

/**
 * `a` owns every item and mints tokens. A token is read off `header` alone. `/login` signs a caller in with a token of its
 * own and `/session` with a cookie, `/public` serves everybody, and `pause` refuses every token until `resume`.
 */
async function startApp(
  t: Pick<TestContext, 'after'>,
  {
    header = 'authorization',
    refuses = () => false,
    scheme = 'Bearer',
    servedAs = token => token,
  }: AppOptions = {},
) {
  const live = new Set<string>()
  const seen: { readonly route: string; readonly headers: IncomingHttpHeaders }[] = []
  let paused = false
  let title = 'first'
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const route = `${req.method} ${req.url}`
      seen.push({ route, headers: req.headers })
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const fresh = (): string => {
        const token = servedAs(
          `minted-token-${String(live.size + 1).padStart(4, '0')}-${origin.split(':').at(-1)}`,
        )
        live.add(token)
        return token
      }
      if (route === 'POST /login') return send(200, { token: fresh() })
      if (route === 'POST /session') {
        res.setHeader('set-cookie', `sid=${fresh()}; Path=/; HttpOnly`)
        return send(200, { ok: true })
      }
      if (route.startsWith('GET /public')) return send(200, { open: true })
      const isOwner = req.headers.authorization === `Bearer ${VAULT}`
      const prefix = scheme === null ? '' : `${scheme} `
      const sent = String(req.headers[header] ?? '')
      const isToken =
        !isOwner && !paused && sent.startsWith(prefix) && live.has(sent.slice(prefix.length))
      const isSession = live.has(/(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? '')
      if (!isOwner && !isToken && !isSession) return send(401, { error: 'unauthenticated' })
      if (route === `POST ${TOKENS}`) return send(201, { token: fresh() })
      if (isToken && refuses(route)) return send(403, { error: 'insufficient_scope' })
      const [, id, sub] = /^\/api\/v1\/items\/(\d+)(\/history)?$/.exec(req.url ?? '') ?? []
      if (id === undefined) return send(404, { error: 'not_found' })
      if (req.method === 'PATCH') title = String((JSON.parse(raw) as { title?: unknown }).title)
      return send(200, sub === undefined ? { id: Number(id), title } : { id: Number(id), edits: 3 })
    })
  })
  return {
    ...{ origin, seen },
    pause: () => void (paused = true),
    resume: () => void (paused = false),
  }
}

// ------------------------------------------------------------------ one round, over the real broker

/** The run broker, which a test may hand a vault secret of the run. */
class VaultBroker extends SealedRunBroker {
  holdSecret(runId: string, value: string): void {
    this.registerSecret(runId, 'persona-a', value)
  }
}

async function openRound(t: TestContext, header?: string, build: AppOptions = {}) {
  const app = await startApp(t, { ...build, header })
  const { origin } = app
  const a = {
    ...{ id: 'persona-a', handle: 'a', roleLabel: 'member:org-a', tenantRef: 'org-a' },
    ...{ originAllowlist: [origin], authKind: 'bearer', secret: VAULT, canaryMarkers: [] },
    session: { headerType: 'bearer', value: VAULT, adapterUsed: 'static' },
  } as unknown as ResolvedPersona
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000, secrets: [] },
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['a', a]]),
  }
  const runId = 'run-subprincipal'
  const broker = new VaultBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  broker.holdSecret(runId, VAULT)
  broker.bindRunEgressSeal(runId, {
    ...{ authority: 'run_session', approvedOrigins: [origin], sharedPersonas: new Set() },
    forkability: forkableAtS0,
  })
  t.after(() => broker.closeTransport())
  const scope = (session: string, at: string, forkScope: RedeemedForkScope) => ({
    ...{ runId, round: roundSessionBrokerHandle(session), origin: at, forkScope },
  })
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  /** What each request named as put there by the host. */
  const hostValues: (readonly string[])[] = []
  const core = buildProveHostCore({
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...{ runId, targetOrigin: origin },
    personas: [
      {
        ...{ id: 'a', tenant: 'org-a', role: 'member', authenticated: true, label: null },
        routingHeaders: {},
      },
    ],
    redeemedTokens: {
      kind: 'bound',
      register: (session, at, digests, forkScope) =>
        broker.registerRedeemedTokenDigests(scope(session, at, forkScope), digests),
      bindBearer: (session, at, token, forkScope, scheme) =>
        broker.bindRedeemedBearer(scope(session, at, forkScope), token, scheme),
    },
    send: async (persona, req, signal) => {
      const url = new URL(req.url)
      const exchangeId = `sub:x${recordedIds.size + 1}`
      recordedIds.add(exchangeId)
      hostValues.push(req.hostVaultSecrets ?? [])
      return sendBrokerProveHop({
        factLog,
        brokerRequest: {
          hopCustody: 'isolated_prove',
          egress: { plane: 'script_http', roundId: brokerRoundIdOf(req.round) },
          origin: url.origin,
          method: (req.method ?? 'GET').toUpperCase() as HttpMethod,
          pathAndQuery: `${url.pathname}${url.search}`,
          headers: { ...(req.headers ?? {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(req.hostVaultSecrets ? { hostVaultSecrets: req.hostVaultSecrets } : {}),
          ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
          ...(persona === 'a' ? { personaHandle: 'a' } : {}),
          ...{ runId, followRedirects: false },
        },
        ...{ scriptRequest: req, grant, actorTenant: persona === 'a' ? 'org-a' : null },
        execute: armed => broker.executeHttp(armed, grant, signal),
        exchangeIdOf: () => exchangeId,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      })
    },
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  t.after(async () => {
    for (const release of state.deferred.splice(0).reverse()) await release()
  })
  const openJar = openRoundAuthJars({
    ...{ core, state, scriptFile: 'proof.ts', normalizeScoped: normalizeUserFetchCall },
    csrfProofMode: () => 'token_allowed',
    ...{ frameAt: () => recorded => recorded, gate: op => op(), cleanupWarnings: [] },
  })
  const open = (options: object) => {
    const jar = openJar(options)
    return async (path: string, init?: object) =>
      (await jar.fetch(path, init)) as RecordedProveExchange
  }
  const sendAs = (persona: string, path: string, method = 'GET', headers = {}) =>
    dispatchExchange(core, state, persona, {
      ...{ method, url: `${origin}${path}`, ...(method === 'GET' ? {} : { json: {} }) },
      headers,
    })
  const seal = (
    before: RecordedProveExchange,
    login: RecordedProveExchange,
    after: RecordedProveExchange,
  ) => sealAuthJarTransition(core, state, { before, ceremony: [login], after })
  /** The response object the script would hold for a token `a` minted. */
  const mint = async () => {
    const recorded = await sendAs('a', TOKENS, 'POST')
    const response = Object.freeze({ status: recorded.status })
    bindDiffPageResponse(response, recorded.exchangeId)
    return response
  }
  const mintOf = (e: RecordedProveExchange) => {
    const fact = factLog.getExchange(e.exchangeId)
    return fact === undefined ? undefined : factHostPersonaOf(fact)?.incarnation.mintedBearer
  }
  /** Whether the broker binds `token`, once registered, as a credential atom under `scheme`. */
  const binds = (token: string, scheme: string | null): boolean => {
    const at = scope(state.session, origin, { kind: 'canonical' })
    broker.registerRedeemedTokenDigests(at, [createHash('sha256').update(token).digest('hex')])
    return broker.bindRedeemedBearer(at, token, scheme) !== null
  }
  return { ...app, binds, core, factLog, counters, hostValues, open, sendAs, mint, mintOf, seal }
}

const POST = { method: 'POST', json: {} }
const isAnonymous = (e: RecordedProveExchange): boolean => e.actorPersona === ANONYMOUS_PERSONA

describe('the first new request after a 401 suspends the account of a minted token', () => {
  /** A token jar with one hop recorded as its account, then refused: its next new request suspends the account. */
  async function suspended(t: TestContext) {
    const r = await openRound(t)
    assert.equal((await r.sendAs(ANONYMOUS_PERSONA, ITEM)).status, 401)
    const send = r.open({ bearer: '/token', from: await r.mint() })
    const first = await send(ITEM)
    assert.ok(!isAnonymous(first))
    r.pause()
    const refused = await send(ITEM)
    assert.equal(refused.status, 401)
    return { ...r, send, first, refused }
  }

  it('the 401 and a replay of an earlier read stay the account’s own answers', async t => {
    const r = await suspended(t)
    const replay = await r.send(ITEM)
    for (const e of [r.refused, replay])
      assert.deepEqual([e.status, e.actorPersona], [401, r.first.actorPersona])
    assert.equal(r.counters.get('coding_prove.auth_jar.account_suspended') ?? 0, 0)
  })

  it('CLEAN (3): a public 200 after the 401 is nobody’s', async t => {
    const r = await suspended(t)
    const open = await r.send('/public')
    assert.deepEqual([open.status, isAnonymous(open)], [200, true])
    assert.equal(r.counters.get('coding_prove.auth_jar.account_suspended'), 1)
  })

  it('CLEAN (4): no host replay is sent or recorded as the account meanwhile', async t => {
    const r = await suspended(t)
    await r.send('/public')
    const sent = r.seen.length
    await assert.rejects(r.sendAs(r.first.actorPersona, ITEM))
    assert.equal(r.seen.length, sent)
    assert.equal(r.core.hostPersonaSessions.get(r.first.actorPersona)?.kind, 'tombstone')
  })

  it('TP (5): the same token proven again is the same account, with its mint', async t => {
    const r = await suspended(t)
    r.resume()
    // A 200 anyone is served proves nothing; the read that refused an anonymous caller does.
    await r.send('/public')
    assert.ok(isAnonymous(await r.send('/public')))
    const proof = await r.send(ITEM)
    assert.equal(
      proof.actorPersona,
      r.first.actorPersona,
      'the proving read is the account already',
    )
    const resumed = await r.send('/public')
    assert.equal(resumed.actorPersona, r.first.actorPersona)
    const minted = r.mintOf(resumed)
    assert.equal(minted?.kind, 'minted_bearer')
    assert.deepEqual(minted, r.mintOf(r.first))
    assert.equal(r.counters.get('coding_prove.auth_jar.account_resumed'), 1)
  })

  it('CLEAN (6): another token on the jar never resumes the first account', async t => {
    const r = await openRound(t)
    await r.sendAs(ANONYMOUS_PERSONA, ITEM)
    const send = r.open({ bearer: '/token' })
    await send('/login', POST)
    await send(ITEM)
    assert.ok(!isAnonymous(await send(ITEM)))
    r.pause()
    await send(ITEM)
    r.resume()
    await send('/login', POST)
    assert.equal((await send(ITEM)).status, 200)
    assert.ok(isAnonymous(await send(ITEM)))
    assert.equal(r.counters.get('coding_prove.auth_jar.account_resumed') ?? 0, 0)
  })

  it('CLEAN (6): a session opened meanwhile proves itself, never the refused token', async t => {
    const r = await suspended(t)
    await r.send('/session', POST)
    assert.equal(
      (await r.send(ITEM)).status,
      200,
      'served on the cookie: the token is still refused',
    )
    assert.ok(isAnonymous(await r.send(ITEM)))
  })

  it('CLEAN (7): a 401 that carried the token is no anonymous control', async t => {
    const r = await suspended(t)
    const factOf = (e: RecordedProveExchange) => {
      const custody = r.factLog.getExchange(e.exchangeId)?.wireAuthCustody
      assert.ok(custody)
      const sealed = { kind: 'projected' as const, custody }
      return { ...e, actorPersona: null, wireAuthCustody: sealed } as never
    }
    const snapshot = { personas: [], facts: [] } as unknown as KernelInputSnapshotV1
    assert.equal(isCredentialFree(snapshot, factOf(r.refused)), false)
    assert.equal(isCredentialFree(snapshot, factOf(await r.sendAs(ANONYMOUS_PERSONA, ITEM))), true)
  })
})

describe('the header a jar’s token rides in', () => {
  for (const header of ['X-API-Key', 'X-Service-Token'])
    it(`TP (10): ${header} carries it, and every hop is the token’s account`, async t => {
      const r = await openRound(t, header.toLowerCase())
      const send = r.open({ bearer: '/token', from: await r.mint(), header })
      const read = await send(ITEM)
      assert.deepEqual([read.status, isAnonymous(read)], [200, false])
      const [wire] = r.seen.filter(s => s.route === `GET ${ITEM}`)
      assert.match(String(wire?.headers[header.toLowerCase()]), /^Bearer minted-token-/)
      assert.equal(wire?.headers.authorization, undefined)
      assert.equal(r.mintOf(read)?.kind, 'minted_bearer')
      // A host replay names the value as its own, under that header.
      const replay = await r.sendAs(read.actorPersona, ITEM)
      assert.deepEqual([replay.status, replay.actorPersona], [200, read.actorPersona])
      assert.match(r.hostValues.at(-1)?.join() ?? '', /^Bearer minted-token-/)
    })

  it('TP (10): a login the jar sends itself is proven on that header too', async t => {
    const r = await openRound(t, 'x-api-key')
    await r.sendAs(ANONYMOUS_PERSONA, ITEM)
    const send = r.open({ bearer: '/token', header: 'x-api-key' })
    await send('/login', POST)
    await send(ITEM)
    assert.ok(!isAnonymous(await send(ITEM)))
  })

  const pairOf = (token: string): string => `key-id:${token}`
  const SCHEMES: readonly (readonly [string, string, AppOptions & { scheme: string | null }])[] = [
    ['a key:secret pair alone in its header', 'x-api-key', { scheme: null, servedAs: pairOf }],
    ['a token alone in a header no list names', 'x-service-token', { scheme: null }],
    ['Token in Authorization', 'authorization', { scheme: 'Token' }],
    [
      'Basic in Authorization',
      'authorization',
      { scheme: 'Basic', servedAs: token => Buffer.from(pairOf(token)).toString('base64') },
    ],
  ]
  for (const [name, header, build] of SCHEMES) {
    const { scheme } = build
    it(`TP: ${name} is the token’s account, and its host replay sends the same value`, async t => {
      const r = await openRound(t, header, build)
      const send = r.open({ bearer: '/token', from: await r.mint(), header, scheme })
      const read = await send(ITEM)
      assert.deepEqual([read.status, isAnonymous(read)], [200, false])
      assert.equal(r.mintOf(read)?.kind, 'minted_bearer')
      const replay = await r.sendAs(read.actorPersona, ITEM)
      assert.deepEqual([replay.status, replay.actorPersona], [200, read.actorPersona])
      const sent = r.seen.filter(s => s.route === `GET ${ITEM}`).map(s => s.headers[header])
      assert.equal(sent.length, 2)
      assert.equal(sent[0], sent[1])
      assert.equal(JSON.stringify(read).includes(String(sent[0])), false)
    })

    it(`TP: a sign-in whose token rides as ${name} seals its transition`, async t => {
      const r = await openRound(t, header, build)
      const send = r.open({ bearer: '/token', header, scheme })
      const denied = await send(ITEM)
      const login = await send('/login', POST)
      const served = await send(ITEM)
      assert.deepEqual([denied.status, served.status], [401, 200])
      const sealed = r.seal(denied, login, served)
      assert.equal(sealed.kind, 'attested', JSON.stringify(sealed))
    })
  }

  it('CLEAN: a pair whose secret is a persona’s own is never held, nor sent', async t => {
    for (const [scheme, servedAs] of [
      [null, () => pairOf(VAULT)],
      ['Basic', () => Buffer.from(pairOf(VAULT)).toString('base64')],
    ] as const) {
      const r = await openRound(t, 'x-api-key', { scheme, servedAs })
      const from = await r.mint()
      const sent = r.seen.length
      assert.throws(
        () => r.open({ bearer: '/token', from, header: 'x-api-key', scheme }),
        /minted_bearer_custody_refused/,
      )
      assert.equal(r.seen.length, sent)
    }
  })

  it('CLEAN: the broker binds no pair whose secret is a persona’s own', async t => {
    const r = await openRound(t, 'x-api-key')
    const base64 = (pair: string): string => Buffer.from(pair).toString('base64')
    for (const [token, scheme, isBound] of [
      [pairOf(VAULT), null, false],
      [base64(pairOf(VAULT)), 'Basic', false],
      [pairOf('another-secret'), null, true],
      [base64(pairOf('another-secret')), 'Basic', true],
    ] as const)
      assert.equal(r.binds(token, scheme), isBound, `${scheme} ${token}`)
  })

  it('CLEAN: a standing key a request already sent under another scheme is no fresh mint', async t => {
    const standing = 'standing-key-0001-known-from-source'
    for (const sentAs of [standing, `Bearer ${standing}`]) {
      const r = await openRound(t, 'x-api-key', { scheme: 'Token', servedAs: () => standing })
      await r.sendAs(ANONYMOUS_PERSONA, ITEM, 'GET', {
        'x-service-token': sentAs,
        'x-api-key': sentAs,
      })
      const from = await r.mint()
      assert.throws(
        () => r.open({ bearer: '/token', from, header: 'x-api-key', scheme: 'Token' }),
        /minted_bearer_not_fresh/,
      )
    }
  })

  it('CLEAN: an option that names no credential header is refused', async t => {
    const r = await openRound(t)
    const bad: readonly (readonly [object, RegExp])[] = [
      [{ bearer: '/token', heador: 'x' }, /unknown kovo\.jar\(\) option "heador"/],
      [{ header: 'x-api-key' }, /header and scheme need bearer/],
      [{ bearer: '/token', header: 'x-key\r\nx-evil' }, /header must name/],
      [{ bearer: '/token', header: 'Cookie' }, /header must name/],
      [{ bearer: '/token', header: 'Host' }, /header must name/],
      [{ bearer: '/token', header: 7 }, /header must name/],
      [{ bearer: '/token', scheme: 'Token\r\nx' }, /scheme must be/],
      [{ bearer: '/token', scheme: null }, /an Authorization header needs a scheme/],
    ]
    for (const [options, why] of bad) assert.throws(() => r.open(options), why)
  })
})

it('kovo.d.ts types the header and scheme of a jar that names its token alone', () => {
  const isTyped = (options: string): boolean => {
    const script = `await kovo.jar(${options}).fetch('/x')`
    const out = checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
    return out.hardErrors.length + out.warnings.length === 0
  }
  for (const ok of ["header: 'x-api-key'", "header: 'x-api-key', scheme: null", "scheme: 'Token'"])
    assert.ok(isTyped(`{ bearer: '/token', ${ok} }`), ok)
  for (const bad of ["{ header: 'x-api-key' }", "{ bearer: '/token', header: 7 }"])
    assert.ok(!isTyped(bad), bad)
})

// ------------------------------------------------------------------ the sealed run, read back for review

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

const ROUTES = ['GET', 'PATCH'].flatMap(method =>
  ['/api/v1/items/{id}', '/api/v1/items/{id}/history'].map(pathTemplate => ({
    ...{ method, pathTemplate, routeKey: `${method} ${pathTemplate}` },
  })),
)

const PROBE_WRITE = `
const title = kovo.mint('mutationCanary')
await kovo.probe(() => narrow.fetch('${ITEM}', { method: 'PATCH', json: { title } }), {
  observe: () => a.fetch('${ITEM}'),
})`

/** One proof round whose probe writes item 42 on a minted token, and the run as its review reads it. */
async function reviewed(
  t: TestContext,
  before: string,
  { refuses, header }: { readonly refuses?: Refuses; readonly header?: string } = {},
) {
  const { origin: target } = await startApp(t, { refuses, header })
  const headers = { authorization: `Bearer ${VAULT}` }
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target, personas: { a: { headers, tenant: 'org-a', role: 'member' } } },
  )
  t.after(() => rt.dispose())
  const jar = header === undefined ? '' : `, header: '${header}'`
  const out = await rt.kernel.runProofScript({
    oracle: 'intra_tenant_rbac',
    script: `const a = kovo.users.all.find(u => u.id === 'a')
const mint = await a.fetch('${TOKENS}', { method: 'POST', json: {} })
const narrow = kovo.jar({ bearer: '/token', from: mint${jar} })
${before}
${PROBE_WRITE}`,
  })
  const why = JSON.stringify({ ...out, timeline: [] })
  const runId = rt.cell.run.id
  const { storage } = host
  const trace = createSeamTrace()
  const evidence = readRunEvidence({ storage, trace }, runId, createConfirmedOperationLedger())
  const row = host.storage.listKernelInputSnapshots(runId).find(({ id }) => {
    const s = evidence.snapshotOf({ kisSnapshotId: id })
    return s?.facts.find(f => f.exchangeId === s.claims.probe)?.method === 'PATCH'
  })
  assert.ok(row, why)
  const snapshot = evidence.snapshotOf({ kisSnapshotId: row.id })
  assert.ok(snapshot)
  const lead = {
    ...{ id: 'lead-1', origin: target, method: 'PATCH', pathTemplate: '/api/v1/items/{id}' },
    ...{ operationKey: 'PATCH /api/v1/items/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'effect_policy_open', admitClass: 'premise_gap' },
    ...{ kisSnapshotId: row.id, evidence: {} },
  } as unknown as StoredVerificationLead
  const personas = new Map([['a', { tenantRef: 'org-a' }]])
  const routes = ROUTES.map(r => ({ ...r, origin: target }))
  const denialsOf = observedDenialsReaderOf({ personas } as never, evidence, routes as never)
  const doc = defenseCaseDocOf({
    ...{ lead, snapshot, secrets: [], observedDenials: denialsOf(lead) },
    draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
  })
  const text = projectDefenseCaseFile(doc)
  // This very actor refused the probed entity: never a `404`, a peer, a parent object or an object-free request.
  const ownRefusals = doc.observedDenials.filter(
    d =>
      d.refusedParty === 'self' &&
      d.outcome !== 'not_found' &&
      (d.scope === 'same_object' || d.scope === 'owner_query'),
  )
  return { out, why, evidence, snapshot, lead, denialsOf, doc, text, ownRefusals }
}

const HISTORY = `${ITEM}/history`
const SIBLING = `await a.fetch('${HISTORY}')
console.log('sibling', (await narrow.fetch('${HISTORY}')).status)`
const refusesHistory: Refuses = route => route.endsWith('/history')

describe('what the application refused a minted token, in the case file of its probe', () => {
  it('CLEAN (1): a scope enforced as documented shows its refusal, and confirms nothing', async t => {
    const r = await reviewed(t, SIBLING, { refuses: refusesHistory })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.ownRefusals.length, 1, r.text)
    assert.match(
      r.text,
      /^ {2}operation: GET \/api\/v1\/items\/\{id\}\/history\n {4}refused: .* status=403 refused_party=self$/m,
    )
    const [denial] = r.doc.observedDenials
    assert.deepEqual(
      [denial?.refusedParty, denial?.scope, denial?.refused.status],
      ['self', 'same_object', 403],
    )
  })

  it('TP (1): a settlement reads the refusal off the capsule it was settled on, asked for once', async t => {
    const { evidence, lead, denialsOf } = await reviewed(t, SIBLING, {
      refuses: refusesHistory,
    })
    const asked: unknown[] = []
    const reads = settlingReadsOf(
      {
        snapshotOf: ref => {
          asked.push(ref.kisSnapshotId)
          return evidence.snapshotOf(ref)
        },
      },
      denialsOf,
    )
    assert.equal(reads.witnessesOf(lead).kind, 'complete')
    const denials = reads.observedDenialsOf(lead)
    assert.deepEqual(asked, [lead.kisSnapshotId])
    const own = denials.filter(d => d.kind === 'object_denial' && d.refused.status === 403)
    assert.ok(own.length > 0, JSON.stringify(denials))
    assert.deepEqual(
      denials,
      denialsOf(lead),
      'the same facts as when the reader reads the capsule itself',
    )
  })

  it('TP (10): the same on a custom header', async t => {
    const r = await reviewed(t, SIBLING, { refuses: refusesHistory, header: 'x-service-token' })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.ownRefusals.length, 1, r.text)
    assert.notEqual(r.doc.mintedCredential, 'none')
  })

  it('CLEAN (2): a token with its minter’s whole authority was refused nothing', async t => {
    const r = await reviewed(t, SIBLING)
    assert.equal(r.out.confirmed, false, r.why)
    assert.deepEqual(r.ownRefusals, [])
  })

  it('CLEAN (8): a sibling token’s refusal is not this token’s', async t => {
    const r = await reviewed(
      t,
      `const other = kovo.jar({ bearer: '/token', from: await a.fetch('${TOKENS}', { method: 'POST', json: {} }) })
await a.fetch('${HISTORY}')
await other.fetch('${HISTORY}')`,
      { refuses: refusesHistory },
    )
    assert.equal(r.snapshot.runGrantCustody?.mintedBearers?.length, 2, r.why)
    assert.deepEqual(r.ownRefusals, [], r.text)
  })

  it('CLEAN (9): a refusal of another item is never shown as its own', async t => {
    const r = await reviewed(
      t,
      `await a.fetch('/api/v1/items/77/history')
await narrow.fetch('/api/v1/items/77/history')`,
      { refuses: refusesHistory },
    )
    assert.deepEqual(r.ownRefusals, [], r.text)
  })

  it('CLEAN: a refusal lifted later in the run is never shown as its own', async t => {
    let tries = 0
    const r = await reviewed(t, `${SIBLING}\nawait narrow.fetch('${HISTORY}')`, {
      refuses: route => refusesHistory(route) && tries++ === 0,
    })
    assert.deepEqual(r.ownRefusals, [], r.text)
  })

  it('CLEAN: a refusal of the probed operation itself is never shown as its own', async t => {
    let tries = 0
    const r = await reviewed(
      t,
      `await narrow.fetch('${ITEM}', { method: 'PATCH', json: { title: 'x' } })`,
      { refuses: route => route === `PATCH ${ITEM}` && tries++ === 0 },
    )
    assert.deepEqual(r.ownRefusals, [], r.text)
  })
})

describe('relabelJarAccountDenialRows names a row only on its capsule’s word', () => {
  it('needs the persona and the token, no 401, and one token per account', async t => {
    const { evidence, lead, snapshot } = await reviewed(t, SIBLING, { refuses: refusesHistory })
    const rows = evidence.wire()
    const renamedIn = (...sealed: readonly KernelInputSnapshotV1[]): readonly number[] => {
      const byId = new Map(sealed.map((s, i) => [`kis-${i}`, s]))
      const leads = [...byId.keys()].map(kisSnapshotId => ({ ...lead, kisSnapshotId }))
      const snapshotOf = (w: { readonly kisSnapshotId: string }) =>
        byId.get(w.kisSnapshotId) ?? null
      const out = relabelJarAccountDenialRows(rows, { snapshotOf }, leads)
      return out.filter((r, i) => r !== rows[i]).map(r => r.status)
    }
    assert.ok(renamedIn(snapshot).includes(403))
    const custody = snapshot.runGrantCustody
    const [minted] = custody?.mintedBearers ?? []
    assert.ok(custody && minted)
    const claiming = (persona: string, tokenHmac: string): KernelInputSnapshotV1 => {
      const provenance = { ...minted.provenance, tokenHmac: tokenHmac as never }
      return {
        ...snapshot,
        runGrantCustody: { ...custody, mintedBearers: [{ persona, provenance }] },
      }
    }
    const { tokenHmac } = minted.provenance
    const other = '0'.repeat(64)
    assert.deepEqual(renamedIn(claiming(minted.persona, other)), [], 'another token')
    assert.deepEqual(renamedIn(claiming('someone-else', tokenHmac)), [], 'another account')
    assert.deepEqual(renamedIn(snapshot, claiming(minted.persona, other)), [], 'a reused handle')
    const lapsed = {
      ...snapshot,
      facts: snapshot.facts.map(f => (f.status === 403 ? { ...f, status: 401 } : f)),
    }
    assert.ok(!renamedIn(lapsed).includes(403))
  })
})

describe('5. a minted token’s refusals', () => {
  it('G-8: only a 403 is named after the account of the token; a served row still is', () => {
    const [persona, tokenHmac] = ['jar-1', 'a'.repeat(64)]
    /** How one row of the token's own exchange is named, by what the application answered. */
    const namedAs = (status: number, reading: ObservedWireRow['reading']): string | null => {
      const custody = { wireCredentialAtoms: [{ name: 'authorization', valueHmac: tokenHmac }] }
      const wireAuthCustody = {
        kind: 'projected',
        custody,
      } as unknown as KisFact['wireAuthCustody']
      const snapshot = {
        facts: [{ exchangeId: 'd', status, actorPersona: persona, wireAuthCustody }],
        runGrantCustody: { mintedBearers: [{ persona, provenance: { tokenHmac } }] },
      } as unknown as KernelInputSnapshotV1
      const row = {
        ...{
          id: 'd',
          origin: 'http://app-a.test',
          method: 'GET',
          pathAndQuery: '/items/42',
          opId: '',
        },
        ...{ status, reading, personaHandle: null, requestBodyKey: { kind: 'none' } },
        target: { objectKey: '/items/42', document: null },
      } as unknown as ObservedWireRow
      const lead = { id: 'lead-1', kisSnapshotId: 'kis-1', evidence: {} }
      const evidence = { snapshotOf: () => snapshot }
      const leads = [lead as unknown as StoredVerificationLead]
      return relabelJarAccountDenialRows([row], evidence, leads)[0]!.personaHandle
    }
    assert.equal(namedAs(403, 'refused'), persona)
    assert.equal(namedAs(200, 'served'), persona)
    assert.equal(namedAs(404, 'refused'), null, 'no such record for anybody')
    assert.equal(namedAs(401, 'refused'), null, 'the token lapsed')
  })
})
