/**
 * Rung-1 (<5s, $0), no internal mocks: an app with a cookie-authenticated web page and an API that takes only a bearer
 * token. The API answers `401` to every cookie, so that answer says nothing about the persona's session. The real broker
 * and its fork carry latches run over one 127.0.0.1 server per universe.
 *   - TP: a live cookie persona that asks the API first is not reported signed out, and its siblings stay evidence. The
 *     `401` itself still denies no role.
 *   - Clean twin: on a clone without the session, the page the sign-in is verified on still settles the loss.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { sessionExpiredOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { STATIC_CREDENTIAL } from './helpers/isolated-mint.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN = 'run-visited-page'
const COOKIE = 'sid=signed-alice-41c7d09ab2e6'
const WEB_PAGE = '/account'
const BEARER_API = '/api/v1/items'

/** One universe of `app-a`; `holdsSession`: whether it knows alice's cookie. */
async function startApp(t: TestContext, holdsSession: boolean) {
  const seen: { readonly line: string; readonly cookie: string | undefined }[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      const { cookie, authorization } = req.headers
      seen.push({ line: `${req.method} ${req.url}`, cookie })
      const signedIn = holdsSession && cookie === COOKIE
      const allowed =
        req.url === BEARER_API ? authorization === 'Bearer api-token-fixture' : signedIn
      res
        .writeHead(allowed ? 200 : 401, { 'content-type': 'application/json' })
        .end(JSON.stringify(allowed ? { account: 'alice' } : { error: 'unauthorized' }))
    })
  })
  return { origin, seen }
}

type App = Awaited<ReturnType<typeof startApp>>

/** A run whose alice has a stored cookie and no login to replay. */
async function openRun(t: TestContext, signInPage: string | null) {
  const live = await startApp(t, true)
  const alice = {
    ...{ id: 'persona-alice', handle: 'alice', roleLabel: 'member:tenant-a' },
    ...{ originAllowlist: [live.origin], authKind: 'cookie', secret: COOKIE, canaryMarkers: [] },
    session: { headerType: 'cookie', value: COOKIE, adapterUsed: 'static' },
    ...(signInPage === null ? {} : { loginConfig: { verifyPath: signInPage } }),
  } as unknown as ResolvedPersona
  const grant: Grant = {
    ...{ origin: live.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
    personas: new Map([['alice', alice]]),
    canRead: origin => origin === live.origin,
    audit: () => undefined,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  const carries: unknown[] = []
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    storage: {
      insertSecondOrderCanary: () => assert.fail('no canary'),
      event: (_run, kind, _message, detail) => {
        if (kind === 'broker.fork_session.carry_settled')
          carries.push((detail as { readonly status: unknown }).status)
      },
    },
    mintIsolatedSession: async () => STATIC_CREDENTIAL,
  })
  t.after(async () => {
    broker.disposeRun(RUN)
    await broker.closeTransport()
  })
  const read = (forkId: string, fork: App, pathAndQuery: string) =>
    broker.executeHttp(
      {
        ...{ origin: live.origin, method: 'GET', pathAndQuery, persona: 'alice' },
        ...{ runId: RUN, assignmentId: 'a1', session: 'jar-r1' },
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        forkDial: {
          ...{ forkId, templateId: null, loopbackOrigin: fork.origin },
          ...{ canonicalOrigin: live.origin, s0Epoch: 's0-a' },
        },
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  return { live, read, carries }
}

/** The status, and how the broker tags the answer as evidence. */
const tagsOf = (res: BrokerExchangeResult) => [res.status, res.evidenceInvalid, res.sessionDoubt]
/** What the role-denial ledger reads: an answer of a lost or doubted session is never a role denial. */
const deniesNoRole = (res: BrokerExchangeResult) =>
  sessionExpiredOf(res, res.respHeaders, res.body, null)

describe('a 401 of a page that takes no cookie', () => {
  it('TP: leaves the live session undecided, and denies no role', async t => {
    const { live, read, carries } = await openRun(t, null)
    const [fork, sibling] = [await startApp(t, true), await startApp(t, true)]
    for (let hop = 0; hop < 2; hop += 1) {
      const refused = await read('fork-1', fork, BEARER_API)
      assert.deepEqual(tagsOf(refused), [401, undefined, true])
      assert.equal(deniesNoRole(refused), true)
    }
    assert.equal(fork.seen[0]?.cookie, COOKIE, 'the live cookie was on the wire')
    assert.deepEqual(carries, ['undecided'])

    // No verdict of that page reaches the siblings: the same session is served there, as evidence.
    assert.deepEqual(tagsOf(await read('fork-2', sibling, WEB_PAGE)), [200, undefined, undefined])
    // The web page tells alice from a visitor, so a later refusal is one of somebody signed in.
    const proven = await read('fork-2', sibling, BEARER_API)
    assert.deepEqual(tagsOf(proven), [401, undefined, undefined])
    assert.deepEqual(carries, ['undecided', 'carried'])
    assert.deepEqual(live.seen, [], 'the live target was sent nothing')
  })

  it('clean twin: with no page to tell, a dead session is doubted on every refusal', async t => {
    const { read, carries } = await openRun(t, null)
    const fork = await startApp(t, false)
    for (const path of [WEB_PAGE, BEARER_API, WEB_PAGE]) {
      const refused = await read('fork-1', fork, path)
      assert.deepEqual(tagsOf(refused), [401, undefined, true], path)
      assert.equal(deniesNoRole(refused), true, path)
    }
    assert.deepEqual(carries, ['undecided'])
  })

  for (const first of [WEB_PAGE, BEARER_API])
    it(`clean twin: a dead session is lost on the declared sign-in page (first asked ${first})`, async t => {
      const { read, carries } = await openRun(t, WEB_PAGE)
      const [fork, sibling] = [await startApp(t, false), await startApp(t, false)]
      const refused = await read('fork-1', fork, first)
      assert.deepEqual(tagsOf(refused), [401, 'stale_generation', undefined])
      assert.deepEqual(carries, ['lost'])
      const next = await read('fork-2', sibling, BEARER_API)
      assert.deepEqual(tagsOf(next), [401, 'stale_generation', undefined])
      assert.equal(deniesNoRole(next), true)
    })
})
