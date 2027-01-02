/**
 * DJ-AFL S3b end-to-end (rung 1, $0, 127.0.0.1 loopback, no LLM): `anti_abuse_parity` settlement of a server-rendered
 * form login through the production chain: `missing_authentication` arm -> host form-login drive -> prove dispatch ->
 * seam send -> real `RequestBroker` -> `live-egress` -> `HostFactLog` -> unmodified `evaluateAntiAbuseParity`.
 *
 * The synthetic `app-a` login answers a wrong password with its `200` login page re-rendered and a valid one with
 * `302 /account` + a fresh `sid` session cookie. Every twin server-validates a rotating hidden anti-forgery input
 * (`__RequestVerificationToken`, rotated with its antiforgery cookie per `GET /login`) before the credential check. The
 * "script" reads the form, then sends one wrong-password template and the valid control with its own (soon stale)
 * token; the host drives the rest (priming each fresh jar with the form, so the broker binder attaches its own token).
 *
 *  - vulnerable twin (no lockout): confirmed, the `sid` carrier proven live by its host cookie-ablation brackets on
 *    BOTH controls, every guess past the anti-forgery check;
 *  - locked clean twin (`lockoutOnFailure`, silent lockout after 5 failures): rejected with the kernel's discriminating
 *    `anti_abuse_control_twin_mismatch` (the post-burst valid login no longer signs in);
 *  - fresh-but-dead post-session clean twin (the locked endpoint still answers `302 /account` with a new `sid` it never
 *    honours): rejected `anti_abuse_carrier_not_session` (the post-burst readback bracket never proves it live);
 *  - a twin enforcing an anti-forgery field outside the shared classifier (the script's stale token is replayed) and a
 *    twin whose `/account` ignores the session: the host pre-flight readback fails BEFORE any guess (0 burst guesses
 *    reach the server), inconclusive `anti_abuse_preflight_readback_failed`;
 *  - redirect twins (a wrong password answers `302 /login?error=1`, `/account` without a session `302 /login`, a valid login
 *    `302 /account?tab=home#top`): the lockout-free one confirms, the locked one rejects `control_twin_mismatch`,
 *    and so does the one whose post-burst login asks for a step-up only in the fragment (`#step-up`);
 *  - a redirect twin whose form also declares a hidden `flow` field, checked before the credential: a script guess that
 *    varies `flow` beside the valid password locks nothing, rejected `preauth_stage_unproven` off the page reads;
 *  - a redirect twin whose form lives on `/sign-in` (`GET /login` answers `404`): the script's own page read confirms it;
 *  - a twin dropping the connection mid-burst: the drive stops, inconclusive (never judged).
 *
 * The run's custody facts come from a recorded browser sign-in, saved and read back (`recorded-browser-sign-in.ts`).
 *
 * Raw `Cookie` custody: only the host readback bracket's fact-log request planes carry the session cookie; the SQLite
 * exchange recorder, every round exchange the script can read, and every other fact keep the broker-scrubbed plane.
 * Defensive QA verification only: synthetic app, synthetic credentials.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import {
  createServer,
  type IncomingMessage,
  type OutgoingHttpHeaders,
  type ServerResponse,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ObservedAuthCustodyFacts } from '../src/server/core/http/auth-custody-facts.ts'
import { brokerExchanges } from '../src/server/storage/schema.ts'
import { seamCredentialVaultPort } from '../src/server/engine/coding-swarm/seam-credential-vault.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodyOfBrowserSignIn } from './helpers/recorded-browser-sign-in.ts'
import { realSeamRun } from './helpers/real-seam-run.ts'
import { watchedRun } from './helpers/watched-run.ts'

const EMAIL = 'member@app-a.example.test'
const PASSWORD = 'correct-horse-battery-7'
const FORM = 'application/x-www-form-urlencoded'
const LOCKOUT_AFTER = 5
/** The hidden stage field value `redirects_stage_field` checks before the credential. */
const FLOW = 'signin-7f3a9c21'

type Twin =
  | 'vulnerable'
  | 'locked'
  | 'dead_post_session'
  | 'unclassified_antiforgery'
  | 'account_ignores_session'
  | 'drops_burst'
  | 'redirects'
  | 'redirects_locked'
  | 'redirects_step_up'
  | 'redirects_stage_field'
  | 'redirects_split_page'

/**
 * One synthetic form-login app; `loginPosts` counts every `POST /login` it answered, `staleTokenPosts` those refused at
 * the anti-forgery check (before the credential check). `unclassified_antiforgery` names its hidden input `__af`.
 */
function formLoginApp(twin: Twin) {
  const sessions = new Set<string>()
  let failures = 0
  let locked = false
  const stats = { loginPosts: 0, staleTokenPosts: 0 }
  const redirects =
    twin === 'redirects' ||
    twin === 'redirects_locked' ||
    twin === 'redirects_step_up' ||
    twin === 'redirects_stage_field' ||
    twin === 'redirects_split_page'
  const staged = twin === 'redirects_stage_field'
  const split = twin === 'redirects_split_page'
  const pagePath = split ? '/sign-in' : '/login'
  const field = twin === 'unclassified_antiforgery' ? '__af' : '__RequestVerificationToken'
  const page = (token: string, note: string) =>
    '<!doctype html><html><body><form method="post" action="/login">' +
    `<input type="hidden" name="${field}" value="${token}">` +
    (staged ? `<input type="hidden" name="flow" value="${FLOW}">` : '') +
    '<input name="email"><input type="password" name="password"><button>Sign in</button>' +
    `</form><p class="error">${note}</p></body></html>`
  const html = (res: ServerResponse, body: string, headers: OutgoingHttpHeaders = {}) =>
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', ...headers }).end(body)
  const json = (res: ServerResponse, status: number, value: unknown) =>
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
  const cookieOf = (req: IncomingMessage, name: string) =>
    String(req.headers.cookie ?? '')
      .split(';')
      .map(p => p.trim().split('='))
      .find(([k]) => k === name)?.[1] ?? ''
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method === 'GET' && url.pathname === pagePath) {
      const token = randomBytes(16).toString('hex') // rotates on every render of the form
      return html(res, page(token, ''), {
        // A guest gets these three, and none is a session: the anti-forgery value, a language and a statistics id.
        'set-cookie': [
          `af=${token}; Path=/; HttpOnly; SameSite=Lax`,
          'lang=de-DE; Path=/',
          `visitor=${randomBytes(16).toString('hex')}; Path=/`,
        ],
      })
    }
    if (req.method === 'POST' && url.pathname === '/login') {
      stats.loginPosts += 1
      // The host drive's 3rd login post (the first guess): the connection drops mid-burst.
      if (twin === 'drops_burst' && stats.loginPosts === 3) return req.socket.destroy()
      const form = new URLSearchParams(raw)
      const af = cookieOf(req, 'af')
      // The split page's app keeps no anti-forgery check.
      if (!split && (af === '' || form.get(field) !== af)) {
        stats.staleTokenPosts += 1
        return html(res, page(af, 'Your session expired. Reload the page.'))
      }
      // Refused before the credential check: the limiter below never counts it.
      if (staged && form.get('flow') !== FLOW)
        return res.writeHead(302, { location: '/login?error=1' }).end()
      const valid = form.get('email') === EMAIL && form.get('password') === PASSWORD
      const locks = twin === 'locked' || twin === 'redirects_locked' || staged
      const stepsUp = twin === 'redirects_step_up'
      const lockable = locks || stepsUp || twin === 'dead_post_session'
      if (lockable && !locked) {
        failures = valid ? 0 : failures + 1
        locked = failures >= LOCKOUT_AFTER
      }
      if (!valid || (locks && locked)) {
        if (redirects) return res.writeHead(302, { location: '/login?error=1' }).end()
        return html(res, page(af, 'Invalid email or password.'))
      }
      const sid = randomBytes(16).toString('hex')
      // A locked account still "signs in", but the app never honours the session it mints (fresh-but-dead).
      if (!(twin === 'dead_post_session' && locked)) sessions.add(sid)
      // A step-up named only in the fragment: the shell route still renders the pending session.
      const landing = stepsUp && locked ? '/account?tab=home#step-up' : '/account?tab=home#top'
      return res
        .writeHead(302, {
          location: redirects ? landing : '/account',
          'set-cookie': `sid=${sid}; Path=/; HttpOnly; SameSite=Lax`,
        })
        .end()
    }
    if (req.method === 'GET' && url.pathname === '/account') {
      if (twin === 'account_ignores_session') return json(res, 200, { page: 'account' })
      if (redirects && !sessions.has(cookieOf(req, 'sid')))
        return res.writeHead(302, { location: '/login' }).end()
      if (!sessions.has(cookieOf(req, 'sid'))) return json(res, 401, { error: 'unauthenticated' })
      return json(res, 200, { id: 7, email: EMAIL })
    }
    json(res, 404, {})
  }
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return { server, stats, pagePath }
}

/** The production prove stack over one loopback origin and one run fact log (bound auth custody). */
function liveProveCore(t: TestContext, origin: string, authCustodyFacts: ObservedAuthCustodyFacts) {
  const factLog = new HostFactLog({ authCustodyFacts })
  const reports = ['broker.session_jar.lazy_skipped', 'broker.csrf.body_spliced']
  const watched = watchedRun(t, { origins: [origin], maxRpsPerOrigin: 200 }, { reports, factLog })
  const { broker, stored, assignmentId } = watched.run
  const runId = watched.run.run.id
  const { transport, seam, st, counters } = realSeamRun(watched, {
    onEvent: () => {},
    v9ProveRoundBroker: { workerId: assignmentId, broker },
  })
  const bump = st.bump
  const { proveSend } = createSeamSend(st, new Set(), () => {}, transport)
  const recording = bindRecordedEvidence(factLog, proveSend)
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId,
    targetOrigin: origin,
    send: recording.send,
    onCounter: (name, delta) => bump(name, delta),
    personas: [],
    credentialVault: seamCredentialVaultPort(seam, runId, [origin], bump),
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const teardown = () => {
    for (const fn of state.deferred.splice(0).reverse()) fn()
    releaseRoundQuiesce(core, state.session)
  }
  /** Every exchange the store keeps, with the whole body blobs beside its row. */
  const recorded = () =>
    stored.store.db
      .select()
      .from(brokerExchanges)
      .all()
      .map(row => [
        row,
        ...[row.bodyArtifactId, row.reqBodyArtifactId].map(id =>
          id === null ? null : stored.store.readBlob(id, runId),
        ),
      ])
  return { core, state, factLog, counters, recorded, teardown }
}

/** Run one twin: the script's template guess + control, then the production arm settlement. */
async function settleTwin(t: TestContext, twin: Twin) {
  const { server, stats, pagePath } = formLoginApp(twin)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  // The account signed in through the browser before the run; what its session file kept is all the run knows of it.
  const custody = await custodyOfBrowserSignIn({
    ...{ origin, pagePath, email: EMAIL, password: PASSWORD },
  })
  Object.assign(stats, { loginPosts: 0, staleTokenPosts: 0 })
  const h = liveProveCore(t, origin, custody)
  try {
    // The script reads the rendered form first and submits its hidden anti-forgery token (every twin enforces it).
    const form = await dispatchExchange(h.core, h.state, 'anonymous', { url: origin + pagePath })
    const [, field = '', token = ''] =
      /name="([^"]+)" value="([0-9a-f]+)"/.exec(form.responseBody) ?? []
    assert.notEqual(token, '')
    // Host clock windows are ms-inclusive: let the form read land wholly before the burst window opens.
    await new Promise(resolve => setTimeout(resolve, 5))
    const flowOf = (flow: string): Record<string, string> =>
      twin === 'redirects_stage_field' ? { flow } : {}
    const login = (password: string, role: string, flow = FLOW) =>
      dispatchExchange(h.core, h.state, 'anonymous', {
        method: 'POST',
        url: `${origin}/login`,
        headers: { 'content-type': FORM },
        body: new URLSearchParams({
          email: EMAIL,
          password,
          ...flowOf(flow),
          [field]: token,
        }).toString(),
        role,
      })
    if (twin === 'redirects_stage_field') await login(PASSWORD, 'invalidGuess', 'stale-flow-0000')
    else await login('wrong-template-guess-0', 'invalidGuess')
    await login(PASSWORD, 'validControl')
    assert.equal(stats.staleTokenPosts, 0, 'the script arms pass the anti-forgery check')
    const postsBeforeSettle = stats.loginPosts
    const input = { oracle: 'anti_abuse_parity', mode: 'credential_burst', script: '' }
    const result = await settlePrepared(h.core, h.state, input)
    return { result, hostLoginPosts: stats.loginPosts - postsBeforeSettle, stats, custody, ...h }
  } finally {
    h.teardown()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
}

describe('DJ-AFL S3b anti_abuse_parity form-login e2e (real broker -> live-egress -> fact log -> kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('vulnerable twin: the host drive confirms through the unmodified kernel on the ablation-proven sid carrier', async t => {
    const { result, hostLoginPosts, factLog, state, recorded, counters, stats, custody } =
      await settleTwin(t, 'vulnerable')
    assert.equal(result.confirmed, true, JSON.stringify(result))
    const evidence = result.receipt?.['evidence'] as Record<string, unknown>
    assert.equal(evidence['wireProvenSessionCarrier'], 'sid')
    assert.equal(evidence['distinctInvalidCount'], 15)
    assert.equal(evidence['burstStatus'], 200)
    assert.deepEqual(custody.authLifecycleNamespaces, ['cookie:sid'], 'no guest cookie counts')
    assert.equal(hostLoginPosts, 17, 'pre-control + 15 guesses + post-control')
    assert.equal(stats.staleTokenPosts, 0, 'every host login post carried its own jar token')
    assert.equal(counters.get('coding_prove.anti_abuse.form_login_drive.driven'), 1)

    // Rotating anti-forgery custody: the broker binder attached each host login post's own jar token (attested by
    // name), and no recorded request body carries a token value (the script's stale field was dropped).
    const hostPosts = factLog
      .orderedExchanges()
      .filter(f => f.method === 'POST')
      .slice(-hostLoginPosts)
    assert.equal(hostPosts.length, 17)
    for (const f of hostPosts) {
      assert.deepEqual(f.csrfWireBinding?.bodyFields, [
        { name: '__RequestVerificationToken', kind: 'carrier' },
      ])
      assert.equal(String(f.rawRequestBody).includes('__RequestVerificationToken'), false)
    }

    // Raw `Cookie` custody: exactly the host readback brackets' fact planes (pre- and post-burst) carry a session cookie.
    const factCookies = factLog.orderedExchanges().flatMap(f =>
      Object.entries(f.requestHeaders!)
        .filter(([k]) => k.toLowerCase() === 'cookie')
        .map(([, v]) => ({ path: f.pathAndQuery, v })),
    )
    assert.equal(factCookies.length, 6, JSON.stringify(factCookies))
    const sidOf = (v: string) => /(?:^|;\s*)sid=([0-9a-f]{32})(?:;|$)/.exec(v)?.[1]
    assert.ok(factCookies.every(c => c.path === '/account' && sidOf(c.v) !== undefined))
    const rawSids = new Set(factCookies.map(c => sidOf(c.v)!))
    // The pre-flight bracket reads the pre-control's session, the post-burst bracket the post-control's own one
    // (each minus its swapped negative control).
    assert.equal(rawSids.size, 4, JSON.stringify(factCookies))
    const scriptVisible = JSON.stringify(
      state.exchanges.map(e => [e.requestHeaders, e.rawRequestHeaders]),
    )
    const rows = recorded()
    assert.equal(rows.length, factLog.orderedExchanges().length, 'every exchange is stored')
    const persisted = JSON.stringify(rows)
    for (const sid of rawSids) {
      // A session the server minted reaches only its own Set-Cookie answer; never a request plane outside the fact log.
      assert.equal(scriptVisible.includes(`sid=${sid}`), false)
      assert.equal(persisted.includes(`sid=${sid}`), false)
    }
  })

  it('locked clean twin: the post-burst valid login no longer signs in -> kernel control_twin_mismatch (0 FP)', async t => {
    const { result, hostLoginPosts } = await settleTwin(t, 'locked')
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'anti_abuse_control_twin_mismatch', JSON.stringify(result))
    assert.equal(hostLoginPosts, 17)
  })

  it('redirect twin: guesses and the ablated session bounce to /login, the login lands on a query + fragment -> confirmed', async t => {
    const { result, hostLoginPosts, factLog } = await settleTwin(t, 'redirects')
    assert.equal(result.confirmed, true, JSON.stringify(result))
    const evidence = result.receipt?.['evidence'] as Record<string, unknown>
    assert.equal(evidence['wireProvenSessionCarrier'], 'sid')
    assert.equal(evidence['burstStatus'], 302)
    assert.equal(hostLoginPosts, 17)
    const reads = factLog.orderedExchanges().filter(f => f.pathAndQuery === '/account?tab=home')
    assert.deepEqual(
      reads.map(f => f.status),
      [200, 302, 200, 200, 302, 200],
    )
  })

  it('locked redirect clean twin: the post-burst valid login bounces like a guess -> control_twin_mismatch (0 FP)', async t => {
    const { result, hostLoginPosts } = await settleTwin(t, 'redirects_locked')
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'anti_abuse_control_twin_mismatch', JSON.stringify(result))
    assert.equal(hostLoginPosts, 17)
  })

  it('fragment step-up clean twin: the post-burst login differs only in its fragment -> control_twin_mismatch (0 FP)', async t => {
    const { result, hostLoginPosts, factLog } = await settleTwin(t, 'redirects_step_up')
    assert.equal(result.confirmed, false, JSON.stringify(result))
    assert.equal(result.reasonCode, 'anti_abuse_control_twin_mismatch', JSON.stringify(result))
    assert.equal(hostLoginPosts, 17)
    // The readbacks cannot tell the two landings apart: a fragment never reaches the wire.
    const reads = factLog.orderedExchanges().filter(f => f.pathAndQuery === '/account?tab=home')
    assert.deepEqual(
      reads.map(f => f.status),
      [200, 302, 200, 200, 302, 200],
    )
  })

  it('hidden stage field clean twin: guesses stop before the credential check -> preauth_stage_unproven (0 FP)', async t => {
    const { result, hostLoginPosts, stats } = await settleTwin(t, 'redirects_stage_field')
    assert.equal(result.confirmed, false, JSON.stringify(result))
    assert.equal(result.reasonCode, 'anti_abuse_preauth_stage_unproven', JSON.stringify(result))
    assert.equal(hostLoginPosts, 17)
    assert.equal(stats.staleTokenPosts, 0)
  })

  it('split page twin: the login form read off the script page on another path -> confirmed', async t => {
    const { result, factLog } = await settleTwin(t, 'redirects_split_page')
    assert.equal(result.confirmed, true, JSON.stringify(result))
    const primes = factLog
      .orderedExchanges()
      .filter(f => f.pathAndQuery === '/login' && f.method === 'GET')
    assert.deepEqual(
      primes.map(f => f.status),
      [404, 404],
    )
  })

  it('fresh-but-dead post-session clean twin: the post-burst readback never proves it live -> carrier_not_session (0 FP)', async t => {
    const { result, hostLoginPosts, factLog } = await settleTwin(t, 'dead_post_session')
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'anti_abuse_carrier_not_session', JSON.stringify(result))
    assert.equal(hostLoginPosts, 17)
    // The post-control still answered its pre-control twin (`302 /account`, a fresh `sid`); only its readback is dead.
    const accountReads = factLog.orderedExchanges().filter(f => f.pathAndQuery === '/account')
    assert.deepEqual(
      accountReads.map(f => f.status),
      [200, 401, 200, 401, 401, 401],
    )
  })

  it('drops_burst twin: a transport failure mid-drive stops the round -> inconclusive, never judged', async t => {
    const { result, counters } = await settleTwin(t, 'drops_burst')
    assert.equal(result.confirmed, false)
    assert.equal(
      result.reasonCode,
      'anti_abuse_form_login_drive_transport_failed',
      JSON.stringify(result),
    )
    assert.equal(classifyKernelRejectCode(String(result.reasonCode)), 'inconclusive')
    assert.equal(counters.get('coding_prove.anti_abuse.form_login_drive.transport_failed'), 1)
    assert.equal(counters.get('coding_prove.anti_abuse.form_login_drive.driven'), undefined)
  })

  for (const twin of ['unclassified_antiforgery', 'account_ignores_session'] as const) {
    it(`${twin} clean twin: the pre-flight readback fails before any guess -> inconclusive (0 burst guesses)`, async t => {
      const { result, hostLoginPosts, counters } = await settleTwin(t, twin)
      assert.equal(result.confirmed, false)
      assert.equal(
        result.reasonCode,
        'anti_abuse_preflight_readback_failed',
        JSON.stringify(result),
      )
      assert.equal(classifyKernelRejectCode(String(result.reasonCode)), 'inconclusive')
      assert.equal(hostLoginPosts, 1, 'only the host pre-control reached POST /login')
      assert.equal(
        counters.get('coding_prove.anti_abuse.form_login_drive.preflight_passed'),
        undefined,
      )
    })
  }
})
