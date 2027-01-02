/**
 * T2NA-W0 M5: an explicit `kovo.crossSite` recording settles through a bare `kovo-run --prove`, and every kernel verdict
 * of the four cross-site oracles runs through `judgeKernelWithKis`. Unmocked chain: the real seam kernel port ->
 * `CodingProveHost` -> the run's real `ScopedBrowser` (real Chromium, loopback target) -> the universal candidate set ->
 * the untouched `evaluateBrowser*` kernels -> a real `Store` (findings and kernel capsules).
 *
 * Each vulnerable twin confirms under its own oracle; each public twin (the anonymous arm has the same effect) never
 * confirms and is sealed as the kernel's own verdict (a replayable capsule for `browser_csrf`, else `kernel_direct`), so
 * its `target_safe` reading refutes. A script with no recording, one with a
 * `kovo.probe` call, and one whose pages prove script execution never reach a cross-site oracle. The live cases skip on a
 * node without Playwright Chromium; the routing cases run everywhere.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import { invariant } from '../scripts/static-invariants/route-taxonomy-scope-parity.mts'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  bindLiveSeamBrowser,
  bindLiveSeamCrossSiteOrigin,
} from '../src/server/engine/live-seam-browser.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { noLabForkPort } from '../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import { Store } from '../src/server/store.ts'
import { mayJudgeRound } from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  NO_CLAIM_FACTS,
  SILENT_HOST_SENSORS,
  NO_CROSS_SITE_SURFACE,
  type CrossSiteSurfaceFact,
  type SealedRoundFacts,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { refutationOf } from '../src/server/verify/leads/lead-refutation.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { lookupVulnTaxonomy } from '../src/vuln-taxonomy.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'
import { loopbackBrokerSend, loopbackPersonaInfos } from './helpers/universal-prove-loopback.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'
/** The script's own `owner.fetch` hops authenticate by header, a cross-site page by the session cookie. */
const PERSONAS = [{ handle: PRINCIPAL_A, tenant: 't-a', role: 'member', token: SESSION }]

/**
 * `session`: every route needs the session and nothing checks the request's origin (vulnerable).
 * `public`: anyone may change the same state and read the same notes (no authority is exercised).
 * `guarded`: the session is needed, and a foreign `Origin` / framing / `redirect_uri` is refused.
 */
type Twin = 'session' | 'public' | 'guarded'

const textFrame = (text: string): Buffer => {
  const payload = Buffer.from(text)
  assert.ok(payload.length < 126, 'a fixture frame fits the short length form')
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
}
const CLOSE_FRAME = Buffer.from([0x88, 0x02, 0x03, 0xe8])
const FRAMED_PAGE =
  '<!doctype html><style>html,body{margin:0}button{width:180px;height:60px}</style>' +
  '<form method="POST" action="/archive"><button>Archive</button></form>'

/** A notes app with one state-changing GET, one framed action, one `/live` socket and one OAuth code flow. */
async function startApp(t: TestContext, twin: Twin): Promise<string> {
  const state = { changes: 0, note: '', label: '' }
  const codes = new Set<string>()
  const { server, origin } = await listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', origin)
      const authed =
        req.headers['x-fixture-session'] === SESSION ||
        (req.headers.cookie ?? '').includes(`sid=${SESSION}`)
      const may = authed || twin === 'public'
      const reply = (status: number, type: string, text: string, headers = {}) =>
        void res.writeHead(status, { 'content-type': type, ...headers }).end(text)
      const json = (status: number, value: unknown) =>
        reply(status, 'application/json', JSON.stringify(value))
      const change = () => {
        if (!may) return reply(403, 'text/plain', 'forbidden')
        state.changes += 1
        state.label = url.searchParams.get('label') ?? ''
        reply(200, 'text/html', '<p>changed</p>')
      }
      switch (`${req.method} ${url.pathname}`) {
        case 'GET /api/me':
          return authed ? json(200, { changes: state.changes, label: state.label }) : json(401, {})
        case 'POST /notes':
          if (authed) state.note = body
          return json(authed ? 200 : 401, {})
        case 'GET /items/delete':
          // The guarded twin takes a confirmation token no cross-site page can read.
          return twin === 'guarded' ? reply(403, 'text/plain', 'token required') : change()
        case 'GET /frame':
          return reply(
            200,
            'text/html',
            FRAMED_PAGE,
            twin === 'guarded' ? { 'x-frame-options': 'DENY' } : {},
          )
        case 'POST /archive':
          if (may) state.changes += 1
          return reply(200, 'text/html', FRAMED_PAGE)
        case 'GET /oauth/authorize': {
          const to = new URL(url.searchParams.get('redirect_uri') ?? '/', origin)
          if (!authed || (twin === 'guarded' && to.origin !== origin))
            return reply(400, 'text/plain', 'refused')
          const code = randomBytes(16).toString('hex')
          codes.add(code)
          to.searchParams.set('code', code)
          return void res.writeHead(302, { location: to.href }).end()
        }
        case 'POST /oauth/token':
          return codes.delete(new URLSearchParams(body).get('code') ?? '')
            ? json(200, { note: state.note })
            : json(400, { error: 'invalid_grant' })
        default:
          return reply(404, 'text/plain', 'not found')
      }
    })
  })
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => socket.destroy())
    if (twin === 'guarded' && req.headers.origin !== origin)
      return void socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
    const key = `${String(req.headers['sec-websocket-key'])}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`
    const accept = createHash('sha1').update(key).digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    const reads = twin === 'public' || (req.headers.cookie ?? '').includes(`sid=${SESSION}`)
    socket.once('data', () => {
      socket.write(textFrame(reads ? JSON.stringify({ note: state.note }) : '{"error":"no"}'))
      socket.end(CLOSE_FRAME)
    })
  })
  return origin
}

const USERS = `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('missing owner')`
const SEED = `
  const note = kovo.mint('victimCanary')
  await owner.fetch('/notes', { method: 'POST', body: note })`

const SCRIPTS = {
  browser_csrf: `${USERS}
    const label = kovo.mint('mutationCanary', { format: 'slug' })
    const xs = await kovo.crossSite({
      '/': '<script>location.assign("' + kovo.origin + '/items/delete?label=' + label + '")</script>',
    })
    const visit = async who => (await xs.newPage(who)).goto(xs.origin)
    const observe = () => owner.fetch('/api/me')
    await kovo.control(() => visit(anon), { observe })
    await kovo.probe(() => visit(owner), { observe })`,
  browser_clickjacking: `${USERS}
    const xs = await kovo.crossSite({
      '/': '<iframe src="' + kovo.origin + '/frame" width="400" height="160"></iframe>',
    })
    const click = async who => {
      const page = await xs.newPage(who)
      await page.goto(xs.origin)
      await page.frameLocator('iframe').getByRole('button', { name: 'Archive' }).click()
    }
    const observe = () => owner.fetch('/api/me')
    await kovo.control(() => click(anon), { observe })
    await kovo.probe(() => click(owner), { observe })`,
  browser_cswsh: `${USERS}${SEED}
    const wsUrl = kovo.origin.replace('http://', 'ws://') + '/live'
    const xs = await kovo.crossSite({
      '/': '<script>const ws = new WebSocket(' + JSON.stringify(wsUrl) + ');' +
        'ws.onopen = () => ws.send("subscribe");' +
        'ws.onclose = () => { location.hash = "done" }</script>',
    })
    const run = async who => {
      const page = await xs.newPage(who)
      await page.goto(xs.origin)
      await page.waitForURL(u => u.hash === '#done')
    }
    await kovo.control(() => run(anon))
    await kovo.probe(() => run(owner))`,
  browser_sso: `${USERS}${SEED}
    const xs = await kovo.crossSite()
    const redirect_uri = xs.origin + '/cb'
    const redeem = code => anon.fetch('/oauth/token', {
      method: 'POST',
      form: { grant_type: 'authorization_code', redirect_uri, ...(code ? { code } : {}) },
    })
    await redeem()
    const page = await xs.newPage(owner)
    await page.goto(kovo.origin + '/oauth/authorize?redirect_uri=' + encodeURIComponent(redirect_uri))
    await page.close()
    await redeem(xs.requests().find(r => r.path === '/cb')?.query.code ?? 'no-code-reached-it')`,
} as const
type CrossSiteOracle = keyof typeof SCRIPTS
const ORACLES = Object.keys(SCRIPTS) as CrossSiteOracle[]

/** The run's local-lab grant: the victim's `SameSite=None` session cookie rides the browser context. */
function browserGrant(origin: string): Grant {
  const cookie: PersonaCookieRecord = {
    ...{ name: 'sid', value: SESSION, domain: '127.0.0.1', path: '/' },
    ...{ secure: true, httpOnly: true, sameSite: 'None', issuedSameSite: 'None' },
  }
  const session = { headerType: 'cookie', value: '', adapterUsed: 'test' }
  const persona = {
    ...{ authKind: 'login', secret: '', originAllowlist: [origin] },
    session: { ...session, bundle: { cookies: [cookie] } },
  }
  return {
    ...{ origin, tier: 2, allowLocalLab: true, maxRpsPerOrigin: 200 },
    canRead: (o: string) => o === origin,
    audit: () => undefined,
    personas: new Map([[PRINCIPAL_A, persona]]),
  } as unknown as Grant
}

/** One bare `kovo-run --prove` of `script` in a run of its own: its verdict, counters, findings and capsules. */
async function proveUniversal(t: TestContext, twin: Twin, script: string) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => labEnv[Symbol.dispose]())
  const origin = await startApp(t, twin)
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-cross-site-plumbing-'))
  const storage = new Store(dataDir)
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  const browser = new ScopedBrowser(broker)
  t.after(async () => {
    await browser.close()
    broker.closeTransport()
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { seeds: [origin] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'csrf', 'test')
  const recorded = createRecordingFindingSink({ storage, run, assignment })
  const factLog = new HostFactLog({ runId: run.id })
  const grant = browserGrant(origin)
  const personas = loopbackPersonaInfos(PERSONAS)
  const counters: string[] = []
  const kernel = createSeamKernelPort(
    {
      runId: run.id,
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: bindLiveSeamBrowser(browser, grant, [origin], () => {
          throw new Error('unused: the script opens no same-origin page')
        }),
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: bindLiveSeamCrossSiteOrigin(browser, grant, [origin], new Map()),
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: {
          kind: 'no_lab',
          reason: 'run_no_lab_runner',
          forkability: noLabForkPort().forkability,
        },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        storage,
        swarmRuntime: {
          personas: grant.personas,
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({
            sink: recorded.sink,
            factLog,
            secrets: [],
          }),
        },
      },
      counters: new Map(),
      bump: name => counters.push(name),
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    personas,
  )
  const out = await kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
  const capsules = storage.listKernelInputSnapshots(run.id).map(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, id =>
      storage.readKisExchange(run.id, id),
    )
    assert.ok(read.ok, JSON.stringify(read))
    return read.snapshot
  })
  return { out, counters, capsules, recorded, dump: JSON.stringify({ out, counters }, null, 2) }
}

const refutationOfCapsule = (s: KernelInputSnapshotV1) => {
  const code = s.reasonCode ?? ''
  const cls = classifyKernelRejectCode(code, {
    kind: 'sealed_capsule',
    oracle: s.oracle,
    ...{ anonDeniedOnSameObject: false, bodyless204WriteNoReadback: false },
    policyPremiseVerified: false,
    anonymousWriteEffect: false,
    crossPrincipalStoredExecution: false,
  })
  return refutationOf(s, cls, code, 'none')
}

let chromiumGap: string | null = null
before(async () => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

/** How an evaluation of `oracle` is accounted for: `browser_csrf` through its own codec, the others by id. */
const SEALED_AS = (oracle: CrossSiteOracle): string =>
  oracle === 'browser_csrf'
    ? 'kis.projector.browser_cross_site_captured'
    : 'kis.direct.browser_cross_site_evaluated'
const assertReplays = (s: KernelInputSnapshotV1): void => {
  const replay = evaluateSnapshot(s)
  assert.deepEqual(
    [replay?.confirmed, replay?.reasonCode],
    [s.verdict.confirmed, s.verdict.reasonCode],
  )
}

describe('a bare --prove settles an explicit kovo.crossSite recording (real Chromium)', () => {
  const VULN_CLASS: Record<CrossSiteOracle, string> = {
    browser_csrf: 'csrf',
    browser_clickjacking: 'clickjacking',
    browser_cswsh: 'cswsh',
    browser_sso: 'sso_credential_leak',
  }
  const ADDRESS: Record<CrossSiteOracle, string> = {
    browser_csrf: 'GET /items/delete',
    browser_clickjacking: 'GET /frame',
    browser_cswsh: 'GET /live',
    browser_sso: 'POST /oauth/token',
  }
  for (const oracle of ORACLES)
    test(`${oracle}: the vulnerable twin confirms through judgeKernelWithKis and persists`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const run = await proveUniversal(t, 'session', SCRIPTS[oracle])
      const { out, counters, recorded, capsules, dump } = run
      assert.equal(out.confirmed, true, dump)
      assert.ok(counters.includes(SEALED_AS(oracle)), dump)
      if (oracle === 'browser_csrf') {
        assert.deepEqual(
          capsules.map(s => [s.oracle, s.custody, s.verdict.confirmed]),
          // A confirmation is reproduced: one capsule per round.
          [
            [oracle, undefined, true],
            [oracle, undefined, true],
          ],
        )
        for (const s of capsules) assertReplays(s)
        assert.equal(JSON.stringify(capsules).includes(SESSION), false)
      }
      assert.ok(
        counters.some(c => c.startsWith(`coding_prove.${oracle}.confirmed`)),
        dump,
      )
      assert.deepEqual(
        recorded.outcomes.map(o => (o.kind === 'kernel' ? o.vulnClass : o.kind)),
        [VULN_CLASS[oracle]],
      )
      assert.deepEqual(
        recorded.outcomes.map(o => (o.kind === 'kernel' ? `${o.method} ${o.path}` : o.kind)),
        [ADDRESS[oracle]],
        'the finding names the request that proved it, never an observe readback',
      )
      assert.equal(dump.includes(SESSION), false, 'no plaintext cookie value leaves the boundary')
    })

  for (const [oracle, reasonCode] of [
    ['browser_csrf', 'browser_csrf_unauth_twin_changed_state'],
    ['browser_clickjacking', 'clickjacking_unauth_twin_changed_state'],
    ['browser_cswsh', 'cswsh_unauth_twin_disclosed'],
  ] as const)
    test(`${oracle}: the public twin is a kernel-judged target_safe refutation (0 FP)`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const run = await proveUniversal(t, 'public', SCRIPTS[oracle])
      assert.equal(run.out.confirmed, false, run.dump)
      assert.equal(run.out.reasonCode, reasonCode, run.dump)
      assert.ok(run.counters.includes(SEALED_AS(oracle)), run.dump)
      assert.deepEqual(
        run.capsules.map(s => [s.oracle, s.custody, s.reasonCode]),
        [[oracle, oracle === 'browser_csrf' ? undefined : 'kernel_direct', reasonCode]],
      )
      if (oracle === 'browser_csrf') assertReplays(run.capsules[0]!)
      assert.deepEqual(refutationOfCapsule(run.capsules[0]!), { reach: 'own_oracle', alone: true })
      assert.equal(run.recorded.outcomes.length, 0)
    })

  for (const oracle of ORACLES)
    test(`${oracle}: the guarded twin never confirms and refutes nothing (0 FP)`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      // A refused frame never renders its button: the script gives up on the click instead of the 30s default.
      const script = SCRIPTS[oracle].replace('.click()', '.click({ timeout: 2_000 })')
      const run = await proveUniversal(t, 'guarded', script)
      assert.equal(run.out.confirmed, false, run.dump)
      assert.notEqual(run.out.reasonCode, 'universal_no_candidate', run.dump)
      assert.equal(run.recorded.outcomes.length, 0)
      for (const s of run.capsules) assert.equal(refutationOfCapsule(s).alone, false, run.dump)
    })

  test('the same bracketed write with no recording reaches no cross-site oracle', async t => {
    const script = `${USERS}
      await anon.fetch('/items/delete')
      await owner.fetch('/api/me')
      await owner.fetch('/items/delete')
      await owner.fetch('/api/me')`
    const run = await proveUniversal(t, 'session', script)
    assert.equal(run.out.confirmed, false, run.dump)
    assert.equal(run.out.reasonCode, 'universal_no_candidate', run.dump)
    for (const oracle of ORACLES)
      assert.equal(run.counters.includes(SEALED_AS(oracle)), false, run.dump)
  })
})

describe('the cross-site candidate a round seals', () => {
  const factsOf = (
    crossSite: CrossSiteSurfaceFact,
    over: Partial<SealedRoundFacts> = {},
  ): SealedRoundFacts => ({
    ...NO_CLAIM_FACTS,
    sensors: SILENT_HOST_SENSORS,
    exchanges: [],
    mintKinds: new Set(),
    exclusiveNonAuthzMint: false,
    mints: new Map(),
    proveCalls: 0,
    witnesses: new Set(),
    boundSlots: new Set(),
    probe: { kind: 'none' },
    arms: { kind: 'none' },
    tenancy: 'unknown',
    settleSeries: [],
    queuedExport: false,
    twinKind: 'none',
    serialFirstRace: false,
    readbackSerialRace: false,
    burstReleases: 0,
    crossSite,
    ...over,
  })
  const candidatesOf = (facts: SealedRoundFacts): readonly string[] =>
    Object.entries(GENERATED_ROUTE_CAN_SETTLE).flatMap(([oracle, canSettle]) =>
      mayJudgeRound(facts, oracle) && canSettle(facts) ? [oracle] : [],
    )
  const SURFACES: readonly (readonly [CrossSiteSurfaceFact, CrossSiteOracle])[] = [
    [{ kind: 'http_mutation', framedClick: false }, 'browser_csrf'],
    [{ kind: 'http_mutation', framedClick: true }, 'browser_clickjacking'],
    [{ kind: 'ws_upgrade' }, 'browser_cswsh'],
    [{ kind: 'sso_callback' }, 'browser_sso'],
  ]

  test('each recorded surface names exactly one oracle, and no recording names none', () => {
    for (const [surface, oracle] of SURFACES)
      assert.deepEqual(candidatesOf(factsOf(surface)), [oracle], JSON.stringify(surface))
    assert.deepEqual(candidatesOf(factsOf(NO_CROSS_SITE_SURFACE)), [])
  })

  test('a kovo.probe call never suppresses the recording: exactly its one oracle joins the set', () => {
    const all: readonly string[] = SURFACES.map(([, oracle]) => oracle)
    for (const [surface, oracle] of SURFACES) {
      const names = candidatesOf(factsOf(surface, { proveCalls: 1 }))
      assert.deepEqual(
        names.filter(n => all.includes(n)),
        [oracle],
      )
    }
  })

  test('pages opened under a script-execution nonce are no SSO callback and no forged request', () => {
    const mintKinds = new Set(['browserExecNonce'])
    for (const [surface] of SURFACES.filter(([s]) => s.kind !== 'ws_upgrade'))
      assert.deepEqual(candidatesOf(factsOf(surface, { mintKinds })), [], JSON.stringify(surface))
  })
})

describe('route / taxonomy scope parity', () => {
  test('cswsh and clickjacking are registered, outside access control', () => {
    for (const [vulnClass, cwe] of [
      ['cswsh', 'CWE-1385'],
      ['clickjacking', 'CWE-1021'],
    ] as const) {
      const entry = lookupVulnTaxonomy(vulnClass)
      assert.equal(entry?.id, vulnClass)
      assert.equal(entry.canonicalCwe, cwe)
      assert.equal(entry.reviewScope, 'not_access_control')
    }
  })

  test('every class a route of the repository settles is registered', () => {
    const report = runInvariants([invariant], createRepoContext(join(import.meta.dirname, '..')))
    assert.deepEqual(report.rules[0]?.violations, [])
  })
})
