/**
 * A `browser_csrf` verdict names the operation the cross-site page requested, never the `observe` readback that shows its
 * effect. The victim page posts `POST /api/settings/email`; the script reads the state back over `GET /api/profile`, the
 * only route the run fact log records.
 *
 * Live chain (skipped without Playwright Chromium): the real seam kernel port -> `CodingProveHost` -> a real cross-site
 * Chromium page -> the untouched `evaluateBrowserCsrf` -> the real `FindingSink`, `Store` and surface ledger. The
 * settlement and routing cases run everywhere.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type {
  ProofNavigatedTarget,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/prove-verdict-record.ts'
import { attestedOperationOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  outcomeTargetRouteOf,
  targetRouteFieldsOf,
} from '../src/server/engine/coding-swarm/seam-verdict-target-route.ts'
import { servedIdParamsReader } from '../src/server/engine/coding-swarm/served-id-params.ts'
import {
  bindLiveSeamBrowser,
  bindLiveSeamCrossSiteOrigin,
} from '../src/server/engine/live-seam-browser.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { noLabForkPort } from '../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import { Store } from '../src/server/store.ts'
import { receiptProbeExchangeIdOf } from '../src/server/verify/coding-prove/prove-receipt-probe.ts'
import { unadjudicated } from '../src/server/verify/coding-prove/prove-round-probe.ts'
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
const PERSONAS = [{ handle: PRINCIPAL_A, tenant: 't-a', role: 'member', token: SESSION }]
const WRITE = '/api/settings/email'
const READBACK = '/api/profile'

/**
 * `vulnerable`: the write needs only the session cookie. `guarded`: it also refuses a foreign `Origin`. `public`: anyone
 * may write, so the signed-out control changes the same state.
 */
type Twin = 'vulnerable' | 'guarded' | 'public'

async function startApp(t: TestContext, twin: Twin): Promise<string> {
  let email = 'a@example.test'
  let revision = 0
  const app = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
    const authed =
      req.headers['x-fixture-session'] === SESSION ||
      (req.headers.cookie ?? '').includes(`sid=${SESSION}`)
    if (req.method === 'POST' && pathname === WRITE) {
      const foreign = req.headers.origin !== `http://${req.headers.host}`
      if ((twin !== 'public' && !authed) || (twin === 'guarded' && foreign))
        return void res.writeHead(403).end('forbidden')
      email = new URLSearchParams(raw).get('email') ?? email
      revision += 1
      return void res.writeHead(200, { 'content-type': 'text/html' }).end('<p>saved</p>')
    }
    if (req.method === 'GET' && pathname === READBACK && authed)
      return void res
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ email, revision }))
    res.writeHead(404).end()
  })
  return app.origin
}

/** Both arms post the same form cross-site (`visit`); `observe` reads the victim's profile around each. */
const scriptOf = (visit: string) => `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('missing owner')
  const email = kovo.mint('mutationCanary', { format: 'email' })
  const xs = await kovo.crossSite({
    '/': \`<form method="POST" action="\${kovo.origin}${WRITE}?from=mail"><input name="email" value="\${email}"></form>
      <script>document.forms[0].submit()</script>\`,
    '/idle': '<p>no request</p>',
  })
  const visit = async who => (await xs.newPage(who)).goto(${visit})
  const observe = () => owner.fetch('${READBACK}')
  await kovo.control(() => visit(anon), { observe })
  await kovo.probe(() => visit(owner), { observe })`
const FORGED = scriptOf('xs.origin')
const NO_REQUEST = scriptOf("xs.origin + '/idle'")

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

/** One proof through the production seam: its outcome, verdict rows, persisted findings and fact log. */
async function prove(t: TestContext, twin: Twin, script: string, oracle = 'browser_csrf') {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => labEnv[Symbol.dispose]())
  const origin = await startApp(t, twin)
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-csrf-route-'))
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
  const rows: Readonly<Record<string, unknown>>[] = []
  const taps: { outcome: ProofScriptOutcome; probeExchangeId: string | null }[] = []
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
        onEvent: (kind, _message, detail) => {
          if (kind.startsWith('v9.option7.verify_result')) rows.push(detail)
        },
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
      bump: () => {},
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    loopbackPersonaInfos(PERSONAS),
    (outcome, probeExchangeId) => void taps.push({ outcome, probeExchangeId }),
  )
  const out = await kernel.runProofScript({ oracle, script })
  assert.ok(factLog.orderedExchanges().every(f => f.pathAndQuery === READBACK))
  return {
    out,
    origin,
    rows,
    taps,
    recorded,
    factLog,
    dump: JSON.stringify({ out, rows }, null, 2),
  }
}

/** Every verdict row of `run` names the forged write; none carries a readback's route or exchange id. */
function assertNamesTheWrite({ rows, dump }: Awaited<ReturnType<typeof prove>>): void {
  assert.equal(rows.length, 2, 'the verdict and its linkage row')
  for (const row of rows)
    assert.deepEqual(
      [row['targetMethod'], row['targetPath'], row['targetRouteSource'], row['targetExchangeId']],
      ['POST', WRITE, 'navigated_request', null],
      dump,
    )
}

let chromiumGap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

describe('a live browser_csrf verdict names the navigated write (real Chromium)', () => {
  for (const oracle of ['browser_csrf', 'universal'])
    test(`confirmed (--prove ${oracle}): the verdict, the finding and the board subject`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const run = await prove(t, 'vulnerable', FORGED, oracle)
      const { out, origin, taps, recorded, factLog, dump } = run
      assert.equal(out.confirmed, true, dump)
      assertNamesTheWrite(run)

      const [finding] = recorded.outcomes
      assert.ok(finding?.kind === 'kernel' && recorded.outcomes.length === 1)
      assert.deepEqual([finding.origin, finding.method, finding.path], [origin, 'POST', WRITE])
      assert.ok((finding.finding.exchangeIds ?? []).length > 0, 'the readbacks stay cited evidence')

      assert.equal(attestedOperationOf(out), `POST ${WRITE}`)
      assert.equal(out.probeOrigin, origin)
      assert.deepEqual(
        taps.map(tap => tap.probeExchangeId),
        [null],
        'no readback is handed on as the decisive probe',
      )

      const ledger = new RunSurfaceLedger()
      const bumps: string[] = []
      const servedIdParamsOf = servedIdParamsReader(factLog)
      const bump = (n: string) => void bumps.push(n)
      recordProveVerdict({ ledger, factLog, servedIdParamsOf, bump }, out, null)
      assert.deepEqual(bumps, ['surface.prove_outcome.confirmed'])
      const proved = ledger.snapshot().operations.filter(o => o.proofs.length > 0)
      assert.deepEqual(
        proved.map(o => [
          o.identity.operation.method,
          o.identity.operation.template,
          o.proofs[0]?.persona,
        ]),
        [['POST', WRITE, PRINCIPAL_A]],
      )
    })

  for (const [twin, reasonCode] of [
    ['guarded', 'browser_csrf_request_refused'],
    ['public', 'browser_csrf_unauth_twin_changed_state'],
  ] as const)
    test(`rejected (${twin} twin): the same write is named, and nothing persists`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const run = await prove(t, twin, FORGED)
      assert.deepEqual([run.out.confirmed, run.out.reasonCode], [false, reasonCode], run.dump)
      assertNamesTheWrite(run)
      assert.equal(attestedOperationOf(run.out), `POST ${WRITE}`, run.dump)
      assert.equal(run.recorded.outcomes.length, 0)
    })

  test('a page that sent the target nothing names a gap, never the readback', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, rows, dump } = await prove(t, 'vulnerable', NO_REQUEST)
    assert.equal(out.reasonCode, 'cross_site_request_not_observed', dump)
    for (const row of rows) {
      assert.equal(row['targetRouteGap'], 'no_navigated_request', dump)
      assert.equal('targetPath' in row || 'targetExchangeId' in row, false, dump)
    }
  })
})

describe('the attribution reads only the stamped request', () => {
  const ORIGIN = 'https://app-a.example'
  const TARGET: ProofNavigatedTarget = {
    origin: ORIGIN,
    method: 'POST',
    path: WRITE,
    protocolOp: null,
    persona: PRINCIPAL_A,
  }
  const factLog = new HostFactLog({ runId: 'csrf-route' })
  factLog.recordExchange({
    exchangeId: 'readback',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: READBACK,
    status: 200,
    actor: PRINCIPAL_A,
  })
  const receiptOf = (stamp: Readonly<Record<string, unknown>>) => ({
    exchangeIds: ['readback'],
    ...stamp,
  })
  const confirmed = (stamp: Readonly<Record<string, unknown>>): ProofScriptOutcome => ({
    confirmed: true,
    oracle: 'browser_csrf',
    round: 2,
    receipt: { round1: receiptOf(stamp), round2: receiptOf(stamp) },
  })
  const rejected = (navigatedTarget?: ProofNavigatedTarget): ProofScriptOutcome => ({
    confirmed: false,
    oracle: 'browser_csrf',
    round: 1,
    ...(navigatedTarget ? { navigatedTarget } : {}),
  })
  const fieldsOf = (outcome: ProofScriptOutcome) =>
    targetRouteFieldsOf(outcomeTargetRouteOf(factLog, outcome, 'readback'))

  test('confirmed and rejected verdicts share one route, whatever exchange was last', () => {
    const write = {
      targetMethod: 'POST',
      targetPath: WRITE,
      targetRouteSource: 'navigated_request',
      targetExchangeId: null,
    }
    assert.deepEqual(fieldsOf(confirmed({ navigatedTarget: TARGET })), write)
    assert.deepEqual(fieldsOf(rejected(TARGET)), write)
  })

  test('an unstamped browser_csrf verdict is a named gap; another oracle keeps its decisive exchange', () => {
    const gap = { targetRouteSource: 'unattributed', targetRouteGap: 'no_navigated_request' }
    assert.deepEqual(fieldsOf(confirmed({})), gap)
    assert.deepEqual(fieldsOf(rejected()), gap)
    assert.equal(fieldsOf({ ...rejected(), oracle: 'cross_tenant_read' })['targetPath'], READBACK)
  })

  test('a stamped receipt names no probe exchange; an unstamped one still does', () => {
    const round = unadjudicated([{ exchangeId: 'readback' }])
    assert.equal(receiptProbeExchangeIdOf(round, receiptOf({ navigatedTarget: TARGET })), null)
    assert.equal(receiptProbeExchangeIdOf(round, receiptOf({})), 'readback')
  })

  test('a malformed stamp is unattributed, and the target persists only a browser_csrf receipt', () => {
    const target = hostReceiptTargetOf(receiptOf({ navigatedTarget: TARGET }), 'readback')
    assert.deepEqual(target, { kind: 'navigated_request', target: TARGET })
    for (const bad of [
      null,
      { ...TARGET, origin: `${ORIGIN}/` },
      { ...TARGET, method: '' },
      { ...TARGET, path: 'api' },
    ])
      assert.deepEqual(hostReceiptTargetOf(receiptOf({ navigatedTarget: bad }), 'readback'), {
        kind: 'unattributed',
      })
    const confirms: string[] = []
    const persist = bindHostReceiptPersistence({
      sink: {
        confirm: o => {
          confirms.push(`${o.method} ${o.path}`)
          return { findingId: 'finding-1', created: true }
        },
        confirmedPersisted: 0,
      },
      factLog,
      secrets: [],
    })
    const receipt = {
      ...{ confirmed: true, reasonCode: 'kernel_confirmed', target },
      ...{ exchangeIds: ['readback'], oobEventIds: [], settlement: 'two_round' as const },
    }
    assert.equal(
      persist({ ...receipt, oracle: 'browser_clickjacking', vulnClass: 'clickjacking' }),
      null,
    )
    assert.ok(persist({ ...receipt, oracle: 'browser_csrf', vulnClass: 'csrf' }))
    assert.deepEqual(confirms, [`POST ${WRITE}`])
  })
})
