/**
 * What the host's sensors report once their real producers ran (<5s, $0): a live page that executed the minted nonce, a
 * file the target dropped, a write to a table nothing links to the probed row, and a callback no admitted peer sent. Each
 * has its silent twin. Real seams: `CodingProveHost` -> `RequestBroker` -> 127.0.0.1 targets (real SQLite files for the
 * database cases) -> the real live-page lease, callback broker and kernel. Only Chromium and the lab's checkout are fakes.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { HostSensorDigest } from '../src/server/core/ports/host-sensor-digest.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderExploreRun } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import type { OobTargetScope } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { liveExecutionReadingsOf } from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import { mintBrowserExecNonce } from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  recordCrossSitePage,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { planted, probeOf, prove, readAs, type Beside } from './helpers/db-bracket-peer-loopback.ts'
import { attestorHelper, leasePage, newState } from './helpers/live-witness-round.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackProveHost,
  startJsonFixture,
  type FixtureRequest,
  type LoopbackPersona,
  type LoopbackProveHostPorts,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'org_a', tenant: 'tenant-a', role: 'admin', token: 'sess-org-a-4b1f0c' },
]

// --- Browser execution ------------------------------------------------------------------------------------------------

/** A browser whose every page runs the script in its URL's `q` (`reflects`), or shows it as text (`escapes`). */
function browserOf(page: 'reflects' | 'escapes'): ScopedBrowserRuntime {
  const visitPage: ScopedBrowserRuntime['visitPage'] = async (_persona, url, o) => {
    const q = new URL(url).searchParams.get('q') ?? ''
    const nonce = o?.attestationNonce
    const ran = page === 'reflects' && nonce !== undefined && q.includes(nonce)
    const [frameUrl, runtimeOrigin, attestedAtMs] = [url, new URL(url).origin, Date.now()]
    const call = { frameUrl, runtimeOrigin, attestedAtMs, channel: 'isolated_binding' } as const
    return {
      ...{ status: 200, finalUrl: url, title: '', domText: '', domHtml: '<html></html>' },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      ...{ c8Attested: ran, hydration: QUIESCED_HYDRATION },
      c8Attestation:
        nonce === undefined
          ? null
          : {
              ...{ verified: ran, callbackCount: ran ? 1 : 0, rejectedAttempts: 0 },
              ...{ callbacks: ran ? [call] : [], frameOrigin: ran ? runtimeOrigin : null },
              ...{ attestedAtMs: ran ? attestedAtMs : null, shortAlias: { status: 'unattached' } },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
            },
    } satisfies RuntimeBrowserVisitResult
  }
  return withRenderedLivePages({
    visitPage,
    runSession: async () => assert.fail('no page of these rounds is driven'),
  })
}

const browserPort = (page: 'reflects' | 'escapes'): LoopbackProveHostPorts['browserPort'] => {
  const runtime = browserOf(page)
  return () => ({
    kind: 'bound',
    forRound: () => runtime,
    crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
    crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
  })
}

async function exploreWith(
  t: TestContext,
  ports: LoopbackProveHostPorts,
  script: (origin: string) => string,
  route: (req: FixtureRequest) => void = () => undefined,
) {
  const origin = await startJsonFixture(t, PERSONAS, req => (route(req), [200, { ok: true }]))
  const { host } = loopbackProveHost(t, origin, PERSONAS, ports)
  const out = await host.runExploreScript({ script: script(origin), timeoutMs: 4_000 })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return { digest: out.sensors!.digest, text: renderExploreRun('r1', out) }
}

describe('browser_exec reads the live pages of a round', () => {
  const open = (origin: string) => `
    const n = kovo.mint('browserExecNonce')
    const page = await kovo.user('org_a').newPage()
    await page.goto('${origin}/search?q=' + encodeURIComponent(n))`

  test('TP twin: a page that executed the nonce in an explore round is fired, and the output names it', async t => {
    const { digest, text } = await exploreWith(t, { browserPort: browserPort('reflects') }, open)
    assert.equal(digest.browserExec.kind, 'fired', text)
    assert.ok(digest.browserExec.kind === 'fired')
    const [id] = digest.browserExec.navigationIds
    assert.match(id, /:live:1$/)
    assert.ok(text.includes(`browser_exec: the minted nonce executed in ${id}`), text)
  })

  test('clean twin: a page that only shows the nonce is silent, and no page at all is unobserved', async t => {
    const quiet = await exploreWith(t, { browserPort: browserPort('escapes') }, open)
    assert.deepEqual(quiet.digest.browserExec, { kind: 'minted_silent' })
    assert.match(quiet.text, /browser_exec: no page executed the minted nonce/)
    const none = await exploreWith(t, {}, () => `kovo.mint('browserExecNonce')`)
    assert.deepEqual(none.digest.browserExec, { kind: 'unobserved' })
    assert.match(none.text, /browser_exec: .*not evidence of silence/)
  })

  for (const calls of [1, 0])
    test(`a cross-site page whose binding was called ${calls} time(s) is read too`, async () => {
      const state = newState()
      const { nonce } = mintBrowserExecNonce(state, 'run-sensor-audit', Date.now())
      const { helpers, execute } = attestorHelper(calls)
      const attestor = helpers.createHostExecutionAttestor({ nonce, expectedOrigin: null })
      const { page, commit } = leasePage()
      await attestor.attachToPage(page)
      commit('http://127.0.0.1:9/framed')
      execute()
      const session = { browserContextId: 'ctx-1', attestation: { kind: 'armed', attestor } }
      recordCrossSitePage(state, { session } as unknown as CrossSitePageRecord)
      const read = await liveExecutionReadingsOf(state, name => assert.fail(name))
      assert.deepEqual(read, [
        { navigationId: 'xs:ctx-1', attestationNonce: nonce, callbackCount: calls },
      ])
    })
})

// --- Planted files ----------------------------------------------------------------------------------------------------

describe('fs_sentinel reads the drop directory', () => {
  const upload = (text: string) => `
    const s = kovo.mint('fsSentinel', { webRoot: '/srv/app/uploads' })
    await kovo.user('org_a').fetch('/upload', { method: 'POST', json: { dir: s.dir, text: ${text} } })`
  /** A target that writes an upload wherever the request says (`vulnerable`), or nowhere. */
  const target =
    (kind: 'vulnerable' | 'hardened') =>
    ({ json }: FixtureRequest): void => {
      if (kind === 'vulnerable') writeFileSync(join(String(json.dir), 'up.txt'), String(json.text))
    }
  const cases: readonly [
    string,
    string,
    'vulnerable' | 'hardened',
    HostSensorDigest['fsSentinel'],
  ][] = [
    [
      'TP twin: a dropped nonce has landed',
      's.nonce',
      'vulnerable',
      { kind: 'landed', entries: 1 },
    ],
    [
      'another file is an unexpected entry',
      "'unrelated'",
      'vulnerable',
      { kind: 'unexpected_entry', entries: 1 },
    ],
    ['clean twin: nothing dropped', 's.nonce', 'hardened', { kind: 'planted' }],
  ]
  for (const [name, text, kind, expected] of cases)
    test(`${name}, though the script listed nothing`, async t => {
      const r = await exploreWith(t, {}, () => upload(text), target(kind))
      assert.deepEqual(r.digest.fsSentinel, expected)
      assert.equal(/carry the write nonce/.test(r.text), expected.kind === 'landed', r.text)
    })
})

// --- Database writes --------------------------------------------------------------------------------------------------

/** A table no foreign key links to the records: every served write of a record adds a row to it. */
const UNLINKED: Beside = {
  seed: () => 'CREATE TABLE outbox (id INTEGER PRIMARY KEY, note TEXT);',
  onWrite: db => db.exec("INSERT INTO outbox (note) VALUES ('queued')"),
}

describe('db_diff: only an unchanged whole database refutes a write', () => {
  /** The app answers the write 200 and leaves the record as it is, whatever it does beside it. */
  const script = (pk: string) =>
    [planted(pk), readAs('beforeRead'), probeOf('PATCH', '{ untouched: 1 }')].join('\n')
  const proven = (t: TestContext, beside?: Beside) =>
    prove(t, 'peer_denied', 'write', script, 'shows_title', {
      oracle: UNIVERSAL_PROVE_ORACLE,
      ...(beside === undefined ? {} : { beside }),
    })

  test('TP twin: a write to an unlinked table leaves the bracket unchanged and is never vetoed', async t => {
    const r = await proven(t, UNLINKED)
    assert.ok(r.count('db_mutation_witness.sealed.complete') > 0, r.dump)
    assert.equal(r.count('sensors.db_diff.bracket_unchanged'), 1, r.dump)
    assert.equal(r.count('sensors.db_diff.no_mutation'), 0, r.dump)
    assert.equal(r.count('universal.scoped_veto.db_noop'), 0, r.dump)
  })

  test('clean twin: a write that changed no table is vetoed on the first pass', async t => {
    const r = await proven(t)
    assert.equal(r.count('sensors.db_diff.no_mutation'), 1, r.dump)
    assert.equal(r.count('universal.unconfirmed'), 1, `one pass alone: ${r.dump}`)
    assert.equal(r.count('universal.scoped_veto.db_noop'), 1, r.dump)
  })

  test('a control write that landed first may have left the probe nothing to change: no veto', async t => {
    const r = await prove(t, 'open', 'write', script, 'shows_title', {
      oracle: UNIVERSAL_PROVE_ORACLE,
    })
    assert.equal(r.count('sensors.db_diff.bracket_unchanged'), 1, r.dump)
    assert.equal(r.count('universal.scoped_veto.db_noop'), 0, r.dump)
  })
})

// --- Counters of a settled round --------------------------------------------------------------------------------------

/** One anonymous read proof whose script first posts a canary URL to an importer that fetches it. */
async function readProof(t: TestContext, mint: string, broker: 'strangers_only' | 'none') {
  const origin = await startJsonFixture(t, PERSONAS, ({ json }) => {
    if (typeof json.url === 'string' && URL.canParse(json.url))
      void fetch(json.url, { signal: AbortSignal.timeout(2_000) }).then(r => r.text())
    return [200, { ok: true }]
  })
  const canaries = new CanaryBroker()
  await canaries.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canaries.stopListener()
    canaries.closeOob()
  })
  const scope: OobTargetScope = {
    ...{ kind: 'lab', origins: new Set<string>(), relay: 'bound' },
    targetContainers: () => new Set(['c-target']),
  }
  const ports: LoopbackProveHostPorts =
    broker === 'none'
      ? {}
      : { oobCustody: bindBrokerOobCustody(canaries, LOOPBACK_RUN_ID, origin, scope) }
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, ports)
  const out = await host.runProofScript({
    ...{ oracle: 'missing_authentication', mode: 'read' },
    script: `
      await kovo.user('org_a').fetch('/import', { method: 'POST', json: { url: ${mint} } })
      await new Promise(r => setTimeout(r, 150))
      await kovo.probe(() => kovo.users.anon.fetch('/api/notes/1'))`,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  return (name: string) => counters.get(`coding_prove.sensors.${name}`) ?? 0
}

describe('a settled round counts what each sensor could not say', () => {
  test('a callback of no admitted peer is counted, and credited to nobody', async t => {
    const count = await readProof(t, "kovo.mint('oobCanary')", 'strangers_only')
    assert.ok(count('digest_sealed') > 0)
    assert.ok(count('oob_unadmitted') > 0)
    assert.equal(count('oob.minted_silent'), count('digest_sealed'))
    assert.equal(count('oob.landed'), 0)
  })

  test('a canary without a broker is not a round without a canary', async t => {
    const unheard = await readProof(t, "kovo.mint('oobCanary')", 'none')
    assert.equal(unheard('oob.minted_no_broker'), unheard('digest_sealed'))
    assert.equal(unheard('oob.none'), 0)
    const without = await readProof(t, "'none'", 'none')
    assert.ok(without('digest_sealed') > 0)
    assert.equal(without('oob.none'), without('digest_sealed'))
    // The probe is a read: no write bracket opened, so the database sensor did not fail.
    assert.equal(without('db_diff.none'), without('digest_sealed'))
    for (const reason of ['unsealed', 'capture_incomplete', 'ambient_only', 'tables_omitted'])
      assert.equal(without(`db_diff.unavailable.${reason}`), 0, reason)
  })
})
