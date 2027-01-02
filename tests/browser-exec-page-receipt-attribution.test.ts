/**
 * Rung-1 (<5s, $0) host receipt attribution + handle veto diagnostics:
 *   - P0: a multi-route `browser_exec` round (the planting write, an unrelated later HTTP hop of the same page family,
 *     then a probe visit that redirected onto the executing print page) persists its confirmed finding on the EXACT
 *     executing page (`/en/:id/print-email/:id`), never on the round's last HTTP hop (`/en/:id/`) the decisive-probe
 *     fallback names; a `browser_exec` receipt naming an HTTP hop, an unattributed page, and an executing page on a
 *     non-`browser_exec` route all fail closed;
 *   - P1: a handle-collision veto (`handle_prior_appearance`) from the real seam -> prove host -> untouched kernel spine
 *     names the masked handle shape, its planes and issuer / redeemer personas, never the handle plaintext.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
  type HostConfirmedProofReceipt,
  type HostReceiptTarget,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { handleVetoLineOf } from '../src/server/verify/coding-prove/prove-handle-veto-diagnostics.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  probeExchangeOf,
  type RecordedProveExchange,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { browserExecTestHost, settleBrowserExecRound } from './helpers/browser-exec-causal-host.ts'

const RUN_ID = 'run-page-attribution'
const ORIGIN = 'http://127.0.0.1:4100'

function newState(): RoundState {
  return {
    round: 2,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(liveHostRuntime),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'r2:1',
    personaSessionOf: () => 'r2:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

function exchange(
  state: RoundState,
  over: Partial<RecordedProveExchange> & { readonly pathAndQuery: string },
): RecordedProveExchange {
  const ex: RecordedProveExchange = {
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin: ORIGIN,
    method: 'GET',
    path: over.pathAndQuery.split('?')[0]!,
    query: {},
    rawRequestUrl: `${ORIGIN}${over.pathAndQuery}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: 'fp-alice',
    usedHandles: [],
    ...over,
  }
  state.exchanges.push(ex)
  return ex
}

/** One attested visit: `urls` = start URL (+ host-observed final URL); `attestOn` = the callback's frame URL. */
function visit(
  state: RoundState,
  urls: readonly [string, string?],
  roleTag: 'probe' | 'control',
  nonce: string,
  attestOn: string | null,
): void {
  const startedAtMs = Date.now()
  const endedAtMs = startedAtMs + 5
  recordBrowserAttestation(state, {
    committedUrls: [urls[0]],
    finalPageUrl: urls[1] ?? null,
    entry: 'visit',
    renderedMarkupCarriesNonce: attestOn !== null,
    renderedMarkupTruncated: false,
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag,
    attestationNonce: nonce,
    callback:
      attestOn === null
        ? null
        : { frameOrigin: ORIGIN, attestedAtMs: endedAtMs, frameUrl: attestOn },
    callbackCount: attestOn === null ? 0 : 1,
    callbacks:
      attestOn === null
        ? []
        : [
            {
              frameUrl: attestOn,
              runtimeOrigin: ORIGIN,
              attestedAtMs: endedAtMs,
              channel: 'isolated_binding',
            },
          ],
    documentLoad: {
      url: urls[0],
      finalUrl: urls.at(-1) ?? urls[0],
      status: 200,
      hops: [
        {
          url: urls.at(-1) ?? urls[0],
          status: 200,
          exchangeId: `doc-${state.browserAttestations.length + 1}`,
        },
      ],
    },
    rejectedAttempts: 0,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    startedAtMs,
    endedAtMs,
    priorExchangeCount: state.exchanges.length,
  })
}

/**
 * Multi-route stored-XSS round: alice plants through POST /api/notes, then an unrelated GET /en/42/ is the round's last
 * HTTP hop; bob's probe visit of /en/42/ redirects onto the print page that executes; the clean twin print page is silent.
 */
function multiRouteRound() {
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  // bob's clean twin renders the silent print page before alice's planting write.
  visit(state, [`${ORIGIN}/en/43/print-email/8`], 'control', mint.nonce, null)
  const body = JSON.stringify({ text: mint.nonce })
  exchange(state, {
    pathAndQuery: '/api/notes',
    method: 'POST',
    status: 201,
    rawRequestBody: body,
    requestBody: body,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":7}',
    usedHandles: [mint.handle],
  })
  exchange(state, { pathAndQuery: '/en/42/' })
  const page = `${ORIGIN}/en/42/print-email/7?ref=mail#top`
  visit(state, [`${ORIGIN}/en/42/`, page], 'probe', mint.nonce, page)
  const out = settleBrowserExecRound(
    state,
    { oracle: 'xss_stored', script: '' },
    browserExecTestHost(p => `fp-${p}`),
    () => 'low',
  )
  return { state, out }
}

function persistence(state: RoundState) {
  const factLog = createHostFactLog()
  for (const ex of state.exchanges) {
    factLog.recordExchange({
      exchangeId: ex.exchangeId,
      origin: ex.origin,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      actor: ex.actorPersona,
    })
  }
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  return { persist: bindHostReceiptPersistence({ sink, factLog, secrets: [] }), confirms }
}

const receiptOf = (
  exchangeIds: readonly string[],
  target: HostReceiptTarget,
  oracle = 'xss_stored',
): HostConfirmedProofReceipt => ({
  oracle,
  vulnClass: oracle === 'xss_stored' ? 'xss_stored' : 'path_traversal',
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  exchangeIds,
  oobEventIds: [],
  target,
  settlement: 'two_round',
})

describe('browser_exec receipt attribution (P0)', () => {
  it('persists the confirmation on the exact executing page, never the last HTTP hop', () => {
    assert.equal(resolveOracleRoute('xss_stored')?.settlement, 'browser_exec')
    const { state, out } = multiRouteRound()
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(out.pathTemplate, '/en/:id/print-email/:id')
    // The decisive-probe fallback names the unrelated last HTTP hop: the receipt must not attribute to it.
    const decisive = probeExchangeOf(state)?.exchangeId ?? null
    assert.equal(decisive, 'ex-2')
    const target = hostReceiptTargetOf(out.receipt ?? null, decisive)
    assert.equal(target.kind, 'executing_page')
    const { persist, confirms } = persistence(state)
    const cited = out.receipt?.['exchangeIds'] as readonly string[]
    assert.deepEqual(cited, ['ex-1'])
    assert.ok(persist(receiptOf(cited, target)))
    assert.equal(confirms.length, 1)
    assert.equal(confirms[0]!.method, 'GET')
    assert.equal(confirms[0]!.path, '/en/42/print-email/7')
    assert.notEqual(confirms[0]!.path, '/en/42/')
    assert.equal(confirms[0]!.origin, ORIGIN)
  })

  it('fails closed on an HTTP-hop target, an unattributed page, or a page on a non-browser_exec route', () => {
    const { state, out } = multiRouteRound()
    const cited = out.receipt?.['exchangeIds'] as readonly string[]
    const { persist, confirms } = persistence(state)
    const page = hostReceiptTargetOf(out.receipt ?? null, null)
    assert.equal(persist(receiptOf(cited, { kind: 'probe_exchange', exchangeId: 'ex-2' })), null)
    assert.equal(persist(receiptOf(cited, { kind: 'probe_exchange', exchangeId: 'ex-1' })), null)
    assert.equal(persist(receiptOf(cited, { kind: 'unattributed' })), null)
    assert.equal(persist(receiptOf(cited, page, 'file_boundary')), null)
    assert.equal(confirms.length, 0)
  })

  it('derives the target from the confirming round, failing closed on a malformed page', () => {
    assert.deepEqual(hostReceiptTargetOf(null, 'p-1'), {
      kind: 'probe_exchange',
      exchangeId: 'p-1',
    })
    // A round that names no deciding request is refused: the host never picks one for it.
    assert.deepEqual(hostReceiptTargetOf({ exchangeIds: ['ex-1'] }, null), { kind: 'unattributed' })
    for (const executingPage of [
      null,
      { navigationId: 'n', origin: 'javascript:x', path: '/a' },
      { navigationId: 'n', origin: ORIGIN, path: 'relative' },
      { navigationId: '', origin: ORIGIN, path: '/a' },
    ]) {
      assert.deepEqual(hostReceiptTargetOf({ executingPage }, 'p-1'), { kind: 'unattributed' })
    }
  })
})

describe('handle-collision / id-freshness veto diagnostics (P1)', () => {
  it('renders the masked length, planes and issuer / redeemer, never the token', () => {
    const state = newState()
    const token = 'inv-7f3a9c-0042'
    exchange(state, { pathAndQuery: '/handles/next', responseBody: `{"handle":"${token}"}` })
    exchange(state, {
      pathAndQuery: `/pages?slug=${token}`,
      query: { slug: token },
      actorPersona: 'bob',
      roleTag: 'victimSetup',
    })
    exchange(state, {
      pathAndQuery: `/pages/${token}`,
      requestHeaders: { 'x-handle': token },
      roleTag: 'probe',
    })
    const line = handleVetoLineOf('handle_prior_appearance', token, state.exchanges)
    assert.ok(line)
    assert.ok(!line.includes(token) && !line.includes('7f3a9c'), line)
    assert.match(
      line,
      /^veto handle_collision \(handle_prior_appearance\): handle shape=<opaque:15>;/,
    )
    assert.match(line, /#2 bob \[victimSetup\] req:query/)
    assert.match(line, /issuer=#1 alice resp:body/)
    assert.match(line, /redeemer=#3 alice \[probe\] req:path\+req:header/)
    const fresh = handleVetoLineOf('artifact_not_server_minted', token, state.exchanges.slice(1))
    assert.match(fresh ?? '', /^veto id_freshness .*issuer=none/)
    assert.equal(handleVetoLineOf('order_violation', token, state.exchanges), null)
  })

  it('a real handle_prior_appearance veto names the masked length, plane and personas', async t => {
    let nextId = 7730
    const items = new Map<number, string>()
    const app = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
      const tenant = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }[String(req.headers['x-session'])]
      const json = (status: number, v: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(v))
      }
      if (!tenant) return json(401, { error: 'unauthorized' })
      const path = new URL(req.url ?? '/', 'http://x').pathname
      if (req.method === 'POST' && path === '/fixture-a/items') {
        const id = nextId++
        items.set(id, String((raw ? (JSON.parse(raw) as { name?: unknown }) : {}).name ?? ''))
        return json(201, { id, name: items.get(id) })
      }
      const m = /^\/fixture-a\/items\/(\d+)$/.exec(path)
      const name = m ? items.get(Number(m[1])) : undefined
      return name === undefined
        ? json(404, { error: 'not_found' })
        : json(200, { id: Number(m![1]), name })
    }
    const listener = await listenDisposable(t, (req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => app(req, res, Buffer.concat(chunks).toString('utf8')))
    })
    const rt = await createSeamScanRuntime({
      target: listener.origin,
      personas: {
        member_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
        owner_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
      },
    })
    t.after(() => rt.dispose())
    const example = resolveOracleRoute('tenancy_handle_squat')?.spec.modes.find(
      m => m.mode === 'sequential_prediction',
    )?.exampleScript
    assert.ok(example)
    // The example's own `commit` line.
    const commit = /^await kovo\.control\('commit', .*'\/fixture-a\/items\/' \+ p\b.*$/m.exec(
      example,
    )?.[0]
    assert.ok(commit !== undefined, example)
    // The victim reads the predicted id before its own create: the handle collided on principal_b's side.
    const script = example.replace(commit, `${commit}\nawait b.fetch('/fixture-a/items/' + p)`)
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_handle_squat',
      mode: 'sequential_prediction',
      script,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'handle_prior_appearance', JSON.stringify(out))
    const line = (out.hint ?? '').split('\n').find(l => l.startsWith('veto '))
    assert.ok(line, out.hint ?? out.reasonCode)
    assert.match(
      line,
      /^veto handle_collision \(handle_prior_appearance\): handle shape=<opaque:4>;/,
    )
    assert.match(line, /#\d+ owner_b req:path/)
    assert.match(line, /redeemer=#\d+ member_a \[probe\] req:path/)
    assert.ok(!line.includes('7731'), line)
  })
})
