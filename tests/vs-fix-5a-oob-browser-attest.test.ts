/**
 * Rung-1 loopback (< 5s): OOB drain window + carrier re-read, and the `kovo.browser` C-8 attestation seam.
 *
 *   (a) The host OOB drain mirrors the kernel `oob_custody` fallback grace, returns as soon as EVERY drained live token
 *       has called back (a fast target never waits the window out), keeps waiting for the newest carrier while an
 *       older mint already called back, and a stale pre-settlement snapshot never loses the kernel-confirmed callback.
 *   (b) `kovo.browser.visit(..., { attestationNonce })` carries the script-minted nonce through the grant binder to the
 *       host attestor (so a planted payload can attest), keeps the URL `#fragment`, and fails fast on a weak nonce.
 *   (c) A C-8 binding call from an `about:srcdoc` / `about:blank` / `blob:` frame attests the inherited / creator
 *       origin; a foreign inherited origin, an opaque `data:` frame and `blob:null` never attest (0 FP).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { createHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-attestor.ts'
import {
  callLongBinding,
  FakeCdpBrowserPage,
  type FakeFrameSpec,
} from './helpers/scoped-browser-port-fake.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createProveBrowserApi } from '../src/server/verify/coding-prove/prove-browser.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  NO_SESSION_JARS,
  attestedPersonas,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  bindBrokerOobCustody,
  PROVE_OOB_DRAIN_MS,
  type ProveOobBroker,
} from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'
import { NO_REDEEMED_TOKEN_BROKER } from '../src/server/verify/coding-prove/prove-redeemed-token-custody.ts'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

/** Kernel `oob_custody` fallback grace (`graceMs` absent): a callback this late after the probe still confirms. */
const KERNEL_FALLBACK_GRACE_MS = 15_000

/** Scripted broker view: `hitAtMs[token]` = wall-clock ms from `t0` at which the token's HTTP callback lands. */
/**
 * The target's own outbound egress, attested the way the lab egress relay stamps it: the host-HMAC preamble bound to
 * the live run (`peerAttestation: attested`), so a real external callback is never a host self-hit.
 */
function targetEgressHeaders(runId: string): Record<string, string> {
  const [name = '', value = ''] = labEgressPreambleHeaderLine({
    runId,
    containerId: 'c-target',
    connId: 'k1',
  })
    .trim()
    .split(': ')
  return { [name]: value }
}

function scriptedBroker(hitAtMs: Readonly<Record<string, number>>, t0: number): ProveOobBroker {
  return {
    checkCanary: token => {
      const at = hitAtMs[token]
      const landed = at !== undefined && Date.now() - t0 >= at
      return { found: true, hits: landed ? [{ protocol: 'http', timestamp: t0 + at }] : [] }
    },
    carrierRoleOf: () => 'live',
    issueReadbackToken: () => ({ token: 'unused', httpUrl: 'http://127.0.0.1/r/unused' }),
    declareReadbackReply: () => false,
    issueInertToken: () => ({ token: 'unused', url: 'https://unused.invalid/' }),
    internalSentinelPort: () => ({ kind: 'unavailable', reason: 'not_bound' }),
    issueImdsCarrierSentinel: () => null,
    issueInternalSentinel: () => null,
    issueHttpsReadbackToken: () => null,
    issueInternalHttpsSentinel: () => null,
    issueInternalTcpSentinel: () => null,
    issueRedirectCarrier: () => null,
    redirectSentinelOf: () => null,
    addressClass: () => ({ externalIsPrivate: null, internalIsPrivate: null }),
    listenerDropsBetween: () => [],
  }
}

function drainOf(broker: ProveOobBroker) {
  const port = bindBrokerOobCustody(broker, 'run-drain', 'http://127.0.0.1:1', OOB_DIRECT_TARGET)
  assert.equal(port.kind, 'bound')
  return port.drainOobEvents
}

describe('(a) OOB drain window + carrier callback re-read', () => {
  it('the host drain window covers the kernel fallback grace', () => {
    assert.ok(PROVE_OOB_DRAIN_MS >= KERNEL_FALLBACK_GRACE_MS)
  })

  it('returns immediately once every drained token has called back (no window wait)', async () => {
    const t0 = Date.now()
    const drain = drainOf(scriptedBroker({ a: 0, b: 0 }, t0))
    const seen = await drain(['a', 'b'], {
      deadlineMs: Date.now() + PROVE_OOB_DRAIN_MS,
      signal: AbortSignal.timeout(PROVE_OOB_DRAIN_MS),
    })
    assert.deepEqual(seen.map(c => c.token).sort(), ['a', 'b'])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'returns-immediately-once-every-drained-token',
      ms: Date.now() - t0,
      budgetMs: 500,
    })
  })

  it('keeps draining for the newest carrier while an older mint already called back', async () => {
    const t0 = Date.now()
    const drain = drainOf(scriptedBroker({ older: 0, newest: 150 }, t0))
    const seen = await drain(['older', 'newest'], {
      deadlineMs: Date.now() + PROVE_OOB_DRAIN_MS,
      signal: AbortSignal.timeout(PROVE_OOB_DRAIN_MS),
    })
    assert.ok(Date.now() - t0 >= 140, 'the drain did not stop at the older mint callback')
    assert.ok(
      seen.some(c => c.token === 'newest'),
      'the newest carrier callback is observed',
    )
  })

  it('a silent token ends the drain at the deadline (bounded), never earlier than its callback', async () => {
    const t0 = Date.now()
    const drain = drainOf(scriptedBroker({ live: 0 }, t0))
    const seen = await drain(['live', 'silent'], {
      deadlineMs: Date.now() + 120,
      signal: AbortSignal.timeout(PROVE_OOB_DRAIN_MS),
    })
    assert.ok(Date.now() - t0 >= 110)
    assert.deepEqual(
      seen.map(c => c.token),
      ['live'],
    )
  })

  describe('kernel-confirmed carrier callback is re-read fresh', () => {
    /** The one run this describe proves; the target's egress preamble binds it (an attested external peer). */
    const FRESH_RUN = 'oob-multi-mint-fresh'
    let broker: CanaryBroker
    let target: Server
    let targetOrigin = ''

    before(async () => {
      broker = new CanaryBroker()
      await broker.startListener({ host: '127.0.0.1', port: 0 })
      target = createServer((req, res) => {
        let raw = ''
        req.on('data', c => (raw += c))
        req.on('end', () => {
          void (async () => {
            const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
            // The inert twin's `.invalid` URL never resolves: the fetch sink fails like any dead host (a served 502 the
            // causal control-twin gate reads as the inert control's failed fetch).
            const fetched = /^https?:\/\//.test(url)
              ? await fetch(url, {
                  headers: targetEgressHeaders(FRESH_RUN),
                  signal: AbortSignal.timeout(2_000),
                }).then(
                  r => r.text(),
                  () => '',
                )
              : ''
            res.writeHead(fetched ? 200 : 502, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ ok: true, preview: fetched }))
          })()
        })
      })
      await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
      targetOrigin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
    })

    after(async () => {
      await new Promise<void>(resolve => target.close(() => resolve()))
      await broker.stopListener()
      broker.closeOob()
    })

    function loopbackSend(factLog: HostFactLog, runId: string): CodingProveHostOptions['send'] {
      let seq = 0
      return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
        const url = new URL(req.url)
        // 1ms before send: the kernel window is strict (callback > probe start) and loopback lands in the same ms.
        const startedAt = Date.now() - 1
        const res = await fetch(url, {
          method: req.method,
          ...(req.headers ? { headers: { ...req.headers } } : {}),
          ...(req.body !== undefined ? { body: req.body } : {}),
          redirect: 'manual',
          signal,
        })
        const body = await res.text()
        const respHeaders = Object.fromEntries(res.headers.entries())
        const exchangeId = `${runId}:x${++seq}`
        const brokerReq = {
          origin: url.origin,
          method: req.method.toUpperCase(),
          pathAndQuery: `${url.pathname}${url.search}`,
          headers: { ...(req.headers ?? {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
        }
        factLog.recordBrokerExchange(
          exchangeId,
          brokerReq as never,
          {
            ...brokerReq,
            status: res.status,
            reqHeaders: brokerReq.headers,
            respHeaders,
            body,
            bodyPreview: body,
            bodyTruncated: false,
            durationMs: Date.now() - startedAt,
          } as never,
          { actorTenant: persona === 'anonymous' ? null : 't-a', startedAt },
        )
        return {
          status: res.status,
          headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
          body,
        }
      }
    }

    it('two live mints + a stale first snapshot still cite the probe carrier callback', async () => {
      const runId = FRESH_RUN
      const port = bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET)
      assert.equal(port.kind, 'bound')
      const drained: string[][] = []
      const stalePort: CodingProveHostOptions['oobCustody'] = {
        ...port,
        // The first (pre-settlement) drain reports nothing: a snapshot taken before the carrier callback landed.
        drainOobEvents: async (tokens, bound) => {
          drained.push([...tokens])
          return drained.length === 1 ? [] : port.drainOobEvents(tokens, bound)
        },
      }
      const factLog = createProveHostFactLog()
      const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId))
      const host = createCodingProveHost({
        runHorizon: { kind: 'unbounded', reason: 'test_round_timeout_only' },
        runId,
        targetOrigin,
        personas: attestedPersonas([...PERSONAS]),
        send: recording.send,
        evidence: recording.evidence,
        runtime: liveHostRuntime,
        kernel: createProveHostKernel(),
        endSession: NO_SESSION_JARS,
        sessionEndingRounds: { kind: 'unavailable', reason: 'test_no_run_broker' },
        redeemedTokens: NO_REDEEMED_TOKEN_BROKER,
        oobCustody: stalePort,
        sourceRepo: { kind: 'unavailable', reason: 'test_no_source_repo' },
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
        getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
        forkRoleWitnesses: { kind: 'unavailable', reason: 'test_no_role_denial_ledger' },
        browserPort: { kind: 'unavailable', reason: 'test_no_rendered_browser' },
        sendWebsocket: { kind: 'unavailable', reason: 'test_no_websocket_transport' },
        originQuiesce: proveHostTestPorts().originQuiesce,
        fsSentinels: proveHostTestPorts().fsSentinels,
        credentialVault: proveHostTestPorts().credentialVault,
        targetLogs: proveHostTestPorts().targetLogs,
        dbSnapshots: proveHostTestPorts().dbSnapshots,
        planeCaptures: proveHostTestPorts().planeCaptures,
        statementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        forkUniverse: proveHostTestPorts().forkUniverse,
      })
      const outcome = await host.runProofScript({
        oracle: 'oob_custody',
        script: `
          const unsent = kovo.mint('oobCanary')
          const live = kovo.mint('oobCanary')
          const inert = kovo.mint('oobCanary', { carrier: 'inert' })
          kovo.bind({ control: await kovo.http('alice', { method: 'POST', url: '/api/preview', json: { url: inert } }) })
          await kovo.diff({ probe: () => kovo.http('alice', { method: 'POST', url: '/api/preview', json: { url: live } }) })
        `,
      })
      assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
      // Every proof round drains once before settlement, re-reads the round tokens after the collector watch closes
      // (`drainOobRound`), reads the probe + control tokens for the causal settle (PGT-E3), then re-reads the
      // kernel-selected carrier token.
      assert.equal(drained.length % 4, 0, JSON.stringify(drained))
      for (let i = 0; i < drained.length; i += 4) {
        assert.equal(
          drained[i]!.length,
          1,
          'only the SENT live token is drained (an unsent mint never calls back)',
        )
        assert.deepEqual(
          drained[i + 1],
          drained[i],
          'the post-watch re-read covers the same round tokens',
        )
        assert.equal(
          drained[i + 2]!.length,
          2,
          'the causal read covers the probe and control tokens',
        )
        assert.equal(
          drained[i + 2]![0],
          drained[i]![0],
          'the causal read leads with the probe token',
        )
        assert.deepEqual(
          drained[i + 3],
          drained[i],
          'the fresh read targets the kernel-selected carrier token',
        )
      }
      const round = (outcome.receipt?.['round2'] ?? outcome.receipt?.['round1']) as Record<
        string,
        unknown
      >
      const ids = round['oobEventIds'] as string[]
      const event = factLog.listOobEvents().find(e => e.id === ids[0])
      assert.ok(
        event && drained.some(tokens => tokens[0] === event.token),
        'the cited event is the carrier callback',
      )
    })
  })
})

const APP = 'https://app.fixture.test'
const FOREIGN = 'https://evil.fixture.test'

const grant = {
  canRead: (origin: string) => origin === APP,
  audit: () => undefined,
  scopePolicy: undefined,
  secrets: [],
} as unknown as Grant

/** A fake page whose main frame is on `parentOrigin` with an (unsandboxed) `about:srcdoc` child frame `srcdoc`. */
function srcdocPage(parentOrigin: string): FakeCdpBrowserPage {
  const fake = new FakeCdpBrowserPage({
    url: `${parentOrigin}/inbox`,
    securityOrigin: parentOrigin,
  })
  fake.addFrame({
    id: 'srcdoc',
    parentId: 'main',
    url: 'about:srcdoc',
    securityOrigin: parentOrigin,
  })
  return fake
}

describe('(b) kovo.browser caller-minted attestation nonce + #fragment', () => {
  const NONCE = 'script-minted-nonce-0123456789abcdef'

  function harness() {
    const seen: BrowserVisitRequest[] = []
    const port = createBrowserPort({
      openBrowser: async () => ({
        browser: {
          openLivePage: unexpectedHandleLivePage,
          visitPage: async (req: BrowserVisitRequest) => {
            seen.push(req)
            // The planted payload runs in an `about:srcdoc` frame and presents the script's nonce.
            const attestor = createHostExecutionAttestor({
              now: Date.now,
              nonce: req.attestationNonce,
              expectedOrigin: APP,
              priorNonces: NO_PRIOR_NONCES,
            })
            const fake = srcdocPage(APP)
            await attestor.attachToPage(fake.page())
            await callLongBinding(fake, 'srcdoc', NONCE, 'dom_xss:srcdoc')
            return {
              ...QUIESCED_VISIT_OUTCOME,
              status: 200,
              finalUrl: `${APP}/`,
              title: 't',
              domSnippet: 'd',
              xhrRequests: [],
              consoleMessages: [],
              attestation: attestor.snapshot(),
            } as unknown as BrowserVisitResult
          },
        },
        close: async () => undefined,
      }),
    })
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
    const counters: string[] = []
    const api = createProveBrowserApi({
      browserPort: runtime,
      emitCounter: name => counters.push(name),
      onCapturedExchange: () => undefined,
      allowedOrigins: [APP],
      personas: ['owner'],
      custody: testBrowserCustody(),
    })
    return { seen, runtime, api, counters }
  }

  it('the script-minted nonce reaches the attestor and the srcdoc payload attests the visit', async () => {
    const { seen, api, counters } = harness()
    const r = await api.visit('owner', '/notes/7?tab=raw#preview', { attestationNonce: NONCE })
    assert.equal(seen[0]?.attestationNonce, NONCE)
    assert.equal(
      seen[0]?.pathAndQuery,
      '/notes/7?tab=raw#preview',
      'the #fragment rides the navigation',
    )
    assert.equal(r.c8Attested, true)
    assert.ok(counters.includes('coding_prove.browser.c8_attested'))
  })

  it('plain attest mints a fresh host nonce a planted payload cannot know (never attests)', async () => {
    const { seen, api } = harness()
    const r = await api.visit('owner', '/', { attest: true })
    assert.match(seen[0]?.attestationNonce ?? '', /^kovo_att_[0-9a-f]{32}$/)
    assert.equal(r.c8Attested, false)
    const plain = await api.visit('owner', '/')
    assert.equal(seen[1]?.attestationNonce, undefined)
    assert.equal(plain.c8Attested, false)
  })

  it('a weak caller nonce fails fast at both the sandbox bridge and the grant binder', async () => {
    const { seen, api, runtime } = harness()
    await assert.rejects(api.visit('owner', '/', { attestationNonce: 'short' }), /attestationNonce/)
    await assert.rejects(
      api.visit('owner', '/', { attestationNonce: ` ${NONCE}` }),
      /attestationNonce/,
    )
    await assert.rejects(
      runtime.visitPage('owner', `${APP}/`, {
        requestGuard: UNGUARDED_REQUESTS,
        attestationNonce: 'short',
      }),
      TypeError,
    )
    assert.equal(seen.length, 0, 'no browser lease opened for a misused nonce')
  })
})

describe('(c) C-8 binding frame origin for non-HTTP frames (callback-time frameId ancestry)', () => {
  /** Attach to a fake page (`main` on `mainUrl` + child `frames`) and call the binding from `frameId`. */
  async function attest(frameId: string, frames: FakeFrameSpec[], mainUrl = `${APP}/inbox`) {
    const fake = new FakeCdpBrowserPage({
      url: mainUrl,
      securityOrigin: URL.parse(mainUrl)?.origin ?? '://',
    })
    for (const f of frames) fake.addFrame(f)
    const attestor = createHostExecutionAttestor({
      now: Date.now,
      expectedOrigin: APP,
      priorNonces: NO_PRIOR_NONCES,
    })
    await attestor.attachToPage(fake.page())
    await callLongBinding(fake, frameId, attestor.nonce, 'dom_xss:frame')
    return attestor.snapshot()
  }
  const frame = (
    id: string,
    url: string,
    parentId = 'main',
    securityOrigin = APP,
  ): FakeFrameSpec => ({
    id,
    parentId,
    url,
    securityOrigin,
  })

  it('about:srcdoc inherits the parent frame origin', async () => {
    const snap = await attest('doc', [frame('doc', 'about:srcdoc')])
    assert.equal(snap.verified, true)
    assert.equal(snap.frameOrigin, APP)
  })

  it('nested about:srcdoc walks up to the nearest http(s) ancestor', async () => {
    const snap = await attest('leaf', [
      frame('mid', 'about:srcdoc'),
      frame('leaf', 'about:srcdoc', 'mid'),
    ])
    assert.equal(snap.verified, true)
    assert.equal(snap.frameOrigin, APP)
  })

  it('an about:blank child frame inherits the main frame origin', async () => {
    const snap = await attest('blank', [frame('blank', 'about:blank')], `${APP}/dash`)
    assert.equal(snap.verified, true)
    assert.equal(snap.frameOrigin, APP)
  })

  it('blob: frames attest the creator origin embedded in the blob URL', async () => {
    const snap = await attest('b', [frame('b', `blob:${APP}/5b1c2d3e-0000-4000-8000-000000000000`)])
    assert.equal(snap.verified, true)
    assert.equal(snap.frameOrigin, APP)
  })

  it('a srcdoc frame under a foreign parent fails closed (origin mismatch)', async () => {
    const snap = await attest(
      'doc',
      [frame('doc', 'about:srcdoc', 'main', FOREIGN)],
      `${FOREIGN}/inbox`,
    )
    assert.equal(snap.verified, false)
    assert.equal(snap.rejectedAttempts, 1)
  })

  it('opaque data: and blob:null frames never attest the parent page origin (0 FP)', async () => {
    for (const url of [
      'data:text/html,<p>x</p>',
      'blob:null/5b1c2d3e-0000-4000-8000-000000000000',
    ]) {
      const snap = await attest('x', [frame('x', url)])
      assert.equal(snap.verified, false, url)
      assert.equal(snap.frameOrigin, null, url)
    }
  })

  it('an about: main frame with no http(s) ancestor fails closed', async () => {
    const snap = await attest('main', [], 'about:blank')
    assert.equal(snap.verified, false)
    assert.equal(snap.rejectedAttempts, 1)
  })
})
