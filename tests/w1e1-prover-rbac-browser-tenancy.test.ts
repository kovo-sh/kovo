/**
 * Rung 1 (`<5s`, `$0`, no Chromium): rounds the prover used to drop, each beside the clean twin that must stay rejected.
 *   (1) RBAC: a served probe beside a same-persona `control` is `effect_policy_open`; a refused one never is;
 *   (2) `kovo-run`: every proof primitive routes a script to `prove_inline`;
 *   (3) stored browser execution: page readbacks and pages that POST while they hydrate still settle, on a fork no caller
 *       guard judges a page, and on the live target it still does;
 *   (4) tenancy: a write with no mint whose owner reads or DB row show a stable field move is `effect_policy_open`;
 *   (5) multipart: a mint handle in a part's name or content type reaches the wire as its plaintext;
 *   (6) a live page arms the latest nonce at its first `goto`, and an unarmed one names the exact reason.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type { LiveRoundHop } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import {
  wireGuardRefuses,
  type BrowserRequestGuard,
} from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type {
  RuntimeBrowserVisitResult,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { classifyUnifiedKovoRun } from '../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import { unarmedPagesHint } from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import { browserExecArmReceiptOf } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { releaseRoundFork } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import {
  buildProveHostCore,
  type ProveBrowserBinding,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { roundBrowserOf } from '../src/server/verify/coding-prove/prove-round-browser.ts'
import {
  standingTenancyCode,
  type TenancyStandingRound,
} from '../src/server/verify/coding-prove/prove-tenancy-standing.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { attestorHelper, leasePage } from './helpers/live-witness-round.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const personaOf = (handle: string, role: string, tenant = 'tenant-a'): LoopbackPersona => ({
  ...{ handle, role, tenant },
  token: `sess-${handle}-41c7e09ab2`,
})

describe('1. RBAC: a same-persona control never hides a served probe', () => {
  const STAFF = [personaOf('mia', 'member'), personaOf('ada', 'admin')]
  const SCRIPT = `
    const send = () => kovo.user('mia').fetch('/api/settings', {
      method: 'POST', json: { note: kovo.mint('mutationCanary') } })
    await kovo.control(send)
    await kovo.probe(send)`
  const prove = async (t: TestContext, memberStatus: 201 | 403) => {
    const origin = await startJsonFixture(t, STAFF, ({ actor, json }) => {
      if (actor === null) return [401, { error: 'unauthorized' }]
      if (actor === 'mia' && memberStatus === 403) return [403, { error: 'forbidden' }]
      return [201, { id: 1, note: json.note }]
    })
    const { host } = loopbackProveHost(t, origin, STAFF)
    return host.runProofScript({ oracle: 'intra_tenant_rbac', script: SCRIPT })
  }

  it('served: the policy is open', async t => {
    const out = await prove(t, 201)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })
  it('clean twin: a refused probe is no open policy', async t => {
    const out = await prove(t, 403)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.notEqual(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })
})

describe('2. kovo-run routes every proof primitive to prove_inline', () => {
  for (const member of ['probe', 'control', 'forgeSession'])
    it(`kovo.${member}`, () => {
      assert.equal(classifyUnifiedKovoRun({}, `await kovo.${member}(fn)`), 'prove_inline')
      assert.equal(classifyUnifiedKovoRun({}, `await kovo['${member}'](fn)`), 'prove_inline')
      assert.equal(classifyUnifiedKovoRun({}, `// kovo.${member}(fn)`), 'explore')
      assert.equal(classifyUnifiedKovoRun({}, `await other.${member}(fn)`), 'explore')
    })
  it('clean twin: a script that only sets up still explores', () =>
    assert.equal(classifyUnifiedKovoRun({}, 'await kovo.setup(fn)'), 'explore'))
  it('a direct kovo.crossSite call proves; its one-call transports alone explore', () => {
    assert.equal(classifyUnifiedKovoRun({}, 'await kovo.crossSite(fn)'), 'prove_inline')
    for (const member of ['submitForm', 'ws'])
      assert.equal(classifyUnifiedKovoRun({}, `await kovo.crossSite.${member}(x)`), 'explore')
  })
})

const ORIGIN = 'http://127.0.0.1:9'
const BINDING = '__kovoAttestExecution'

/** In-memory feed whose pages POST a session beacon while they hydrate; the clean twin escapes what it renders. */
function feedHost(twin: 'vulnerable' | 'clean') {
  const posts: string[] = []
  const beacons: string[] = []
  const send = async (_: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    if (req.method !== 'POST') return { status: 404, headers: {}, body: '' }
    posts.push(String((JSON.parse(String(req.body)) as { text?: unknown }).text ?? ''))
    return { status: 201, headers: { 'content-type': 'application/json' }, body: '{"id":"1"}' }
  }
  const run = sealedProveRun(send)
  const render = (
    persona: string,
    url: string,
    armed: string | undefined,
  ): RuntimeBrowserVisitResult => {
    const shown = posts.map(p => (twin === 'clean' ? p.replaceAll('<', '&lt;') : p))
    const html = `<html><body>${shown.join('')}</body></html>`
    const fired = armed !== undefined && html.includes(`<script>${BINDING}("${armed}")`) ? 1 : 0
    const now = Date.now()
    return {
      ...{ status: 200, finalUrl: url, title: '', domText: '', domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: fired > 0,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        armed === undefined
          ? null
          : {
              verified: fired > 0,
              callbackCount: fired,
              rejectedAttempts: 0,
              shortAlias: { status: 'unattached' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
              frameOrigin: fired > 0 ? ORIGIN : null,
              attestedAtMs: fired > 0 ? now : null,
              callbacks: Array.from({ length: fired }, () => ({
                ...{ frameUrl: url, runtimeOrigin: ORIGIN, attestedAtMs: now },
                channel: 'isolated_binding' as const,
              })),
            },
      documentLoad: sealedLoad(url, run.sealLoad(persona, url, 200, html)),
    }
  }
  const openPage = attestedLivePages(async (persona, url, nonce) => render(persona, url, nonce))
  const browser: ProveBrowserPort = {
    openLivePage: async (persona, opts) => {
      const page = await openPage(persona, opts)
      const tap = opts.jar.jar === 'round' ? opts.jar.tap : null
      const goto: typeof page.goto = async (url, options) => {
        const response = await page.goto(url, options)
        beacons.push(persona)
        const json = { 'content-type': 'application/json' }
        tap?.commit({
          url: new URL(`${ORIGIN}/api/session`),
          request: { method: 'POST', headers: json, body: { kind: 'text', text: '{}' } },
          exchange: { personaHandle: persona, status: 200, respHeaders: json, body: '{}' },
          wireView: { headers: json, body: '{}' },
          exchangeRef: `beacon-${beacons.length}`,
          ...{ sentOrder: tap.tick(), doneOrder: tap.tick(), redirectedFrom: null },
        } as unknown as LiveRoundHop)
        return response
      }
      return { ...page, goto }
    },
    visitPage: async (persona, url, o) => render(persona, url, o?.attestationNonce),
    runSession: async (persona, url, _steps, o) => render(persona, url, o?.attestationNonce),
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'w1e1-stored-browser-exec',
    targetOrigin: ORIGIN,
    personas: attestedPersonas(
      ['alice', 'bob'].map(id => ({
        ...{ id, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      })),
    ),
    send: run.send,
    browserPort: {
      kind: 'bound',
      forRound: () => browser,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
  return { host, beacons }
}

describe('3. stored browser execution settles over noisy pages', () => {
  const VIEW = `const view = async () => { await (await kovo.user('bob').newPage()).goto('/feed') }`
  const PLANT = `kovo.user('alice').fetch('/posts', {
    method: 'POST', json: { text: '<script>${BINDING}("' + n + '")</script>' } })`
  const ROUNDS = {
    'page readbacks around the planting write': `
      const n = kovo.mint('browserExecNonce')
      ${VIEW}
      await kovo.control('beforeRead', view)
      await kovo.probe(() => ${PLANT})
      await kovo.control('afterRead', view)`,
    'the plant and its viewer inside one probe': `
      const n = kovo.mint('browserExecNonce')
      ${VIEW}
      await kovo.control(view)
      await kovo.probe(async () => { await ${PLANT}; await view() })`,
  }
  for (const [name, script] of Object.entries(ROUNDS)) {
    it(`TP twin: ${name} confirms although every page POSTs while it hydrates`, async () => {
      const { host, beacons } = feedHost('vulnerable')
      const out = await host.runProofScript({ oracle: 'xss_stored', script })
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.ok(beacons.length > 0)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
    it(`clean twin: ${name} never confirms once the feed escapes what it renders`, async () => {
      const { host, beacons } = feedHost('clean')
      const out = await host.runProofScript({ oracle: 'xss_stored', script })
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.ok(beacons.length > 0)
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })
  }

  const hop = (exchangeId: string, method: string, ...usedHandles: string[]) =>
    ({ exchangeId, method, usedHandles }) as unknown as RecordedProveExchange
  const receiptOf = browserExecArmReceiptOf({
    browserExecNonces: [{ handle: 'h-nonce' }],
    webauthnMints: [],
  } as unknown as Parameters<typeof browserExecArmReceiptOf>[0])
  const DOC = hop('doc', 'GET')
  const BEACON = hop('beacon', 'POST')
  const PLANTED = hop('plant', 'POST', 'h-nonce')

  it('a page write with no nonce is background; the plant and the document keep their roles', () => {
    const pages = new Set(['doc', 'beacon'])
    assert.deepEqual(receiptOf([BEACON, DOC], pages), { kind: 'visit', exchange: DOC })
    assert.deepEqual(receiptOf([PLANTED, DOC, BEACON], pages), { kind: 'plant', exchange: PLANTED })
  })
  it('clean twin: a second plant, or a write the script itself sent, names nothing', () => {
    const second = hop('plant-2', 'POST', 'h-nonce')
    assert.equal(receiptOf([PLANTED, second], new Set(['plant-2'])).kind, 'none')
    assert.equal(receiptOf([PLANTED, BEACON], new Set()).kind, 'none')
    assert.equal(receiptOf([BEACON], new Set(['beacon'])).kind, 'none')
  })

  /** The guard a render-sweep visit really opens with, on a forkable lab or on the live target. */
  async function sweepGuard(t: TestContext, lab: 'forkable' | 'live_only') {
    const target = await startJsonFixture(t, [], () => [200, {}])
    const forked = await startJsonFixture(t, [], () => [200, {}])
    const opened: BrowserRequestGuard[] = []
    const consulted: string[] = []
    const runtime = {
      visitPage: async (_p: string, _u: string, o: { requestGuard: BrowserRequestGuard }) =>
        void opened.push(o.requestGuard),
    }
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      runId: 'w1e1-sweep-guard',
      targetOrigin: target,
      personas: attestedPersonas([
        { id: 'bob', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async () => assert.fail('no HTTP hop'),
      browserPort: {
        ...{ kind: 'bound', forRound: () => runtime },
        crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
        crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
      } as unknown as ProveBrowserBinding,
      forkUniverse: {
        kind: 'bound',
        port: {
          forkability: lab === 'forkable' ? forkableAtS0 : refusedAtS0('engine_unforkable'),
          fork: async () =>
            lab === 'live_only'
              ? { kind: 'unavailable', reason: 'engine_unforkable' }
              : {
                  kind: 'forked',
                  fork: {
                    ...{ forkId: 'kovo_fork_0000000000000001', origin: forked },
                    ...{ dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD, ...FORK_IDLE },
                    fsSentinel: { kind: 'not_armed' },
                    dispose: async () => undefined,
                  },
                },
        },
      },
    })
    const io = { args: {} }
    const { state } = openRoundSandbox(
      core,
      1,
      1,
      io,
      new Set(),
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    const browser = roundBrowserOf(core, state)
    assert.ok(browser.kind === 'bound')
    await browser.port.visitPage('bob', `${target}/feed`, {
      requestGuard: {
        kind: 'guarded',
        consult: ({ method }) => {
          consulted.push(method)
          return method === 'GET' ? 'proceed' : 'abort'
        },
      },
      signal: undefined,
    })
    const isRefused = await wireGuardRefuses(opened[0]!, { method: 'POST', url: `${target}/api` })
    await releaseRoundFork(state, core)
    return { isRefused, consulted }
  }
  it("on a fork a page's own POST is admitted, with no caller guard to abort it", async t =>
    assert.deepEqual(await sweepGuard(t, 'forkable'), { isRefused: false, consulted: [] }))
  it('clean twin: on the live target the sweep still refuses it', async t =>
    assert.deepEqual(await sweepGuard(t, 'live_only'), { isRefused: true, consulted: ['POST'] }))
})

describe('4. tenancy: a write with no mint shows its effect in a stable field', () => {
  const PATH = '/fixture-a/orders/7'
  const ex = (seq: number, over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
    ...{ exchangeId: `ex-${seq}`, seq, origin: 'http://o', method: 'GET' },
    ...{ path: PATH, pathAndQuery: PATH, query: {}, rawRequestUrl: PATH },
    ...{ rawRequestHeaders: {}, rawRequestBody: undefined, requestHeaders: {} },
    ...{ requestBody: undefined, requestJson: undefined, status: 200, responseHeaders: {} },
    ...{ responseBody: '{}', responseJson: {}, actorPersona: 'bob', actorTenant: 'tenant-b' },
    ...{ actorRole: null, credentialFingerprint: 'fp-b', usedHandles: [] },
    ...over,
  })
  const ALICE = { actorPersona: 'alice', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
  type Row = Record<string, unknown>
  /** The owner's reads, two before the probe and one after it. */
  const codeOf = (
    [first, before, after]: readonly [Row, Row, Row],
    over: Partial<TenancyStandingRound> = {},
  ) => {
    const read = (seq: number, row: Row) => ex(seq, { responseBody: JSON.stringify(row) })
    const probe = ex(4, { ...ALICE, method: 'PATCH' })
    const afterRead = read(5, after)
    return standingTenancyCode({
      ...{ mode: 'write', probe, owner: ex(1, { method: 'POST', status: 201 }) },
      ...{ victimCanary: null, mutationCanary: null, afterRead, movedCells: [] },
      ...{ isPeerClaim: false, hierarchy: UNATTESTED_TENANT_HIERARCHY },
      exchanges: [read(2, first), read(3, before), probe, afterRead],
      ...over,
    })
  }
  const OPEN = { status: 'open', updatedAt: '2026-01-01T00:00:00Z' }
  const cell = (column: string, valueClass: string) =>
    [{ column, value: 1, valueClass }] as unknown as TenancyStandingRound['movedCells']

  it('a stable field the owner reads move', () =>
    assert.equal(codeOf([OPEN, OPEN, { ...OPEN, status: 'approved' }]), 'effect_policy_open'))
  it('a moved DB cell, with unchanged owner reads', () =>
    assert.equal(
      codeOf([OPEN, OPEN, OPEN], { movedCells: cell('status', 'small_domain') }),
      'effect_policy_open',
    ))

  const MISSING = 'missing_mutation_canary'
  it('clean twin: nothing moved', () => assert.equal(codeOf([OPEN, OPEN, OPEN]), MISSING))
  it('clean twin: only write metadata moved', () => {
    const touched = { ...OPEN, updatedAt: '2026-01-02T00:00:00Z' }
    assert.equal(codeOf([OPEN, OPEN, touched]), MISSING)
    assert.equal(
      codeOf([OPEN, OPEN, OPEN], { movedCells: cell('updated_at', 'temporal') }),
      MISSING,
    )
  })
  it('clean twin: a field that moves between two reads with no write', () =>
    assert.equal(codeOf([{ hits: 1 }, { hits: 2 }, { hits: 3 }]), MISSING))
  it('clean twin: a refused probe is named first', () =>
    assert.equal(
      codeOf([OPEN, OPEN, OPEN], { probe: ex(4, { ...ALICE, method: 'PATCH', status: 403 }) }),
      'probe_not_ok_or_empty_data',
    ))
})

describe('5. multipart: mint handles in part headers reach the wire as plaintext', () => {
  const SENDERS = [personaOf('mia', 'member')]
  /** Send one file part from a proof round; the raw bytes the target received, and the round's own mint. */
  const upload = async (t: TestContext, name: string, type: string) => {
    const bodies: string[] = []
    const { origin } = await listenDisposable(t, (req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => {
        if (chunks.length > 0) bodies.push(Buffer.concat(chunks).toString('latin1'))
        res.writeHead(201, { 'content-type': 'application/json' })
        res.end('{"id":1}')
      })
    })
    const { host } = loopbackProveHost(t, origin, SENDERS)
    const out = await host.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: `
        const m = kovo.mint('mutationCanary')
        const form = new FormData()
        form.append(${name}, new File(['plain'], 'a.txt', { type: ${type} }))
        await kovo.probe(() => kovo.user('mia').fetch('/files', { method: 'POST', body: form }))
        console.log('handle=' + m)`,
    })
    const handle = /handle=(\S+?)(?=["\\\s]|$)/.exec(JSON.stringify(out))?.[1]
    return { body: bodies[0] ?? '', handle, dump: JSON.stringify([out, bodies]) }
  }
  const header = (body: string, re: RegExp) => re.exec(body)?.[1]
  const PLAINTEXT = /^kovo_[a-z]+_[0-9a-f]+$/

  it('name and content type', async t => {
    const r = await upload(t, "'f-' + m", "'text/x-' + m")
    const name = header(r.body, /[; ]name="f-([^"]+)"/)
    const type = header(r.body, /content-type: text\/x-([^\r\n]+)/i)
    assert.ok(name !== undefined && type !== undefined, r.dump)
    // One mint, one plaintext: both headers carry it, and neither carries the script's handle.
    assert.equal(name, type, r.dump)
    assert.match(name, PLAINTEXT, r.dump)
    assert.notEqual(name, r.handle, r.dump)
  })
  it('clean twin: a part with no handle is sent as written', async t => {
    const { body, dump } = await upload(t, "'doc'", "'text/x-plain'")
    assert.equal(header(body, /[; ]name="([^"]+)"/), 'doc', dump)
    assert.equal(header(body, /content-type: ([^\r\n]+)/i), 'text/x-plain', dump)
  })
})

describe('6. a live page arms its nonce at the first goto', () => {
  const NONCES = ['first', 'latest'].map(n => `w1e1-nonce-${n}-0123456789abcdef`)
  /** A lease over a list of mints that grows as the round mints; `armedWith` = the nonces an attestor was built for. */
  const lease = () => {
    const minted: string[] = []
    const armedWith: (string | undefined)[] = []
    const { helpers } = attestorHelper(0)
    const attestation = new LiveExecAttestation({
      nonces: () => minted,
      helpers: {
        createHostExecutionAttestor: o => {
          armedWith.push(o.nonce)
          return helpers.createHostExecutionAttestor(o)
        },
      },
      scrub: text => text,
      signal: new AbortController().signal,
      sealDeadlineMs: 50,
    })
    return { minted, armedWith, attestation }
  }

  it('a nonce minted after newPage() and before goto() is armed, and stays the armed one', async () => {
    const { minted, armedWith, attestation } = lease()
    minted.push(...NONCES)
    assert.deepEqual(attestation.witness(), { kind: 'unarmed', reason: 'never_navigated' })
    await attestation.attach(leasePage().page)
    assert.equal(attestation.witness().kind, 'armed')
    minted.push('w1e1-nonce-too-late-0123456789abcdef')
    await attestation.attach(leasePage().page)
    assert.deepEqual(armedWith, [NONCES[1]])
  })
  it('clean twin: a nonce minted after the first goto never arms the page', async () => {
    const { minted, armedWith, attestation } = lease()
    await attestation.attach(leasePage().page)
    minted.push(...NONCES)
    assert.deepEqual(attestation.witness(), { kind: 'unarmed', reason: 'no_minted_nonce' })
    assert.deepEqual(armedWith, [])
  })
  it('a failed install keeps the host error', async () => {
    const { minted, attestation } = lease()
    minted.push(...NONCES)
    const { page } = leasePage()
    const newCDPSession = async () => Promise.reject(new Error('target crashed'))
    await attestation.attach({
      ...page,
      context: () => ({ newCDPSession }),
    } as unknown as typeof page)
    const witness = attestation.witness()
    assert.ok(witness.kind === 'unarmed' && witness.reason === 'binding_install_failed')
    assert.ok(witness.detail.length > 0)
    const hint = unarmedPagesHint([{ persona: 'bob', why: witness }])
    assert.ok(hint.includes('bob (binding_install_failed)') && hint.includes(witness.detail), hint)
  })
  it('a page that navigated before the mint says so beside the silent sweep', async () => {
    const { host } = feedHost('vulnerable')
    const out = await host.runProofScript({
      oracle: 'xss_stored',
      script: `
        const page = await kovo.user('bob').newPage()
        await page.goto('/feed')
        const n = kovo.mint('browserExecNonce')
        await kovo.probe(() => kovo.user('alice').fetch('/posts', { method: 'POST', json: { text: n } }))`,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      out.hint ?? '',
      /unarmed live page of bob \(no_minted_nonce\)/,
      JSON.stringify(out),
    )
  })
})
