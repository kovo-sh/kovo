/**
 * Live Playwright browser-execution witness (`scoped-browser-live-attest.ts` -> `prove-browser-exec-live-witness.ts`
 * -> `settleBrowserExecRoundWithRenderSweep` -> the untouched `browser_exec` kernel).
 *
 * Hermetic (<1s): a `user.newPage()` lease bound at its first `goto` supplies the round's probe when the script
 * recorded no manual `kovo.browser` probe.
 *   - genuine cross-principal stored execution (writer alice plants, viewer bob's clean page executes, host pre-write
 *     twin silent) CONFIRMS;
 *   - same-principal execution (the writer's own page) is REJECTED by the kernel's stored separation;
 *   - script-surface self-taint (`page.route`, a nonce-carrying URL fragment, a nonce typed via `dialog.accept`) is
 *     REJECTED before the kernel (`browser_exec_live_witness_self_tainted`);
 *   - a custody no lease armed reads `unarmed` (no witness, the round settles as before).
 * Real Chromium (skipped without a Playwright Chromium): the lease auto-arms the host C-8 binding with no script
 * option, a stored inline payload attests on a clean URL, a fragment-delivered DOM payload and a `page.route` lease are
 * tainted, the live surface exposes no `addInitScript`, and a lease opened before any mint stays unarmed.
 */
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { attestorHelper, FEED, liveRound, type CredentialOf } from './helpers/live-witness-round.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { crossSiteActionCustody } from '../src/server/verify/coding-prove/prove-playwright-page.ts'
import type { LiveNavCustody } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'

describe('live witness -> browser_exec settlement (hermetic, untouched kernel)', () => {
  test('genuine cross-principal stored execution on a clean live page confirms', async () => {
    const { out, visits } = await liveRound('bob', 1)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(
      visits,
      [FEED],
      'only the pre-write twin was rendered: the live lease is the probe',
    )
    assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:live:1', 'r1:1:sweep:control'])
    assert.deepEqual(out.receipt?.['exchangeIds'], ['ex-3'])
  })

  test('a third persona viewer pairs with its OWN pre-write twin and confirms; a twin fired pre-write rejects', async () => {
    const personas = ['alice', 'bob', 'carol']
    const { out, visits } = await liveRound('carol', 1, undefined, { personas })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(visits, [FEED, FEED], 'one pre-write twin per distinct viewer (bob, carol)')
    const fired = await liveRound('carol', 1, undefined, { personas, twin: 'fired' })
    assert.equal(fired.out.confirmed, false)
  })

  test("same-principal execution (the writer's own live page) never confirms", async () => {
    const { out } = await liveRound('alice', 1)
    assert.equal(out.confirmed, false)
    // The writer's own render has no distinct-viewer pre-write twin, so the round fails closed before the kernel
    // (with a twin, the kernel's `frame_is_writer_self_render` rejects it: the stored-separation settlement test).
    assert.equal(
      out.reasonCode,
      'browser_exec_clean_twin_missing',
      'the writer persona rendered its own stored content',
    )
  })

  test('a second label riding the writer credential is the same principal: never chosen as distinct', async () => {
    // `bob` is a different persona label, but the host attests it rides alice's own credential.
    const shared: CredentialOf = p => (p === 'bob' ? 'fp-alice' : `fp-${p}`)
    const { out, visits } = await liveRound('bob', 1, () => undefined, { credentialOf: shared })
    assert.equal(out.confirmed, false, 'one credential behind two labels never confirms')
    assert.equal(
      out.reasonCode,
      'browser_exec_clean_twin_missing',
      'the shared credential reuses the writer browser context: no distinct viewer twin',
    )
    assert.deepEqual(visits, [], 'no distinct principal_b: the host renders no pre-write twin')
    const fresh = await liveRound('bob', 1)
    assert.equal(fresh.out.confirmed, true, 'the same round with distinct credentials confirms')
  })

  test('an alias lease of the writer credential is skipped: the distinct-principal lease is judged', async () => {
    // `alias` is a second label on alice's credential and opens its page FIRST; `bob` is a genuine second principal.
    const aliased: CredentialOf = p => (p === 'alias' ? 'fp-alice' : `fp-${p}`)
    const { out, visits } = await liveRound(['alias', 'bob'], 1, () => undefined, {
      credentialOf: aliased,
      personas: ['alice', 'alias', 'bob'],
    })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(
      visits,
      [FEED],
      "principal_b is bob (never the writer's alias): one pre-write twin",
    )
    assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:live:2', 'r1:1:sweep:control'])
  })

  test("a writer's wire credential shared by the viewer is the same principal (sweep refuses principal_b)", async () => {
    // alice's planting write rode `fp-alice` on the wire; bob's host identity is that same credential.
    const shared: CredentialOf = p => (p === 'bob' ? 'fp-alice' : null)
    const { out, visits } = await liveRound('bob', 0, () => undefined, { credentialOf: shared })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_missing_probe_navigation')
    assert.deepEqual(visits, [], 'no distinct principal_b: neither twin nor sweep render')
  })

  test('clean twin: unattested distinct labels are never distinct principals (fail closed)', async () => {
    // Neither alice (no host identity, no wire fingerprint on her write) nor bob carries an attested credential.
    const none: CredentialOf = () => null
    const neither = await liveRound('bob', 1, () => undefined, {
      credentialOf: none,
      writerWire: null,
    })
    assert.equal(
      neither.out.confirmed,
      false,
      'two labels with no attested credential never confirm',
    )
    assert.equal(neither.out.reasonCode, 'browser_exec_clean_twin_missing')
    assert.deepEqual(
      neither.visits,
      [],
      'no attested principal_b: the host renders no pre-write twin',
    )
    // Only the writer is attested (on the wire); the viewer label rides an unknown credential.
    const oneSided = await liveRound('bob', 1, () => undefined, { credentialOf: none })
    assert.equal(
      oneSided.out.confirmed,
      false,
      'an unattested viewer is never a distinct principal',
    )
    assert.equal(oneSided.out.reasonCode, 'browser_exec_clean_twin_missing')
    assert.deepEqual(oneSided.visits, [])
    // Twin: the same round with both sides attested on distinct credentials confirms.
    const attested = await liveRound('bob', 1)
    assert.equal(attested.out.confirmed, true, attested.out.hint ?? attested.out.reasonCode)
  })

  test('live twin-fired vs missing-twin: neither confirms; the silent twin does', async () => {
    const fired = await liveRound('bob', 1, () => undefined, { twin: 'fired' })
    assert.equal(
      fired.out.confirmed,
      false,
      'a twin that executed BEFORE the write is no clean control',
    )
    const missing = await liveRound('bob', 1, () => undefined, { twin: 'missing' })
    assert.equal(
      missing.out.confirmed,
      false,
      'no host pre-write twin: the kernel rejects fail-closed',
    )
    assert.deepEqual(
      missing.visits,
      [],
      'no twin captured, and the live lease (not a sweep) is the probe',
    )
    const silent = await liveRound('bob', 1, () => undefined, { twin: 'silent' })
    assert.equal(silent.out.confirmed, true, silent.out.hint ?? silent.out.reasonCode)
    assert.equal(fired.out.reasonCode, 'clean_twin_fired')
    assert.equal(missing.out.reasonCode, 'browser_exec_clean_twin_missing')
  })

  test('nonce-carrying fill / setInputFiles / route.continue values taint the lease', async () => {
    for (const [what, label] of [
      ['fill', 'fill'],
      ['setInputFiles', 'setInputFiles'],
      ['route.continue header', 'route.continue header'],
    ] as const) {
      const { out } = await liveRound('bob', 1, (lease, nonce) => {
        if (what === 'setInputFiles')
          lease.noteFiles([
            { name: 'a.html', mimeType: 'text/html', content: `<b>${nonce}</b>`, encoding: 'utf8' },
          ])
        else lease.noteValue(`x${nonce}x`, what)
      })
      assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted', what)
      assert.match(out.hint ?? '', new RegExp(`nonce typed via ${label.replace('.', '\\.')}`))
    }
  })

  test('page.route on the executing lease taints it: rejected before the kernel', async () => {
    const { out } = await liveRound('bob', 1, lease => lease.noteRoute())
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted')
    assert.match(out.hint ?? '', /page\.route handler/)
  })

  test('a nonce-carrying URL fragment taints the lease: rejected', async () => {
    const { out } = await liveRound('bob', 1, (lease, nonce) => {
      lease.noteUrl(new URL(`${FEED}#<img src=x onerror=x('${nonce}')>`))
    })
    assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted')
    assert.match(out.hint ?? '', /nonce in URL fragment/)
  })

  test('a nonce typed into the page (dialog.accept / fill) taints the lease: rejected', async () => {
    const { out } = await liveRound('bob', 1, async (lease, nonce) => {
      const accepted: string[] = []
      const dialog = lease.dialogOf({
        type: () => 'prompt',
        message: () => '',
        defaultValue: () => '',
        accept: async text => void accepted.push(text ?? ''),
        dismiss: async () => undefined,
      })
      await dialog.accept(nonce)
      assert.deepEqual(accepted, [nonce], 'the real dialog still receives the value')
      lease.noteValue('unrelated text', 'fill')
    })
    assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted')
    assert.match(out.hint ?? '', /nonce typed via dialog\.accept/)
    assert.doesNotMatch(out.hint ?? '', /via fill/, 'a nonce-free typed value is no taint')
  })

  test('a silent live lease supplies no probe (the round keeps its sweep path)', async () => {
    const { out, visits } = await liveRound('bob', 0)
    assert.equal(out.confirmed, false)
    assert.equal(
      out.reasonCode,
      'binding_not_invoked',
      'the swept (paired, silent) render is judged instead',
    )
    assert.equal(visits.length, 2, 'pre-write twin + the post-write sweep render')
  })

  test('a custody no lease armed reads unarmed', () => {
    assert.deepEqual(crossSiteActionCustody().execWitness(), {
      kind: 'unarmed',
      reason: 'no_live_lease',
    })
    const lease = new LiveExecAttestation({
      nonces: () => [],
      helpers: attestorHelper(1).helpers,
      scrub: t => t,
      signal: new AbortController().signal,
      sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
    })
    assert.deepEqual(lease.witness(), { kind: 'unarmed', reason: 'no_minted_nonce' })
  })
})

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const NONCE = 'liveWitnessNonce0123456789abcdefABCDEF'
const page = (body: string): string =>
  `<!doctype html><html><head><title>w</title></head><body>${body}</body></html>`

function app(req: IncomingMessage, res: ServerResponse): void {
  req.resume()
  const url = new URL(req.url ?? '/', 'http://app.local')
  const send = (body: string): void =>
    void res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' }).end(body)
  // A stored payload as the target would serve it to any viewer (no URL input).
  if (url.pathname === '/feed')
    return send(page(`<script>__kovoAttestExecution("${NONCE}")</script>`))
  // A client-side DOM sink fed only by the URL fragment (test code delivers the nonce itself).
  if (url.pathname === '/hash')
    return send(
      page('<script>__kovoAttestExecution(decodeURIComponent(location.hash.slice(1)))</script>'),
    )
  return send(page('<p>plain</p>'))
}

const persona = (origin: string) =>
  ({
    id: 'p_viewer',
    handle: 'viewer',
    roleLabel: 'viewer',
    tenantRef: 'org-a',
    privilege: 'member',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: 'viewersession=liveWitnessViewerSecret42',
  }) as unknown as ResolvedPersona

describe('live lease auto-arms the host C-8 binding (real Chromium, loopback app)', () => {
  const server = createServer(app)
  let origin = ''
  let scoped: ScopedBrowser | null = null
  let runtime: ScopedBrowserRuntime | null = null
  let gap: string | null = null

  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
      return
    }
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    const grant = makeLabGrant(origin, {
      tier: 3,
      personas: new Map([['viewer', persona(origin)]]),
    }) as unknown as Grant
    runtime = bindLiveSeamBrowser(scoped, grant, [origin], () => 'ex')
  })
  after(async () => {
    await scoped?.close()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const open = (nonces: readonly string[]) => {
    if (runtime === null) throw new Error('runtime unbound')
    return runtime.openLivePage('viewer', {
      signal: new AbortController().signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces: () => nonces,
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
      ...PLAIN_LIVE_PAGE,
    })
  }

  const sealOf = async (custody: LiveNavCustody) => {
    const witness = custody.execWitness()
    assert.equal(witness.kind, 'armed')
    if (witness.kind !== 'armed') throw new Error('unarmed')
    return witness.seal()
  }

  test('a stored payload executing on a clean URL attests with zero taint', async t => {
    if (gap) return t.skip(gap)
    const live = await open([NONCE])
    try {
      await live.goto(`${origin}/feed`)
      const snap = await sealOf(live.navCustody)
      assert.equal(snap.attestation.verified, true)
      assert.ok(snap.attestation.callbackCount >= 1)
      assert.equal(snap.attestation.callbacks[0]?.runtimeOrigin, origin)
      assert.deepEqual(snap.taints, [])
      assert.deepEqual(snap.windows[0]?.committedUrls, [`${origin}/feed`])
      assert.equal(snap.windows[0]?.documents.at(-1)?.wire.status, 200)
      assert.equal('addInitScript' in live, false, 'the live surface exposes no addInitScript')
      assert.equal('evaluate' in live, false, 'the live surface exposes no evaluate')
    } finally {
      await live.close()
    }
  })

  test('a fragment-delivered DOM payload executes but the lease is tainted', async t => {
    if (gap) return t.skip(gap)
    const live = await open([NONCE])
    try {
      await live.goto(`${origin}/hash#${NONCE}`)
      const snap = await sealOf(live.navCustody)
      assert.equal(snap.attestation.verified, true, 'self-injected code did execute')
      assert.deepEqual(snap.taints, [{ kind: 'url', part: 'fragment' }])
    } finally {
      await live.close()
    }
  })

  test('a page.route lease is tainted; a lease closed by the script keeps its sealed witness', async t => {
    if (gap) return t.skip(gap)
    const live = await open([NONCE])
    await live.route('**/*', route => route.continue())
    await live.goto(`${origin}/feed`)
    await live.close()
    const snap = await sealOf(live.navCustody)
    assert.equal(snap.attestation.verified, true)
    assert.deepEqual(snap.taints, [{ kind: 'route' }])
  })

  test('a lease opened before any browserExecNonce mint stays unarmed', async t => {
    if (gap) return t.skip(gap)
    const live = await open([])
    try {
      await live.goto(`${origin}/feed`)
      assert.deepEqual(live.navCustody.execWitness(), {
        kind: 'unarmed',
        reason: 'no_minted_nonce',
      })
    } finally {
      await live.close()
    }
  })
})
