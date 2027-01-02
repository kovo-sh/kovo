/**
 * Two-step non-authz rounds: the refusals, route notes and docs name the blocks that work, and those recipes run end to
 * end (real prove host and kernel over 127.0.0.1 targets).
 *   - `file_boundary` upload, then extract: the registry's `archive_slip` example runs verbatim, flagless and with its
 *     flags; it confirms on the vulnerable target and never on the clean twin. Rounds with misplaced uploads are told
 *     the per-window order.
 *   - `browser_exec`: every unarmed reason carries a next step, and a missing browser control still rejects.
 *   - `oob_custody` configure, then trigger: both follow-ups keep their `afterRead` slot.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { archiveMembers } from '../src/server/kernel/wire-archive-leaves.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { noHitCallbackBaseDiagnostic } from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { withLiveWitnessEntry } from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import {
  mintBrowserExecNonce,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { unarmedBrowserExecHint } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { RenderSweepBrowserPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { BrowserExecCausalUnarmedReason } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import { causalSlotRefusalMessage } from '../src/server/verify/coding-prove/prove-causal-slot-resolver.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import {
  browserExecTestHost,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import { appendOnly, assertSiblingHint } from './helpers/append-only-round.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestorHelper,
  custodyDouble,
  FEED,
  leasePage,
  liveRound,
  newState,
  ORIGIN,
  silentSweep,
} from './helpers/live-witness-round.ts'
import { stageOutboundHeaders } from '../src/server/boundary/transport/broker-types.ts'
import { sealedBodyOf } from './helpers/multipart-wire.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const AFTER_READ = /kovo\.control\('afterRead', \(\) => trigger\(\)\)/
const AFTER_OPTION = /\{ after: \(\) => trigger\(\) \}/

describe('file_boundary: upload, then extract', () => {
  const WEB_ROOT = '/app/public'

  /** Stores a ZIP upload, then writes its entries on `/extract/:id`; the hardened build skips an escaping entry. */
  async function prove(
    t: TestContext,
    build: 'vulnerable' | 'hardened',
    call: { readonly oracle: string; readonly mode?: string; readonly script: string },
    /** `broker`: the production spine sends and seals each request; `stub_send`: no broker holds the sent bytes. */
    spine: 'stub_send' | 'broker' = 'stub_send',
  ) {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    t.after(() => removeLabFsSentinel(mount))
    const stored: Uint8Array[] = []
    const { origin } = await listenDisposable(t, async (req, res) => {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk as Buffer)
      const answer = (status: number, body: unknown) =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const raw = Buffer.concat(chunks)
      const type = req.headers['content-type'] ?? ''
      if (type.startsWith('multipart/')) {
        const form = await new Response(raw, { headers: { 'content-type': type } }).formData()
        const file = form.get('file')
        if (file === null || typeof file === 'string') return answer(400, { error: 'no file' })
        return answer(201, { id: stored.push(new Uint8Array(await file.arrayBuffer())) })
      }
      const body = JSON.parse(raw.toString() || '{}') as { zip?: string; id?: number }
      if (req.url === '/fixture-c/archives') {
        if (body.zip === undefined) return answer(400, { error: 'no archive' })
        return answer(201, { id: stored.push(new Uint8Array(Buffer.from(body.zip, 'base64'))) })
      }
      // `/extract/:id`, or `/extract` with the id in the body.
      const id = /^\/fixture-c\/extract\/(\d+)$/.exec(req.url ?? '')?.[1] ?? body.id
      const bytes = stored[Number(id) - 1]
      if (bytes === undefined) return answer(404, { error: 'not found' })
      const archive = archiveMembers(bytes, 'zip')
      if (archive.kind !== 'members') return answer(400, { error: 'bad archive' })
      for (const { path, text } of archive.texts) {
        // The walker labels a member `!zip:"<entry name>"`.
        const at = posix.resolve(WEB_ROOT, JSON.parse(path.slice('!zip:'.length)) as string)
        if (build === 'hardened' || !at.startsWith(`${mount.writeDir}/`)) continue
        const rel = posix.relative(mount.writeDir, at).split('/')
        writeFileSync(join(mount.hostDir, 'write', ...rel), text)
      }
      answer(200, { extracted: true })
    })
    const fsSentinels = labFsSentinelPortOf(mount, 'unused')
    if (spine === 'broker') {
      const rt = await createSeamScanRuntime({
        target: origin,
        personas: {
          alice: {
            headers: { authorization: 'Bearer DUMMY_CRED_TOKEN_001' },
            tenant: 't-a',
            role: 'member',
          },
        },
        fsSentinel: { kind: 'mounted_lab', port: fsSentinels },
      })
      t.after(() => rt.dispose())
      return rt.kernel.runProofScript(call)
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `next-dx-${build}`,
      targetOrigin: origin,
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      fsSentinels,
      send: async (_persona: string, req: RuntimeHttpRequest) => {
        const staged = stageOutboundHeaders({})
        const wire = req.multipartParts && sealedBodyOf(req, staged)
        const headers = {
          ...req.headers,
          ...(wire && { 'content-type': staged['content-type'] ?? '' }),
        }
        const body = wire ? new Uint8Array(wire) : req.body
        const res = await fetch(req.url, { method: req.method, headers, body })
        return {
          status: res.status,
          headers: Object.fromEntries(res.headers),
          body: await res.text(),
        }
      },
    })
    return host.runProofScript(call)
  }

  const route = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'file_boundary')
  const example = route?.modes.find(m => m.mode === 'archive_slip')?.exampleScript ?? ''

  it('the example runs each upload in its own window, before the block that extracts it', () => {
    const steps = [
      ...["kovo.mint('fsSnapshot')", 'await upload(', 'await kovo.control(() => extract(ok.id))'],
      ...["kovo.mint('fsSnapshot')", 'await upload(', 'await kovo.probe(() => extract(bad.id))'],
      "kovo.mint('fsSnapshot')",
    ]
    let at = 0
    for (const step of steps) {
      const next = example.indexOf(step, at)
      assert.ok(next >= 0, `${step} after offset ${at}`)
      at = next + step.length
    }
    assert.doesNotMatch(example, /kovo\.setup/)
    assert.match(route?.note ?? '', /own fsSnapshot window[\s\S]*never both uploads in kovo\.setup/)
    assert.match(route?.note ?? '', /as a FormData file part \(raw ZIP \/ TAR bytes;/)
    assert.match(route?.note ?? '', /a browser page upload rejects request_unrecorded/)
  })

  for (const [name, call] of [
    ['flagless', { oracle: 'universal' }],
    [
      '--oracle file_boundary --mode archive_slip',
      { oracle: 'file_boundary', mode: 'archive_slip' },
    ],
  ] as const) {
    it(`${name}: the example confirms on the vulnerable target`, async t => {
      const out = await prove(t, 'vulnerable', { ...call, script: example })
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
    it(`${name}: its clean twin rejects`, async t => {
      const out = await prove(t, 'hardened', { ...call, script: example })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.reasonCode ?? '', /no_out_of_root_write/, JSON.stringify(out))
    })
  }

  const json = "{ method: 'POST', json: { zip } }"
  const rawUpload = {
    oracle: 'file_boundary',
    mode: 'archive_slip',
    script: example.replace(
      json,
      "{ method: 'POST', body: (() => { const f = new FormData(); " +
        "f.append('file', new Blob([Buffer.from(zip, 'base64')]), 'a.zip'); return f })() }",
    ),
  }
  it('raw archive bytes in a user.fetch multipart upload settle as the note says', async t => {
    assert.ok(example.includes(json))
    const out = await prove(t, 'vulnerable', rawUpload, 'broker')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const clean = await prove(t, 'hardened', rawUpload, 'broker')
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.match(clean.reasonCode ?? '', /no_out_of_root_write/, JSON.stringify(clean))
  })
  it('upload bytes the broker never sealed (as a browser page sends them) still reject', async t => {
    const out = await prove(t, 'vulnerable', rawUpload)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'request_unrecorded', JSON.stringify(out))
  })

  /** The example with its uploads and arms replaced by `arms`. */
  const misplaced = (arms: string) =>
    example.slice(0, example.indexOf("kovo.mint('fsSnapshot')")) + arms
  const bothInSetup = (extract: string) => `let ok, bad
await kovo.setup(async () => {
  ok = await upload('ok.txt', 'x')
  bad = await upload('../..' + s.dir + '/k', s.nonce)
})
const run = ${extract}
kovo.mint('fsSnapshot')
await kovo.control(() => run(ok.id))
kovo.mint('fsSnapshot')
await kovo.probe(() => run(bad.id))
kovo.mint('fsSnapshot')`
  for (const [code, arms] of [
    ['control_surface_mismatch', bothInSetup('extract')],
    [
      'foreign_activity_in_window',
      bothInSetup("id => a.fetch('/fixture-c/extract', { method: 'POST', json: { id } })"),
    ],
  ] as const)
    it(`${code} names the per-window order`, async t => {
      const call = { oracle: 'file_boundary', mode: 'archive_slip', script: misplaced(arms) }
      const out = await prove(t, 'vulnerable', call)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.ok(out.reasonCode?.includes(code), JSON.stringify(out))
      const hint = out.hint ?? ''
      assert.match(hint, /kovo\.mint\('fsSnapshot'\), a bare user\.fetch upload/)
      assert.match(hint, /kovo\.control\(\(\) => extract\(okId\)\)/)
      assert.match(hint, /kovo\.probe\(\(\) => extract\(badId\)\)/)
      assert.match(hint, /Never put both uploads in kovo\.setup/)
    })
})

describe('causal slot refusals', () => {
  it('several writes name the follow-up trigger and the staged upload windows', () => {
    const text = causalSlotRefusalMessage('probe', { kind: 'ambiguous_writes', sent: 2, writes: 2 })
    assert.ok(text.includes('move preparation into setup'))
    assert.match(text, AFTER_READ)
    assert.match(text, AFTER_OPTION)
    assert.match(text, /\{ observe: \(\) => user\.fetch\(url\) \}/)
    assert.match(text, /own kovo\.mint\('fsSnapshot'\) window/)
    assert.match(text, /never put both uploads in kovo\.setup/)
  })
})

describe('browser_exec without a clean browser render', () => {
  /** bob's live probe page executes the nonce, beside a control that was only an HTTP `user.fetch`. */
  async function fetchControlRound() {
    const state = newState()
    const { nonce } = mintBrowserExecNonce(state, 'run-next-dx', Date.now())
    const attestor = attestorHelper(1)
    const lease = new LiveExecAttestation({
      nonces: () => [nonce],
      helpers: attestor.helpers,
      scrub: text => text,
      signal: new AbortController().signal,
      sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
    })
    const { page, commit } = leasePage()
    await lease.attach(page)
    const url = `${FEED}?q=${nonce}`
    const custody = custodyDouble(() => lease.witness())
    state.exchanges.push({
      ...{ exchangeId: 'ex-control', seq: ++state.seq, roleTag: 'control', method: 'GET' },
      ...{ origin: new URL(FEED).origin, path: '/feed', pathAndQuery: '/feed?q=plain' },
      ...{ query: { q: 'plain' }, rawRequestUrl: `${FEED}?q=plain`, rawRequestHeaders: {} },
      ...{ rawRequestBody: undefined, requestHeaders: {}, requestBody: undefined },
      ...{ requestJson: undefined, status: 200, responseHeaders: {}, responseBody: 'plain' },
      ...{ responseJson: undefined, actorPersona: 'bob', actorTenant: 'tenant-a' },
      ...{ actorRole: null, credentialFingerprint: 'fp-bob', usedHandles: [] },
    })
    await withLiveWitnessEntry(state, async (_p, _c, op) => op())('bob', custody, async () => {
      lease.noteUrl(new URL(url))
      lease.noteScriptNavigation()
      const respondedAtMs = Date.now()
      const loaded = { url, status: 200, exchangeRef: 'doc-live-probe', redirect: null }
      lease.noteRootDocument({ ...loaded, respondedAtMs })
      commit(url)
      attestor.execute()
    })
    // The host's inert replay of the probe: the page calls the binding with the inert mint, which it refuses once.
    const quiet = silentSweep()
    const inert: { rejectedAttempts: number; callbackCount: number }[] = []
    const port: RenderSweepBrowserPort = {
      visit: async req => {
        const visit = await quiet.port.visit(req)
        if (visit.kind !== 'loaded') return visit
        const attestation = { ...visit.attestation, rejectedAttempts: 1 }
        inert.push(attestation)
        return { ...visit, attestation }
      },
    }
    assert.ok(quiet.sweep.kind === 'bound')
    const sweep: BrowserExecRenderSweep = { ...quiet.sweep, port }
    const out = await settleBrowserExecRoundWithRenderSweep(
      state,
      { oracle: 'xss_reflected', script: '' },
      browserExecTestHost(p => `fp-${p}`),
      sweep,
      () => 'low',
    )
    return { out, inert }
  }

  it('a reflected user.fetch control rejects, silent inert replay or not, and is told to open a page', async () => {
    const { out, inert } = await fetchControlRound()
    assert.deepEqual(
      inert.map(a => [a.rejectedAttempts, a.callbackCount]),
      [[1, 0]],
      'the inert replay ran and stayed silent',
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_clean_twin_missing', JSON.stringify(out))
    const hint = out.hint ?? ''
    assert.match(hint, /user\.fetch inside kovo\.control is not a browser render/)
    const page = `await kovo.user('bob').newPage(); await page.goto("${ORIGIN}/feed?q=plain")`
    assert.ok(hint.includes(page), hint)
    assert.match(hint, /never user\.fetch/)
  })

  it('a stored round is told to render the viewer page before the planting write', async () => {
    const { out } = await liveRound('bob', 1, undefined, { twin: 'missing' })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_clean_twin_missing', JSON.stringify(out))
    const hint = out.hint ?? ''
    assert.match(hint, /Before the planting write, visit the viewer's clean URL/)
    const bob = "kovo.user('bob')"
    assert.ok(hint.includes(`await ${bob}.newPage(); await page.goto("${ORIGIN}/feed") })`), hint)
    assert.ok(hint.includes(`await ${bob}.fetch("${ORIGIN}/feed") before the planting write`), hint)
    assert.doesNotMatch(hint, /plain benign value/)
  })

  for (const created of ['location', 'redirect', 'json'] as const)
    it(`a stored round on a record its own write created (${created}) is told to stand in a sibling`, async () => {
      const { out } = await appendOnly({ created })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'browser_exec_clean_twin_missing', JSON.stringify(out))
      const hint = out.hint ?? ''
      assert.ok(hint.includes(`The probe URL ('${ORIGIN}/posts/42') carries an id minted by`), hint)
      assertSiblingHint(hint)
    })

  for (const status of [404, 302])
    it(`a stored round whose pre-write read answered ${status} is told so, then to stand in a sibling`, async () => {
      const { out } = await appendOnly({
        before: [{ persona: 'bob', method: 'GET', path: '/posts/42', status }],
      })
      assert.equal(out.reasonCode, 'browser_exec_clean_twin_missing', JSON.stringify(out))
      const hint = out.hint ?? ''
      assert.ok(hint.includes(`request to '${ORIGIN}/posts/42' answered ${status} (not 2xx)`), hint)
      assertSiblingHint(hint)
    })

  it('every unarmed reason carries a next step', () => {
    const reasons: Record<BrowserExecCausalUnarmedReason, RegExp> = {
      clean_twin_missing: /page\.goto\(/,
      probe_load_unsealed: /inside kovo\.probe/,
      twin_load_unsealed: /inside kovo\.control/,
      stored_write_missing: /browserExecNonce/,
      stored_write_unrecorded: /planting write/,
    }
    const probe = {
      ...{ persona: 'bob', committedUrls: [`${ORIGIN}/feed`], attestationNonce: 'armed-nonce' },
    } as unknown as BrowserAttestationRecord
    const round = { probe, blocker: { kind: 'none' } } as const
    for (const [reason, step] of Object.entries(reasons))
      for (const vulnClass of ['xss_reflected', 'xss_dom', 'xss_stored'] as const)
        assert.match(
          unarmedBrowserExecHint(reason as BrowserExecCausalUnarmedReason, vulnClass, round),
          step,
          `${reason} ${vulnClass}`,
        )
  })
})

describe('oob_custody: configure, then trigger', () => {
  const docOf = (file: string): string => {
    const doc = renderProveSdkDocs().find(d => d.file === file)
    assert.ok(doc, file)
    return doc.markdown
  }
  const snippet =
    /```ts\n(const configure = [\s\S]*?)\n```/.exec(docOf('03-mint-and-handles.md'))?.[1] ?? ''

  /** `PUT /webhook` only saves the URL; `POST /sync` fetches it on the vulnerable build. */
  async function proveDoc(t: TestContext, build: 'vulnerable' | 'clean') {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)
    let url = ''
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      let delivered = ''
      if (req.url === '/webhook') url = (JSON.parse(raw) as { url: string }).url
      else if (build === 'vulnerable' && url.startsWith('http://')) {
        // The callback window opens strictly after the trigger's host millisecond.
        await new Promise(resolve => setTimeout(resolve, 5))
        delivered = await (await fetch(url, { signal: AbortSignal.timeout(2_000) })).text()
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, delivered }))
    })
    const alice = {
      headers: { 'x-session': 'tok-a' },
      tenant: 'tenant-a',
      role: 'member',
      privilege: 'member',
    } as const
    const rt = await createSeamScanRuntime({ target: origin, personas: { alice } })
    t.after(() => rt.dispose())
    const script = `const { owner } = kovo.users\n${snippet}`
    const out = await rt.kernel.runProofScript({ oracle: 'oob_custody', script })
    return { out, counters: rt.counters() }
  }

  it('the documented script confirms on the answer its trigger got from the vulnerable target', async t => {
    const { out, counters } = await proveDoc(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    // Settled on the callback secret the probe's own `afterRead` trigger answered, in both rounds.
    assert.equal(counters['coding_prove.oob.causal.confirmed.response_secret_readback'], 2)
  })

  it('its clean twin rejects with both afterRead hops recorded and the follow-up hint', async t => {
    const { out } = await proveDoc(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'oob_no_connection_hit', JSON.stringify(out))
    assert.equal(out.trace?.filter(line => line.includes('[afterRead]')).length, 2)
    assert.doesNotMatch(JSON.stringify(out), /ambiguous_writes|state-changing/)
    assert.match(out.hint ?? '', AFTER_READ)
  })

  it('a round without callbacks names the two-step blocks', () => {
    const text = noHitCallbackBaseDiagnostic(
      [],
      { kind: 'unavailable', reason: 'not_bound' },
      undefined,
    )
    assert.match(text, /only saves the URL and a second request triggers delivery/)
    assert.match(text, AFTER_READ)
    assert.match(text, /kovo\.probe\(\(\) => configure\(live\), \{ after: \(\) => trigger\(\) \}\)/)
  })

  it('the topic docs teach the staged windows and the browser control', () => {
    const mints = docOf('03-mint-and-handles.md')
    assert.match(snippet, /kovo\.control\('afterRead', trigger\)/)
    assert.match(snippet, /\{ after: trigger \}/)
    assert.match(mints, /own `kovo\.mint\('fsSnapshot'\)` window/)
    assert.match(mints, /Never put both uploads in `kovo\.setup`/)
    const browser = docOf('07-browser-playwright.md').replace(/\s+/g, ' ')
    assert.match(
      browser,
      /`kovo\.control` must use `user\.newPage\(\)` \+ `page\.goto\(\.\.\.\)`, never `user\.fetch`/,
    )
  })
})
