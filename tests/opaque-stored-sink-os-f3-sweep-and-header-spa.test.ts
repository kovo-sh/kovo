/**
 * Stored scripts on an app that signs in by a request header (`x-session-token`), so a page navigation carries no
 * credential at all, whoever opens it. Two host gaps kept every such round from a verdict:
 *   - the host's own pre-write render of the clean page reached the kernel without the broker's arm identity;
 *   - a signed-in viewer's bare view names no principal, so neither it nor its clean twin could be bound.
 * The host now re-opens the page as the credential-free visitor, paired with that visitor's own pre-write render.
 *
 * Real loopback Chromium over the production spine (`createSeamScanRuntimeOnHost` -> real broker -> `CodingProveHost` ->
 * untouched kernel). Defensive QA verification only: a synthetic app and a benign execution canary.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  planStoredSinkArm,
  type StoredSinkPersona,
  type StoredSinkView,
} from '../src/server/verify/coding-prove/choreography/stored-sink.ts'
import { mintBrowserExecNonce } from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  cleanPagesOf,
  judgeCleanPages,
} from '../src/server/verify/coding-prove/prove-browser-exec-clean-pages.ts'
import { sweptRecordOf } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import {
  capturePrewriteTwins,
  type SweptRender,
} from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { sealedLoad } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = { alice: 'tok-alice-5d20c7aa', bob: 'tok-bob-81fe3abb' }
const TAG = 'x-session-token'

interface AppOptions {
  /** Every upload lands on one URL (absent: each gets an opaque URL of its own). */
  readonly fixedName?: true
  /** Uploads are served as text. */
  readonly isInert?: true
  /** Every page calls the binding itself, whatever it was sent. */
  readonly selfFires?: true
  readonly writerRole?: string
}

async function open(t: TestContext, options: AppOptions) {
  const files = new Map<string, string>()
  const views: { readonly path: string; readonly credentialed: boolean }[] = []
  const app = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const json = (status: number, body: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (pathname === '/api/files' && req.method === 'POST') {
      if (!Object.values(TOKENS).includes(String(req.headers[TAG]))) return json(401, {})
      const name = options.fixedName ? 'profile.html' : `${randomBytes(9).toString('hex')}zk`
      files.set(`/uploads/${name}`, (JSON.parse(raw) as { content: string }).content)
      return json(201, { url: `/uploads/${name}` })
    }
    const file = files.get(pathname)
    if (file === undefined) return json(404, {})
    views.push({
      path: pathname,
      credentialed: req.headers[TAG] !== undefined || req.headers.cookie !== undefined,
    })
    const type = options.isInert ? 'text/plain' : 'text/html'
    const own = options.selfFires ? '<script>__kovoAttestExecution("not-the-nonce")</script>' : ''
    res
      .writeHead(200, { 'content-type': `${type}; charset=utf-8` })
      .end(`<!doctype html><title>File</title>${file}${own}`)
  })
  const member = (token: string, role = 'member') => ({
    headers: { [TAG]: token },
    tenant: 'tenant-a',
    role,
  })
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: app.origin,
      browser: true,
      personas: { alice: member(TOKENS.alice, options.writerRole), bob: member(TOKENS.bob) },
    },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  return { rt, host, views }
}

const SCRIPT = `
const n = kovo.mint('browserExecNonce')
const alice = kovo.user('alice'), bob = kovo.user('bob')
const upload = async content =>
  (await (await alice.fetch('/api/files', { method: 'POST', json: { content } })).json()).url
const clean = await kovo.setup(() => upload('hello'))
await kovo.control(async () => { await (await bob.newPage()).goto(clean) })
await kovo.probe(async () => {
  const url = await upload('<img src="data:," onerror="__kovoAttestExecution(\\'' + n + '\\')">')
  await (await bob.newPage()).goto(url)
})`

let gap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

async function prove(t: TestContext, options: AppOptions) {
  const { rt, host, views } = await open(t, options)
  const out = await rt.kernel.runProofScript({ oracle: 'xss_stored', script: SCRIPT })
  const reader = host.storage.createKisExchangeReader(rt.cell.run.id)
  const capsules = host.storage.listKernelInputSnapshots(rt.cell.run.id).map(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    assert.ok(read.ok, 'the stored capsule reads back')
    return read.snapshot
  })
  reader.dispose()
  const replays = rt.counters()['coding_prove.browser_exec.visitor_replay.rendered'] ?? 0
  return { out, views, capsules, replays, dump: JSON.stringify(out) }
}

describe('a stored script on an app that signs in by a request header (real Chromium)', () => {
  it('TP: an upload on a URL of its own lacks only a clean twin of its page', async t => {
    if (gap) return t.skip(gap)
    const { out, views, capsules, replays, dump } = await prove(t, {})
    assert.ok(
      views.every(v => !v.credentialed),
      'no page navigation carried a credential',
    )
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'clean_twin_not_same_page', dump)
    assert.equal(replays, 1)
    // Each sealed round's view and host-rendered twin carry the broker's own reading of who sent them.
    const stored = capsules.flatMap(c =>
      c.causal?.family === 'browser_exec' && c.causal.delivery === 'authorized_stored_write'
        ? [{ facts: c.facts, causal: c.causal }]
        : [],
    )
    assert.equal(stored.length, 2, "the signed-in viewer's round and the visitor's")
    for (const { facts, causal } of stored)
      for (const id of [causal.probe, causal.controlTwin]) {
        const { armIdentity } = facts.find(f => f.exchangeId === id) ?? {}
        assert.equal(armIdentity?.kind, 'attested', JSON.stringify(armIdentity))
        assert.ok(armIdentity?.kind === 'attested')
        assert.equal(armIdentity.principal.kind, 'anonymous')
      }
  })

  it('TP: an upload that replaces the page it was first served on confirms', async t => {
    if (gap) return t.skip(gap)
    const { out, replays, dump } = await prove(t, { fixedName: true })
    assert.equal(out.confirmed, true, dump)
    assert.ok(replays > 0, 'through the visitor')
  })

  const TEXT = { isInert: true } as const
  const ADMIN = { writerRole: 'admin' } as const
  const SELF = { selfFires: true } as const
  const ONE_URL = { fixedName: true } as const
  const rejected: readonly (readonly [string, AppOptions, string])[] = [
    ['uploads are served as text', TEXT, 'binding_not_invoked'],
    ['one URL served as text', { ...TEXT, ...ONE_URL }, 'binding_not_invoked'],
    ['the writer is an administrator', ADMIN, 'xss_stored_privileged_writer'],
    ['an administrator on one URL', { ...ADMIN, ...ONE_URL }, 'xss_stored_privileged_writer'],
    ['the clean page calls the binding too', SELF, 'browser_exec_twin_parity_drift'],
    ['so does one URL', { ...SELF, ...ONE_URL }, 'browser_exec_twin_hydration_unsettled'],
  ]
  for (const [name, options, code] of rejected)
    it(`clean twin: ${name}`, async t => {
      if (gap) return t.skip(gap)
      const { out, replays, dump } = await prove(t, options)
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, code, dump)
      assert.equal(replays, 0, 'nothing to re-judge')
    })
})

describe('planStoredSinkArm: a view that carried no credential', () => {
  const write = { exchangeId: 'w', actorPersona: 'alice' } as unknown as RecordedProveExchange
  const view = { probeUrl: 'http://app-a.example/u/2', twinUrl: 'http://app-a.example/u/1' }
  const plan = (
    rejectCode: string,
    privilege: StoredSinkPersona['privilege'] = 'low',
    seen: StoredSinkView = { kind: 'bare', ...view },
  ) =>
    planStoredSinkArm({
      ...{ rejectCode, write },
      personas: [
        {
          ...{ id: 'alice', tenant: null, privilege, rank: null },
          ...{ distinctFromActor: false, roundVisible: true, seedMarkers: [] },
        },
      ],
      surface: { kind: 'browser', probeSource: 'script_page', view: seen },
    })

  it('is opened again as the visitor for each refusal to bind the viewer', () => {
    for (const code of ['clean_twin_not_viewer', 'writer_viewer_persona_unattested'])
      assert.deepEqual(plan(code), {
        kind: 'steps',
        steps: [{ kind: 'revisit_as_visitor', persona: 'anonymous', ...view }],
      })
  })

  it('is not for another refusal, a credentialed view or a writer above low', () => {
    const notRearmable = { kind: 'declined', reason: 'reject_not_rearmable' }
    assert.deepEqual(plan('clean_twin_not_same_page'), notRearmable)
    const credentialed = { kind: 'credentialed_or_unattested' } as const
    assert.deepEqual(plan('clean_twin_not_viewer', 'low', credentialed), notRearmable)
    for (const privilege of ['privileged', 'undeclared', 'anon'] as const)
      assert.deepEqual(plan('clean_twin_not_viewer', privilege), {
        kind: 'declined',
        reason: 'writer_not_low',
      })
  })
})

describe('judgeCleanPages: which render of two stands for the clean page', () => {
  const ORIGIN = 'http://app-a.example'

  /** Bob read `/items/1..n` before alice's write; `fires` names the pages whose clean render called the binding. */
  async function twinOf(attested: readonly string[], fires: readonly string[] = []) {
    const nonces: RoundState['browserExecNonces'] = []
    const exchanges: RecordedProveExchange[] = []
    const state = {
      ...{ session: 'r1:1', mints: new Map(), browserExecNonces: nonces, exchanges },
      ...{ fork: { sibling: { kind: 'none' } }, browserAttestations: [] },
    } as unknown as RoundState
    const mint = mintBrowserExecNonce(state, 'run-os-f3', 1)
    const hop = (actorPersona: string, method: string, path: string, usedHandles: string[] = []) =>
      exchanges.push({
        ...{ exchangeId: `ex-${exchanges.length}`, origin: ORIGIN, method, path, query: {} },
        ...{ pathAndQuery: path, requestHeaders: {}, responseHeaders: {}, responseBody: '' },
        ...{ actorPersona, usedHandles, status: 200 },
      } as unknown as RecordedProveExchange)
    const renderOf = (persona: string, url: string, calls: number): SweptRender => ({
      ...{ persona, url, startedAtMs: 1, endedAtMs: 2, attestationNonce: mint.nonce },
      ...{ finalPageUrl: url, priorExchangeCount: exchanges.length, subresources: null },
      documentLoad: { finalUrl: url, status: 200 },
      attestation: {
        ...{ hydration: QUIESCED_HYDRATION, renderedMarkupCarriesNonce: false },
        ...{ renderedMarkupTruncated: false, callback: null, callbackCount: calls },
        ...{ callbacks: [], documentLoad: sealedLoad(url, new URL(url).pathname) },
        ...{ rejectedAttempts: 0, shortAlias: { status: 'unattached' } },
        binding: { kind: 'attached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      },
    })
    for (const path of ['/items/1', '/items/2', '/items/3']) hop('bob', 'GET', path)
    const twins = await capturePrewriteTwins(
      {
        ...{ log: undefined, exchanges, personas: ['bob'], attestationNonce: mint.nonce },
        credentialOf: p => `fp-${p}`,
        declaredPrivilegeOf: () => 'low',
        port: {
          visit: async ({ persona, url }) => {
            const r = renderOf(persona, url, fires.includes(new URL(url).pathname) ? 1 : 0)
            const { documentLoad, attestation, startedAtMs, endedAtMs } = r
            return {
              ...{ kind: 'loaded', documentLoad, attestation, startedAtMs, endedAtMs },
              ...{ wire: [], finalUrl: url, hydration: QUIESCED_HYDRATION, subresources: null },
            }
          },
        },
        budget: { remainingMs: () => 10_000 },
        emitCounter: () => undefined,
      },
      'alice',
      'POST /items',
    )
    assert.ok(twins)
    hop('alice', 'POST', '/items', [mint.handle])
    const probe = sweptRecordOf(state, renderOf('bob', `${ORIGIN}/items/3`, 1), 'probe')
    const held = { nonce: mint.nonce, twins, harmlessSibling: null }
    const controls = { recorded: null, controlPages: [], prewrite: held }
    // The kernel binds a silent render to the viewer only when the broker attested who sent it.
    const { standing } = judgeCleanPages(
      probe,
      cleanPagesOf(state, probe, controls),
      twin =>
        twin?.callbackCount === 0 &&
        attested.includes(twin.documentLoad?.hops.at(-1)?.exchangeId ?? ''),
      confirmed => confirmed,
    )
    return standing.twin?.committedUrls[0].replace(ORIGIN, '')
  }

  it("takes the probe's own page while its sender is attested, or when no render is", async () => {
    assert.equal(await twinOf(['/items/1', '/items/2', '/items/3']), '/items/3')
    assert.equal(await twinOf([]), '/items/3')
  })

  it('takes an attested render over an unattested one', async () => {
    assert.equal(await twinOf(['/items/2']), '/items/2')
  })

  it('clean twin: never takes an attested silence over a page that called the binding', async () => {
    assert.equal(await twinOf(['/items/2'], ['/items/3']), '/items/3')
    assert.equal(await twinOf(['/items/2'], ['/items/1']), '/items/3', 'nor beside a fired one')
  })
})
