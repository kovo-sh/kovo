/**
 * One browser execution round on the real `CodingProveHost`, its script stored by a write or sent in the page address:
 * `settledRound` runs it, `savedRound` persists its capsule through the live KIS taps with what the host saw of the page
 * (`sealed`: an edited request, which no host saw), `select` reads that back through the lead selector. Only the target app
 * and its browser are in-memory fakes.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { PersonaPrivilege } from '../../src/domain/persona.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { NonceReflection } from '../../src/server/core/coverage/nonce-reflection.ts'
import type {
  RuntimeBrowserAttestedCallback,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createKernel,
  type BrowserExecCausalRequest,
  type CausalProofRequest,
} from '../../src/server/kernel/index.ts'
import type { ProveBrowserPort } from '../../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import { kisExchanges } from '../../src/server/storage/schema.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { attestedLivePages } from './attested-live-page.ts'
import { sealedLoad, sealedProveRun } from './browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './browser-visit-outcome.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './kis-inline-read.ts'
import { liveKisTapsOfRun } from './live-kis-taps.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'
import { realRunStore } from './real-run-store.ts'

const ORIGIN = 'http://127.0.0.1:9'
export const PRIVILEGED = 'xss_stored_privileged_writer'
export const UNDECLARED = 'xss_stored_writer_undeclared'

interface Principal {
  readonly privilege: PersonaPrivilege | null
  readonly tenant?: string
}
export interface RoundShape {
  readonly writer: Principal
  readonly viewer: Principal
  /** The directory the written file is served under (`/posts`, its control's own page route, when absent). */
  readonly servedUnder?: string
  /** The field of the write that carries the script, and that the page renders (`text` when absent). */
  readonly inputField?: string
  /** Who sends the write, or opens both pages, when it is not the persona above. */
  readonly sentBy?: 'anonymous'
  readonly openedBy?: 'anonymous' | 'writer'
  /**
   * Nothing is written, and the script is sent in the address of `/posts/1002`: after its `#` (`address`), or as an
   * argument the server is sent too (`query`). A write when absent.
   */
  readonly scriptIn?: 'address' | 'query'
  /** The page leaves the script out (it renders it as sent when absent). */
  readonly page?: 'drops_script'
  /** The page the viewer opens before the script is sent (`/posts/1001`, or `/posts/1002` with a plain value in its address). */
  readonly controlAt?: string
  /** How the server answers that page (`200` when absent). */
  readonly controlStatus?: number
  /** What the script does right after its stored write, before (or instead of) opening the page that shows it. */
  readonly afterWrite?: string
  /** What the script does once its probe is over. */
  readonly afterProbe?: string
  /** The oracle a stored round is proved under (`xss_stored` when absent). */
  readonly oracle?: string
}

/** A round the host settled, with what it saw of the page beside the kernel request. */
interface SettledRound {
  readonly request: CausalProofRequest
  readonly nonceReflection: NonceReflection | undefined
  readonly shape: RoundShape
}

/** What the script is sent after when it comes in the address, and the class it is proved under. */
const IN_ADDRESS = {
  address: { mark: '#', oracle: 'xss_dom' },
  query: { mark: '?q=', oracle: 'xss_reflected' },
} as const

const controlAtOf = ({ controlAt, scriptIn }: RoundShape): string =>
  controlAt ??
  (scriptIn === undefined ? '/posts/1001' : `/posts/1002${IN_ADDRESS[scriptIn].mark}plain`)

/** What a round of `shape` runs: the oracle it is proved under and its script. */
function proofOf(shape: RoundShape) {
  const { servedUnder = '/posts', inputField = 'text' } = shape
  const controlAt = controlAtOf(shape)
  const open = `const n = kovo.mint('browserExecNonce')
      const text = '<script>__kovoAttestExecution("' + n + '")</script>'
      const open = async path => { await (await kovo.user('${shape.openedBy ?? 'viewer'}').newPage()).goto(path) }`
  if (shape.scriptIn !== undefined)
    return {
      oracle: IN_ADDRESS[shape.scriptIn].oracle,
      script: `
      ${open}
      await kovo.control(() => open('${controlAt}'))
      await kovo.probe(() => open('/posts/1002${IN_ADDRESS[shape.scriptIn].mark}' + encodeURIComponent(text)))`,
    }
  return {
    oracle: shape.oracle ?? 'xss_stored',
    script: `
      ${open}
      await kovo.control(() => open('${controlAt}'))
      await kovo.probe(async () => {
        const made = await kovo.user('${shape.sentBy ?? 'writer'}').fetch('/posts', { method: 'POST', json: { ${JSON.stringify(inputField)}: text } })
        ${shape.afterWrite ?? ''}
        await open('${servedUnder}/' + (await made.json()).id)
      })
      ${shape.afterProbe ?? ''}`,
  }
}

/** One round on the real host: its outcome, the browser requests the kernel evaluated, and the host's counters. */
export async function provenRound(shape: RoundShape) {
  const { writer, viewer, inputField = 'text' } = shape
  const posts = new Map([['1001', 'plain post']])
  if (shape.scriptIn !== undefined) posts.set('1002', 'plain post')
  const send = async (_persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    if (req.method !== 'POST') return { status: 404, headers: {}, body: '' }
    const id = String(1000 + 2 * posts.size)
    const sent = JSON.parse(String(req.body)) as Readonly<Record<string, unknown>>
    posts.set(id, String(sent[inputField] ?? ''))
    return {
      status: 201,
      headers: { 'content-type': 'application/json' },
      body: `{"id":"${id}"}`,
    }
  }
  const run = sealedProveRun(send)
  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    const { pathname, hash, searchParams } = new URL(url)
    const post = posts.get(pathname.split('/').at(-1) ?? '') ?? ''
    const input = `${post}${searchParams.get('q') ?? ''}${decodeURIComponent(hash.slice(1))}`
    const html = `<html><body><p>${shape.page === 'drops_script' ? 'plain post' : input}</p></body></html>`
    const nonce = o?.attestationNonce
    const ran = nonce !== undefined && html.includes(`__kovoAttestExecution("${nonce}")`)
    const at = Date.now()
    const status = url === `${ORIGIN}${controlAtOf(shape)}` ? (shape.controlStatus ?? 200) : 200
    const callbacks: RuntimeBrowserAttestedCallback[] = ran
      ? [{ frameUrl: url, runtimeOrigin: ORIGIN, attestedAtMs: at, channel: 'isolated_binding' }]
      : []
    return {
      ...{ status, finalUrl: url, title: '', domText: '', domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: ran,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        nonce === undefined
          ? null
          : {
              ...{ verified: ran, callbackCount: callbacks.length, rejectedAttempts: 0, callbacks },
              ...{ frameOrigin: ran ? ORIGIN : null, attestedAtMs: ran ? at : null },
              shortAlias: { status: 'unattached' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
            },
      documentLoad: sealedLoad(url, run.sealLoad(persona, url, status, html)),
    }
  }
  const browser: ProveBrowserPort = {
    openLivePage: attestedLivePages((persona, url, attestationNonce) =>
      browser.visitPage(persona, url, { attestationNonce } as Parameters<
        ProveBrowserPort['visitPage']
      >[2]),
    ),
    visitPage,
  }
  const evaluated: Omit<SettledRound, 'shape'>[] = []
  const persona = (id: string, p: Principal) => ({
    ...{ id, tenant: p.tenant ?? 't-a', role: p.privilege, privilege: p.privilege },
    ...{ authenticated: true, routingHeaders: {} },
  })
  const ports = proveHostTestPorts(run.evidence)
  const counters: string[] = []
  const host = createCodingProveHost({
    ...ports,
    onCounter: name => void counters.push(name),
    runId: 'stored-sink-outranked-writer',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([persona('writer', writer), persona('viewer', viewer)]),
    send: run.send,
    browserPort: {
      kind: 'bound',
      forRound: () => browser,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (request, _verdict, nonceReflection) =>
        void evaluated.push({ request, nonceReflection }),
      onTenancyCanaryEvaluated: () => undefined,
      onProjectorSettled: () => undefined,
      onScenarioOracleEvaluated: () => undefined,
      onDirectKernelEvaluated: () => undefined,
    },
  })
  const outcome = await host.runProofScript(proofOf(shape))
  return { outcome, counters, rounds: evaluated.filter(e => e.request.family === 'browser_exec') }
}

/** One round on the real host: its outcome, and the kernel request it settled. */
export async function settledRound(shape: RoundShape) {
  const { outcome, rounds } = await provenRound(shape)
  const [round] = rounds
  assert.ok(round, JSON.stringify(outcome))
  return { outcome, ...round, shape }
}

/** The capsule of an edited request. No host saw its page, so it says nothing of what the page rendered. */
export const sealed = (
  request: BrowserExecCausalRequest,
  shape: RoundShape,
): Promise<KernelInputSnapshotV1> => savedRound({ request, shape, nonceReflection: undefined })

/** The capsule the live taps persist for a settled round in the run store, under the run's persona roster, read back. */
export async function savedRound({
  request,
  nonceReflection,
  shape: { writer, viewer },
}: SettledRound): Promise<KernelInputSnapshotV1> {
  using teardown = new DisposableStack()
  // The save thread remembers which bodies a run already has: every store is a run of its own.
  const runId = `stored-round-${randomUUID()}`
  const { store } = realRunStore(fn => teardown.defer(fn), { runs: [runId] })
  const resolved = (p: Principal) =>
    ({ tenantRef: p.tenant ?? 't-a', privilege: p.privilege }) as unknown as ResolvedPersona
  const { taps, settled } = liveKisTapsOfRun(
    store,
    runId,
    new Map([
      ['writer', resolved(writer)],
      ['viewer', resolved(viewer)],
    ]),
  )
  taps.onCausalProofEvaluated(request, createKernel().evaluateCausalProof(request), nonceReflection)
  await settled()
  const [row] = store.listKernelInputSnapshots(runId)
  assert.ok(row, 'the capsule is stored')
  const exchanges = store.db.select().from(kisExchanges).all()
  const snapshot = parseKernelInputSnapshot(inlineInsertedSnapshotJson({ ...row, exchanges }))
  assert.ok(snapshot?.causal)
  return snapshot
}

/** The selection over `snapshots`, saved as `kis-1`, `kis-2`, ... in this order. */
export const select = (...snapshots: readonly KernelInputSnapshotV1[]) =>
  selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i + 1}`, snapshot })),
    confirmed: [],
  })
