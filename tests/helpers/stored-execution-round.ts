/**
 * One stored browser execution on the real `CodingProveHost`: `settledRound` runs it, `sealed` persists its capsule through
 * the live KIS taps, `select` reads that back through the lead selector. Only the target app and its browser are in-memory
 * fakes.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { PersonaPrivilege } from '../../src/domain/persona.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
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
  readonly openedBy?: 'anonymous'
}

/** One stored round on the real host: its outcome, and the kernel request it settled. */
export async function settledRound(shape: RoundShape) {
  const { writer, viewer, servedUnder = '/posts', inputField = 'text' } = shape
  const posts = new Map([['1001', 'plain post']])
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
    const post = posts.get(new URL(url).pathname.split('/').at(-1) ?? '') ?? ''
    const html = `<html><body><p>${post}</p></body></html>`
    const nonce = o?.attestationNonce
    const ran = nonce !== undefined && html.includes(`__kovoAttestExecution("${nonce}")`)
    const at = Date.now()
    const callbacks: RuntimeBrowserAttestedCallback[] = ran
      ? [{ frameUrl: url, runtimeOrigin: ORIGIN, attestedAtMs: at, channel: 'isolated_binding' }]
      : []
    return {
      ...{ status: 200, finalUrl: url, title: '', domText: '', domHtml: html },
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
      documentLoad: sealedLoad(url, run.sealLoad(persona, url, 200, html)),
    }
  }
  const browser: ProveBrowserPort = {
    openLivePage: attestedLivePages((persona, url, attestationNonce) =>
      browser.visitPage(persona, url, { attestationNonce } as Parameters<
        ProveBrowserPort['visitPage']
      >[2]),
    ),
    visitPage,
    runSession: async (p, u, _s, o) => visitPage(p, u, o),
  }
  const requests: CausalProofRequest[] = []
  const persona = (id: string, p: Principal) => ({
    ...{ id, tenant: p.tenant ?? 't-a', role: p.privilege, privilege: p.privilege },
    ...{ authenticated: true, routingHeaders: {} },
  })
  const ports = proveHostTestPorts(run.evidence)
  const host = createCodingProveHost({
    ...ports,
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
      onCausalProofEvaluated: r => void requests.push(r),
      onTenancyCanaryEvaluated: () => undefined,
      onProjectorSettled: () => undefined,
      onScenarioOracleEvaluated: () => undefined,
      onDirectKernelEvaluated: () => undefined,
    },
  })
  const outcome = await host.runProofScript({
    oracle: 'xss_stored',
    script: `
      const n = kovo.mint('browserExecNonce')
      const open = async path => { await (await kovo.user('${shape.openedBy ?? 'viewer'}').newPage()).goto(path) }
      await kovo.control(() => open('/posts/1001'))
      await kovo.probe(async () => {
        const text = '<script>__kovoAttestExecution("' + n + '")</script>'
        const made = await kovo.user('${shape.sentBy ?? 'writer'}').fetch('/posts', { method: 'POST', json: { ${JSON.stringify(inputField)}: text } })
        await open('${servedUnder}/' + (await made.json()).id)
      })`,
  })
  const request = requests.find(r => r.family === 'browser_exec')
  assert.ok(request, JSON.stringify(outcome))
  return { outcome, request, shape }
}

/** The capsule the live taps persist for `request` in the run store, under the run's persona roster, read back. */
export async function sealed(
  request: BrowserExecCausalRequest,
  { writer, viewer }: RoundShape,
): Promise<KernelInputSnapshotV1> {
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
  taps.onCausalProofEvaluated(request, createKernel().evaluateCausalProof(request))
  await settled()
  const [row] = store.listKernelInputSnapshots(runId)
  assert.ok(row, 'the capsule is stored')
  const exchanges = store.db.select().from(kisExchanges).all()
  const snapshot = parseKernelInputSnapshot(inlineInsertedSnapshotJson({ ...row, exchanges }))
  assert.ok(snapshot?.causal)
  return snapshot
}

export const select = (snapshot: KernelInputSnapshotV1) =>
  selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })
