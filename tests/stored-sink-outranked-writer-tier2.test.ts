/**
 * A privileged writer's stored script that ran in a higher-ranked viewer's browser (<5s, no Chromium). Every round is the
 * real `CodingProveHost` settling a real kernel evaluation, saved by the live KIS taps and read back by the lead selector;
 * only the target app and its browser are in-memory fakes.
 *   - Tier 1 still rejects the round (`xss_stored_privileged_writer`);
 *   - an outranked writer opens one `structural_block` lead; an equal, higher, unranked or other-tenant one opens none;
 *   - a clean twin that fired, or an execution the host did not seal, opens none.
 *
 * GAP, pinned below: no reviewer is asked about the lead yet. `browser_exec` claims a sink, and `thin-wire-effect.ts` mints
 * a live effect for a claim on state alone, so the intake excludes the lead. The verdict facts also hold no basis for an
 * escaping defect, so a conviction on the viewer's page load is rejected.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import type { PersonaPrivilege } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type {
  RuntimeBrowserAttestedCallback,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createKernel,
  type BrowserExecCausalRequest,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { DEFENSE_ATTORNEY_LABELS } from '../src/server/verify/policy-corroboration/verdict.ts'
import { reviewedOperationOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { liveKisTapsOver } from './helpers/live-kis-taps.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { bothRoles, NO_SOURCE_FACTS, offerOf, WIRE_ONLY } from './helpers/review-offer.ts'

const ORIGIN = 'http://127.0.0.1:9'
const CODE = 'xss_stored_privileged_writer'

interface Principal {
  readonly privilege: PersonaPrivilege | null
  readonly tenant?: string
}
interface RoundShape {
  readonly writer: Principal
  readonly viewer: Principal
}

/** One stored round on the real host: its outcome, and the kernel request it settled. */
async function settledRound({ writer, viewer }: RoundShape) {
  const posts = new Map([['1001', 'plain post']])
  const send = async (_persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    if (req.method !== 'POST') return { status: 404, headers: {}, body: '' }
    const id = String(1000 + 2 * posts.size)
    posts.set(id, String((JSON.parse(String(req.body)) as { text?: unknown }).text ?? ''))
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
      const open = async id => { await (await kovo.user('viewer').newPage()).goto('/posts/' + id) }
      await kovo.control(() => open(1001))
      await kovo.probe(async () => {
        const text = '<script>__kovoAttestExecution("' + n + '")</script>'
        const made = await kovo.user('writer').fetch('/posts', { method: 'POST', json: { text } })
        await open((await made.json()).id)
      })`,
  })
  const request = requests.find(r => r.family === 'browser_exec')
  assert.ok(request, JSON.stringify(outcome))
  return { outcome, request, shape: { writer, viewer } }
}

/** The capsule the live taps persist for `request`, under the run's persona roster. */
async function sealed(
  request: BrowserExecCausalRequest,
  { writer, viewer }: RoundShape,
): Promise<KernelInputSnapshotV1> {
  const rows: string[] = []
  const resolved = (p: Principal) =>
    ({ tenantRef: p.tenant ?? 't-a', privilege: p.privilege }) as unknown as ResolvedPersona
  const { taps, settled } = liveKisTapsOver(
    {
      insertKernelInputSnapshot: row => {
        rows.push(inlineInsertedSnapshotJson(row))
        return { ...row, id: 'kis-1', attemptIndex: 1, createdAt: new Date(0).toISOString() }
      },
    },
    new Map([
      ['writer', resolved(writer)],
      ['viewer', resolved(viewer)],
    ]),
  )
  taps.onCausalProofEvaluated(request, createKernel().evaluateCausalProof(request))
  await settled()
  const snapshot = parseKernelInputSnapshot(rows[0]!)
  assert.ok(snapshot?.causal)
  assert.equal(snapshot.failedStage, CODE)
  return snapshot
}

const select = (snapshot: KernelInputSnapshotV1) =>
  selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })

/** The round of `shape`, rejected by Tier 1, and what the selector makes of it. */
async function rejectedRound(shape: RoundShape) {
  const { outcome, request } = await settledRound(shape)
  assert.equal(outcome.confirmed, false, 'Tier 1 stays rejected')
  assert.match(JSON.stringify(outcome), new RegExp(CODE))
  assert.ok(request.family === 'browser_exec')
  const snapshot = await sealed(request, shape)
  return { request, snapshot, selection: select(snapshot) }
}

const OUTRANKED: RoundShape = { writer: { privilege: 'admin' }, viewer: { privilege: 'owner' } }

test('an outranked privileged writer stays rejected in Tier 1 and opens one sealed Tier 2 lead', async () => {
  const { selection } = await rejectedRound(OUTRANKED)
  assert.deepEqual(
    selection.leads.map(l => [l.admitClass, l.oracle, l.reasonCode, l.kisSnapshotId]),
    [['structural_block', 'browser_exec', CODE, 'kis-1']],
  )
  assert.deepEqual(selection.wireVetoes, [])
  // The code alone, with no capsule beside it, is the hard drop it always was.
  assert.equal(classifyKernelRejectCode(CODE), 'refuted')
})

test('an equal, higher, unranked or other-tenant pair opens no lead', async () => {
  const pairs: readonly RoundShape[] = [
    { writer: { privilege: 'owner' }, viewer: { privilege: 'owner' } },
    { writer: { privilege: 'owner' }, viewer: { privilege: 'member' } },
    { writer: { privilege: 'admin' }, viewer: { privilege: null } },
    { writer: { privilege: 'admin' }, viewer: { privilege: 'owner', tenant: 't-b' } },
  ]
  for (const shape of pairs) {
    const { selection } = await rejectedRound(shape)
    assert.equal(selection.leads.length, 0, JSON.stringify(shape))
    assert.deepEqual(Object.fromEntries(selection.drops), { reject_class_not_admissible: 1 })
  }
})

test('a fired clean twin or an unsealed execution opens no lead', async () => {
  const { request } = await rejectedRound(OUTRANKED)
  assert.ok(request.delivery === 'authorized_stored_write')
  const { sinkCustody } = request
  const { probe, twin, mint } = sinkCustody
  // Each edit keeps the kernel's `xss_stored_privileged_writer` code: the veto runs before the clean-twin checks.
  const defects: Readonly<Record<string, Partial<typeof sinkCustody>>> = {
    'the clean twin fired': { twin: { ...twin, bindingInvoked: true } },
    'the clean twin attested the nonce': { twin: { ...twin, witnesses: probe.witnesses } },
    'no binding was installed in the clean twin': { twin: { ...twin, bindingInstalled: false } },
    'the clean twin is the probe visit': { twin: { ...twin, navigationId: probe.navigationId } },
  }
  for (const [name, defect] of Object.entries(defects)) {
    const edited: BrowserExecCausalRequest = {
      ...request,
      sinkCustody: { ...sinkCustody, ...defect },
    }
    assert.equal(select(await sealed(edited, OUTRANKED)).leads.length, 0, name)
  }
  // An execution the host did not seal is refused under its own code, and opens no lead either.
  const unsealed: Readonly<Record<string, typeof probe>> = {
    'the binding never ran': { ...probe, bindingInvoked: false },
    'another nonce ran': {
      ...probe,
      witnesses: probe.witnesses.map(w => ({ ...w, nonce: `${mint.nonce}x` })),
    },
    'another origin ran it': {
      ...probe,
      witnesses: probe.witnesses.map(w => ({ ...w, origin: 'null' })),
    },
  }
  const good = await sealed(request, OUTRANKED)
  assert.equal(select(good).leads.length, 1)
  for (const [name, edited] of Object.entries(unsealed)) {
    const causal = { ...request, sinkCustody: { ...sinkCustody, probe: edited } }
    const snapshot = { ...good, causal } as KernelInputSnapshotV1
    assert.equal(select(snapshot).leads.length, 0, name)
  }
})

test('the prompt states the stored-script standard once, for both labels', () => {
  const prompt = defenseAttorneySystemPromptOf().replace(/\s+/g, ' ')
  const rule = /STORED SCRIPT\. ([^]*?) CREATES\./.exec(prompt)?.[1]
  assert.ok(rule)
  assert.equal(prompt.split('STORED SCRIPT.').length, 2)
  const [convict, acquit, ...more] = rule.split(/(?<=\.) /)
  assert.deepEqual(more, [])
  assert.match(convict!, /EXPLICIT_RESTRICTION_VIOLATED if .*accidental escaping defect/)
  assert.match(acquit!, /INTENTIONALLY_OPEN_OR_UNSPECIFIED if .*intentional HTML.*editor/)
})

test('review contract: an intended editor acquits; the lead and an escaping conviction still stop short', async () => {
  const { snapshot, selection } = await rejectedRound(OUTRANKED)
  const lead = storedLeadOf('run', selection.leads[0]!)
  const caseFile = projectDefenseCaseFile(
    defenseCaseDocOf({
      ...{ lead, snapshot, secrets: [], observedDenials: [] },
      draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
    }),
  )
  assert.doesNotMatch(caseFile, /privileged|admin|owner|xss_/i, 'no config role, no prior judgment')

  const offer = offerOf(DEFENSE_ATTORNEY_LABELS as Parameters<typeof offerOf>[0], {
    operation: reviewedOperationOf(snapshot),
    conflictingDenials: [],
  })
  const reply = {
    violationCase: 'The page writes the stored text into its markup without encoding it.',
    steelmanDefense: 'The field may be an editor in which trusted managers author markup.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    requirementBasis: 'executable_production_code',
    restrictionBasis: 'none',
    citations: bothRoles({ path: 'src/posts.js', startLine: 3, endLine: 5 }),
  }
  const editor = {
    ...{ ...reply, executedBranchPolicy: 'explicitly_open_branch' },
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  }
  assert.equal(decodeSubmitVerdict(editor, offer).kind, 'parsed')
  // GAP: no `restrictionBasis` describes an escaping defect, so the honest conviction is rejected.
  const escaping = {
    ...{ ...reply, executedBranchPolicy: 'restricted_or_bypassed' },
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
  }
  const decoded = decodeSubmitVerdict(escaping, offer)
  assert.ok(decoded.kind === 'fact_rejected', decoded.kind)
  assert.equal(decoded.reason, 'restriction_contradicts_restriction_basis')

  // GAP: a sink claim has no live effect in `thin-wire-effect.ts`, so the intake asks no reviewer.
  const [intake] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, snapshot)]),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(intake?.kind === 'excluded', intake?.kind)
  assert.equal(intake.reason, 'unwitnessed_source_only')
})
