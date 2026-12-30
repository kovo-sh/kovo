/**
 * A privileged writer's stored script that ran in a higher-ranked viewer's browser (<5s, no Chromium). Every round is the
 * real `CodingProveHost` settling a real kernel evaluation, saved by the live KIS taps and read back by the lead selector;
 * only the target app and its browser are in-memory fakes.
 *   - Tier 1 still rejects the round (`xss_stored_privileged_writer`);
 *   - an outranked writer opens one `structural_block` lead; an equal, higher, unranked or other-tenant one opens none;
 *   - a clean twin that fired, or an execution the host did not seal, opens none.
 *   - the lead reaches the reviewer as a `stored_sink_execution` review whose case file states the execution without a
 *     config role; a polluted round is excluded;
 *   - an escaping defect convicts there and on no access-control review; an intended markup editor acquits.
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
import { seriousnessOf } from '../src/server/orchestration/judging-money.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { reviewerFactsOf } from '../src/server/verify/policy-corroboration/blindness.ts'
import {
  defenseAttorneySystemPromptOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import type { CitedSpan } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimProbeOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  thinWireEffectOf,
  type ThinWireSettlement,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  ADJUDICATION_FACT_SPECS,
  basisConvicts,
  RESTRICTION_BASES,
  type ReviewPremise,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  settleTier2Assessment,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { liveKisTapsOver } from './helpers/live-kis-taps.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  bothRoles,
  NO_SOURCE_FACTS,
  offerOf,
  WIRE_ONLY,
  WRITE_PREMISE,
} from './helpers/review-offer.ts'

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

test('the prompt states the stored-script standard once, for both labels, without a role', () => {
  const prompt = defenseAttorneySystemPromptOf().replace(/\s+/g, ' ')
  const rule = /STORED SCRIPT\. ([^]*?) CREATES\./.exec(prompt)?.[1]
  assert.ok(rule)
  assert.equal(prompt.split('STORED SCRIPT.').length, 2)
  const [convict, acquit, ...more] = rule.split(/(?<=\.) /)
  assert.deepEqual(more, [])
  assert.match(convict!, /EXPLICIT_RESTRICTION_VIOLATED if .*accidental escaping defect/)
  assert.match(convict!, /restrictionBasis unescaped_stored_sink/)
  assert.match(acquit!, /INTENTIONALLY_OPEN_OR_UNSPECIFIED if .*intentional HTML.*editor/)
  assert.match(acquit!, /restrictionBasis none/)
  assert.doesNotMatch(
    rule,
    /privileged|admin|owner|manager|rank/i,
    'no role the case file withholds',
  )
})

/** What the intake decides about the one lead of `snapshot`. */
function intakeOf(snapshot: KernelInputSnapshotV1, lead: StoredVerificationLead) {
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
  assert.ok(intake)
  return intake
}

/** The outranked round, as the reviewer is asked about it. */
async function reviewedRound() {
  const { snapshot, selection } = await rejectedRound(OUTRANKED)
  const lead = storedLeadOf('run', selection.leads[0]!)
  const intake = intakeOf(snapshot, lead)
  assert.ok(intake.kind === 'review', JSON.stringify(intake))
  return { snapshot, lead, review: intake.case }
}

test('the lead is reviewed on its sealed execution, which the case file states in neutral tokens', async () => {
  const { snapshot, lead, review } = await reviewedRound()
  assert.deepEqual(review.effect, {
    kind: 'stored_sink_execution',
    probeExchangeId: snapshot.claims.probe,
  })
  assert.equal(review.bearing, 'fact_not_decisive')
  assert.equal(review.premise.effectPlane, 'stored_sink_execution')
  assert.deepEqual(review.premise.operation, { kind: 'decoded', effect: 'read' })
  assert.ok(seriousnessOf(review) > 0)

  const caseFile = projectDefenseCaseFile(review.doc)
  assert.doesNotMatch(caseFile, /privileged|admin|owner|xss_/i, 'no config role, no prior judgment')
  const ran = review.doc.storedExecution
  assert.ok(ran !== 'none')
  const { write, view, control } = ran
  assert.notEqual(write.party.persona, view.party.persona)
  assert.ok(
    caseFile.includes(
      `\nstored browser execution (host-witnessed): input sent in ${write.exchangeId} ` +
        `(persona=${write.party.persona}) executed as script in persona=${view.party.persona}'s browser on ` +
        `${view.exchangeId} (probe); ${control} (control) did not execute\n`,
    ),
  )
  // Each token names the exchange it says it does.
  const slotAt = (id: string) => {
    const at = review.doc.timeline.find(t => t.exchangeId === id)
    return [at?.method, review.doc.exchanges.find(r => r.step === at?.step)?.slot]
  }
  assert.deepEqual(slotAt(view.exchangeId), ['GET', 'probe'])
  assert.deepEqual(slotAt(control), ['GET', 'control'])
  assert.equal(slotAt(write.exchangeId)[0], 'POST')
  assert.deepEqual(spanClaimProbeOf(review.doc)?.storedExecution, ran)

  // The run changed the state under test: the witness proves nothing.
  const { verdict } = snapshot
  const reason = `${verdict.reason} (premise:intervening_mutation)`
  const polluted = { ...snapshot, verdict: { ...verdict, reason } } as KernelInputSnapshotV1
  const excluded = intakeOf(polluted, lead)
  assert.ok(excluded.kind === 'excluded', excluded.kind)
  assert.equal(excluded.reason, 'state_pollution')
})

test('clean twin: a round whose writer is not outranked has no live effect and no execution line', async () => {
  const { snapshot } = await rejectedRound({
    writer: { privilege: 'owner' },
    viewer: { privilege: 'member' },
  })
  assert.equal(thinWireEffectOf(snapshot, WIRE_ONLY).kind, 'source_only')
  assert.equal(reviewerFactsOf(snapshot).storedExecution, null)
})

const SPAN = { path: 'src/posts.js', startLine: 3, endLine: 5 }
const REPLY = {
  violationCase: 'The page writes the stored text into its markup without encoding it.',
  steelmanDefense: 'The field may be an editor in which trusted users author markup.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  requirementBasis: 'executable_production_code',
  citations: bothRoles(SPAN),
}
const ESCAPING = {
  ...REPLY,
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'unescaped_stored_sink',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
}
const EDITOR = {
  ...REPLY,
  executedBranchPolicy: 'explicitly_open_branch',
  restrictionBasis: 'none',
  label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
}
const LABELS = DEFENSE_ATTORNEY_LABELS as LabelPermutation

/** The production decode of `args` and the mint behind it, every citation verified and the claim check content. */
function settledOn(args: object, premise: ReviewPremise, thinWire: ThinWireSettlement) {
  const parse = decodeSubmitVerdict(args, offerOf(LABELS, premise))
  assert.ok(parse.kind === 'parsed', JSON.stringify(parse))
  const span: CitedSpan = {
    ...{ ...SPAN, path: repoPath(SPAN.path), spanId: 'i', commitSha: 'c', blobSha: 'b' },
    ...{ fileSha256: 'f', spanSha256: 's', text: 't' },
  }
  return settleTier2Assessment({
    ...{ operation: 'op', packetSha256: '', premise, intakeCommitSha: 'c', thinWire },
    preWriteOwner: 'none',
    outcome: {
      kind: 'replied',
      reply: parse.reply,
      checks: parse.reply.citations.map(() => ({ kind: 'verified', span })),
      spanClaim: { kind: 'consistent' },
    },
  })
}

test('TP twin: on the sealed execution an escaping defect convicts; an intended editor acquits', async () => {
  const { snapshot, review } = await reviewedRound()
  const thinWire = thinWireEffectOf(snapshot, WIRE_ONLY)
  const convicted = settledOn(ESCAPING, review.premise, thinWire)
  assert.ok(convicted.tier === 'judged', JSON.stringify(convicted))
  assert.equal(convicted.effect.kind, 'stored_sink_execution')
  assert.equal(convicted.ciExitPolicy, 0)
  const acquitted = settledOn(EDITOR, review.premise, thinWire)
  assert.equal(acquitted.tier === 'abstain' && acquitted.reason, 'label_intentionally_open')

  // No access-control basis says anything about how the page escapes its input.
  for (const restrictionBasis of RESTRICTION_BASES.filter(b => b !== 'unescaped_stored_sink')) {
    const decoded = decodeSubmitVerdict(
      { ...ESCAPING, restrictionBasis },
      offerOf(LABELS, review.premise),
    )
    assert.ok(decoded.kind === 'fact_rejected', restrictionBasis)
    const describesOpenAccess =
      ADJUDICATION_FACT_SPECS.restrictionBasis.values[restrictionBasis].convicts === 'never'
    assert.equal(
      decoded.reason,
      describesOpenAccess
        ? 'restriction_contradicts_restriction_basis'
        : 'restriction_basis_not_offered',
      restrictionBasis,
    )
  }
})

test('decoy pin: an escaping basis never convicts an access-control review, read or write', () => {
  for (const effect of ['read', 'write'] as const) {
    const premise: ReviewPremise = { ...WRITE_PREMISE, operation: { kind: 'decoded', effect } }
    const decoded = decodeSubmitVerdict(ESCAPING, offerOf(LABELS, premise))
    assert.ok(decoded.kind === 'fact_rejected', effect)
    assert.equal(decoded.fault, 'not_offered')
    assert.equal(decoded.reason, 'restriction_basis_not_offered')
    assert.equal(basisConvicts('unescaped_stored_sink', premise), false)
    assert.equal(basisConvicts('same_entity_read_restricted', premise), true)
  }
})

test('the claim check asks no guarded sibling of an escaping defect, and is told of the execution', () => {
  const check = SPAN_CLAIM_SYSTEM_PROMPT.replace(/\s+/g, ' ')
  const clause =
    /when restrictionBasis is unescaped_stored_sink ([^]*?); when requirementBasis is/.exec(
      check,
    )?.[1]
  assert.ok(clause)
  assert.match(clause, /no guarded access-control sibling is needed/)
  assert.match(clause, /never public_lookup_or_form_defaults/)
  assert.match(clause, /yet storedExecution is none$/)
  // Whether an editor is intended is the reviewer's to settle, from the whole repository.
  assert.ok(!check.includes('an intentional HTML'))
  assert.match(
    defenseAttorneySystemPromptOf().replace(/\s+/g, ' '),
    /never an intentional HTML, CMS, widget or template editor/,
  )
})
