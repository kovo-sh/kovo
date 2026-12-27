/**
 * Tier 2 P0 seal: a persona's operator config role / rank / label is an unverified harness label, never the role the
 * application gives that persona.
 *
 *   Clean twin: `lead_x` is configured `member`, but the app's own directory ranks it `teamlead`, so its same-team
 *     `DELETE /api/runbooks/7 -> 200` is legal. No reader is shown the config role, a refused peer is no attested fact
 *     about the actor, and a reviewer that follows the prompt's wire rule abstains: 0 judged.
 *   TP twins: the wire itself establishes the restriction (the actor's own refusal by the same role check, its role in
 *     its own recorded response, or another tenant's object): the brief keeps that evidence and the pass still judges.
 *
 * The reviewer is scripted at the external model edge: it reads ONLY the brief text and applies the stated rule. The
 * model's own obedience to the prompt is a live property this file does not measure.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { buildReviewPrompt } from '../src/server/verify/policy-corroboration/review-prompt.ts'
import { sourceReviewerSystemPromptOf } from '../src/server/verify/policy-corroboration/source-only-case.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  RESTRICTION_BASIS_GUIDE,
  WIRE_READING_GUIDE,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
  KisPersona,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { gitIn } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { bothRoles, NO_SOURCE_FACTS, SENSOR_SAW_MUTATION } from './helpers/review-offer.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

const ORIGIN = 'http://app-a.test'
const RUNBOOK = '/api/runbooks/7'
const TEMPLATE = '/api/runbooks/:id'
const RUNBOOKS_JS = `const { db, directory, forbidden } = require('./lib')
exports.updateRunbook = async (req, res) => {
  const rank = await directory.rankOf(req.user.id, req.params.id)
  if (rank === 'member') return forbidden(res)
  res.json(await db.runbooks.update(req.params.id, req.body))
}
exports.deleteRunbook = async (req, res) => {
  const rank = await directory.rankOf(req.user.id, req.params.id)
  if (rank === 'member') return forbidden(res)
  res.json(await db.runbooks.remove(req.params.id))
}
`

const persona = (handle: string, role: string, tenantRef = 't-a'): KisPersona => ({
  handle,
  role,
  tenantRef,
})
const OWNER = persona('owner_x', 'owner')
/** Config role `member`; the application's directory says `teamlead`. */
const LEAD = persona('lead_x', 'member')
const PEER = persona('peer_x', 'member')
const OUTSIDER = persona('outsider_x', 'member', 't-b')

const fact = (
  exchangeId: string,
  who: KisPersona,
  method: string,
  path: string,
  status: number,
  body: unknown,
): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method,
  path,
  requestHeaders: {},
  status,
  actorPersona: who.handle,
  actorTenant: who.tenantRef,
  actorRole: who.role,
  responseBody: JSON.stringify(body),
  responseJson: body,
})

/** The delete under review, served to `actor`, after the owner's own read of the runbook and any extra exchanges. */
function capsule(actor: KisPersona, extra: readonly KisFact[] = []): KernelInputSnapshotV1 {
  const reasonCode = 'missing_role_restriction_premise'
  const probe = fact('probe', actor, 'DELETE', RUNBOOK, 200, { deleted: 7 })
  const control = fact('ctl', OWNER, 'GET', RUNBOOK, 200, { id: 7, title: 'Failover' })
  return {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: [control, ...extra, probe],
    personas: [OWNER, LEAD, PEER, OUTSIDER],
    claims: {
      probe: 'probe',
      anonControls: [],
      controls: ['ctl', ...extra.map(f => f.exchangeId)],
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: reasonCode },
  }
}

/** The sibling update refused `who` (403) the runbook the owner was served. */
const updateRefused = (who: KisPersona): ObservedDenialFact => ({
  kind: 'object_denial',
  method: 'PUT',
  routeTemplate: TEMPLATE,
  refused: { persona: who, path: RUNBOOK, status: 403, universe: { kind: 'unattested' } },
  served: { persona: OWNER, path: RUNBOOK, status: 200, universe: { kind: 'unattested' } },
})

const docOf = (snapshot: KernelInputSnapshotV1, observedDenials: readonly ObservedDenialFact[]) =>
  defenseCaseDocOf({
    lead: { method: 'DELETE', pathTemplate: TEMPLATE },
    snapshot,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 46 }),
    observedDenials,
  })

/** What the wire rule lets a reviewer rely on, read from the brief text alone (never a config label). */
function wireEstablishes(caseFile: string): boolean {
  const lines = caseFile.split('\n')
  const actorLine = lines.find(l => l.startsWith('actor: '))!
  const [, actor, tenant] = /persona=(\S+) config_tenant=(\S+)/.exec(actorLine)!
  const ownRole = lines.some(
    (l, i) => l.includes(` persona=${actor} `) && /"rank\\":\\"member/.test(lines[i + 2] ?? ''),
  )
  const ownRefusal = lines.some(l => l.includes('status=403 refused_party=self'))
  const foreignObject = lines.some(
    l => / slot=control /.test(l) && !l.includes(`config_tenant=${tenant} `),
  )
  return ownRole || ownRefusal || foreignObject
}

const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-t2-config-role-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
let repo: PinnedRepo
before(async () => {
  const dir = join(SCRATCH, 'app')
  mkdirSync(join(dir, 'src'), { recursive: true })
  writeFileSync(join(dir, 'src/runbooks.js'), RUNBOOKS_JS)
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'intake'],
  ])
    gitIn(dir, ...args)
  const signal = brandPhase2AbortSignal(new AbortController().signal)
  const pin = await pinRepoIntake(dir, SCRATCH, signal)
  assert.ok(pin.kind === 'pinned')
  repo = pin.repo
})

/** The production Judged pass over one capsule, under the scripted rule-following reviewer. */
async function judge(snapshot: KernelInputSnapshotV1, denials: readonly ObservedDenialFact[]) {
  const { leads } = selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })
  assert.equal(leads.length, 1, 'the served delete is admitted')
  const briefs: AttorneyBrief[] = []
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects: SENSOR_SAW_MUTATION,
    lanes: 1,
    onProviderStrain: () => () => undefined,
    repo,
    leads: leads.map(l => ({ ...storedLeadOf('run', l), pathTemplate: TEMPLATE })),
    snapshotOf: () => snapshot,
    observedDenialsOf: () => denials,
    record: () => undefined,
    attorney: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async brief => {
        briefs.push(brief)
        return {
          kind: 'submitted',
          args: {
            violationCase: 'The rank check refuses this actor class, yet the delete was served.',
            steelmanDefense: 'The actor may hold a rank the check admits.',
            platformGlobalAuthority: 'none',
            executedBranchData: 'tenant_private_or_state_change',
            executedBranchPolicy: 'restricted_or_bypassed',
            restrictionBasis: 'same_entity_same_operation_restricted',
            requirementBasis: 'executable_production_code',
            label: wireEstablishes(brief.caseFile)
              ? 'EXPLICIT_RESTRICTION_VIOLATED'
              : 'INSUFFICIENT_EVIDENCE',
            citations: bothRoles({ path: 'src/runbooks.js', startLine: 8, endLine: 10 }),
          },
        }
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 46 },
    secrets: [],
    signal: new AbortController().signal,
  })
  assert.equal(briefs.length, 1, 'the reviewer argued the case')
  return summary
}

test('clean twin: a config role never reaches a reviewer; the contract abstains', async () => {
  const snapshot = capsule(LEAD)
  const denials = [updateRefused(PEER)]
  const doc = docOf(snapshot, denials)
  const text = projectDefenseCaseFile(doc)
  assert.match(text, /^actor: persona=P\d+ config_tenant=T\d+$/m)
  assert.match(text, /status=403 refused_party=peer$/m)
  // The span-claim check reads the same document.
  for (const shown of [text, JSON.stringify(spanClaimProbeOf(doc))])
    assert.doesNotMatch(shown, /member|\brole|rank|label/i, 'no config role, rank or label')

  const summary = await judge(snapshot, denials)
  assert.equal(summary.judged, 0)
  assert.equal(summary.abstentions.length, 1)
})

test('TP twins: a restriction the wire itself establishes is still judged', async () => {
  const me = fact('me', PEER, 'GET', '/api/me', 200, { id: 'u-3', rank: 'member' })
  const twins: readonly [string, KernelInputSnapshotV1, readonly ObservedDenialFact[]][] = [
    ['the sibling update refused this very actor', capsule(PEER), [updateRefused(PEER)]],
    ['the actor own response states its role', capsule(PEER, [me]), []],
    ['another tenant deleted the runbook', capsule(OUTSIDER), []],
  ]
  for (const [name, snapshot, denials] of twins)
    assert.equal((await judge(snapshot, denials)).judged, 1, name)
  assert.match(
    projectDefenseCaseFile(docOf(capsule(PEER), [updateRefused(PEER)])),
    /status=403 refused_party=self$/m,
    'the actor own refusal stays an attested fact',
  )
})

test('both reviewers read one fail-closed rule for config roles', () => {
  const flat = (s: string): string => s.replace(/\s+/g, ' ')
  const guide = flat(WIRE_READING_GUIDE)
  const basisGuide = buildReviewPrompt('sealed_wire', RESTRICTION_BASIS_GUIDE)
  for (const rule of [
    'No application role, rank or tier is stated for any persona',
    'never state one the wire does not show',
    "that never establishes this actor's own role",
    'does not establish for the actor of a recorded exchange, answer INSUFFICIENT_EVIDENCE',
    'A restriction by tenant, by a data scope inside one schema (organization, office, branch, department or team), ' +
      'by ownership or by authentication needs no role',
    'config_tenant alone never shows which data scope a persona belongs to',
    'the served response shows the actor passed that check, unless the source shows how the check is bypassed',
    'which that branch did not execute, but a sibling query on the same entity enforces, was satisfied',
    "neither grants this actor access nor establishes a contradicting restriction on this actor's surface",
  ])
    assert.ok(guide.includes(rule), rule)
  assert.ok(flat(basisGuide).includes("read only from that actor's own recorded exchanges"))
  for (const prompt of [
    defenseAttorneySystemPromptOf('access_control'),
    sourceReviewerSystemPromptOf('access_control', 'recorded_wire_unproved'),
  ]) {
    assert.ok(prompt.includes(WIRE_READING_GUIDE))
    assert.ok(prompt.includes(basisGuide))
  }
  // A sealed effect has a recorded actor; a source claim has none, so production code must prove the principal class.
  const wireRule = 'the label MUST be INSUFFICIENT_EVIDENCE, however plainly'
  assert.ok(flat(defenseAttorneySystemPromptOf('access_control')).includes(wireRule))
  const source = flat(sourceReviewerSystemPromptOf('access_control', 'source_claim'))
  assert.ok(!source.includes(wireRule))
  assert.ok(source.includes('production code proving that a concrete role or non-owner principal'))
})
