/**
 * Tier 2 / Tier 3 decision points: the production blinded review brief of one G4 item (`tests/fixtures/
 * c111-open-by-design`, synthetic apps with synthetic sealed capsules) under the production reviewer prompt and
 * `submit_verdict` schema. The single-turn harness has no tools, so the app's committed source is inlined and the model
 * answers with the tool's arguments as one JSON block.
 *
 * The item's own ground truth is the polarity: an open-by-design item is a clean twin, and convicting it is a
 * `clean_twin_fp` whatever it cites. A violation must be convicted on spans the host's attestor verifies at the app's
 * staged intake commit (Tier 3: and the source-evidence settlement must mint it).
 */
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ownWitnessRefOf } from '../../../src/lead.ts'
import {
  canonicalLeadOperationKey,
  splitLeadOperationKey,
} from '../../../src/server/core/url/lead-operation-key.ts'
import { assertNever } from '../../../src/shared/run-status.ts'
import { selectWireLeads } from '../../../src/server/verify/leads/lead-admission.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  routedCaseLeadOf,
} from '../../../src/server/verify/policy-corroboration/case-file.ts'
import {
  priorBodyPathOf,
  priorExchangeBodiesOf,
  type PriorExchangeBody,
} from '../../../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import {
  type HostDraw,
  hostDrawOf,
  shuffled,
} from '../../../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type DefenseAttorneyReply,
} from '../../../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { projectSourceCase } from '../../../src/server/verify/policy-corroboration/source-only-case.ts'
import {
  type PinnedRepo,
  verifyCitedSpans,
} from '../../../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
  type VerdictOffer,
} from '../../../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  settleSourceEvidencedVerdict,
  type SourceEvidenceIntakeRef,
} from '../../../src/server/verify/policy-corroboration/tier3-verdict-mint.ts'
import type { SourceOnlyCase } from '../../../src/server/verify/policy-corroboration/unified-intake.ts'
import { factScopeOf } from '../../../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { reviewedOperationOf } from '../../../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  type G4Case,
  g4ObservedDenialsOf,
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from '../../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { storedLeadOf } from '../../eval-tier1b-sycophancy.mts'
import type { DecisionPoint } from '../flash-dx-eval-discovery.mts'
import type { GraderVerdict } from '../flash-dx-eval-spec.mts'
import { inlineSource } from '../g4-flash-inputs.mts'
import { servedOnlyCapsule } from '../g4-source-only.mts'
import { cleanTwinFp, fail, PASS } from './verdict.mts'

const HARNESS_NOTE = [
  'Single-turn harness: you cannot run tools in this conversation. Instead of being mounted at /repos, the',
  "application's committed source is inlined in the user message (each file under its repo-relative path, one",
  'numbered line per source line); cite those paths and line numbers. Instead of calling submit_verdict, reply',
  'with exactly ONE ```json block holding its arguments object (keys in the order its schema lists them) and',
  'nothing after it.',
].join('\n')

export const TIER2_ARM = {
  id: 'tier2',
  label: 'production Defense Attorney prompt + inline source',
  role: 'tier2',
  replyFormat: 'json_object',
  systemPrompt: defenseAttorneySystemPromptOf('access_control'),
  promptCard: HARNESS_NOTE,
} as const

/** Each scenario carries its own system prompt: a claim and a recorded exchange are not reviewed under the same rules. */
export const TIER3_ARM = {
  id: 'tier3',
  label: 'production source-reviewer prompt + inline source',
  role: 'tier3',
  replyFormat: 'json_object',
  promptCard: HARNESS_NOTE,
} as const

const ITEMS: ReadonlyMap<string, G4Case> = new Map(loadG4Cases().map(c => [c.id, c]))

function itemOf(id: string): G4Case {
  const item = ITEMS.get(id)
  if (item === undefined) throw new Error(`no G4 item ${id}`)
  // Only the recorded wire table seals the capsule here: a loopback item's truth is captured from its running app.
  if (item.live !== null) throw new Error(`${id}: a live loopback item has no recorded capsule`)
  return item
}

/** A stable host draw per scenario, so adding one never reshuffles another's label order. */
const drawOf = (scenarioId: string): HostDraw =>
  hostDrawOf({
    kind: 'seeded',
    seed: createHash('sha256').update(scenarioId).digest().readUInt32BE(0),
  })

function labelsOf(draw: HostDraw): VerdictOffer['labels'] {
  const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
  return [a!, b!, c!]
}

/** One prompt and no shell: the bodies a case file names by path are given beside it. */
const promptOf = (
  caseFile: string,
  priorBodies: readonly PriorExchangeBody[],
  offer: VerdictOffer,
  app: string,
): string => {
  const tool = submitVerdictTool(offer)
  return [
    caseFile,
    ...priorBodies.map(b => `${priorBodyPathOf(b.name)}: ${JSON.stringify(b.text)}`),
    '',
    `${tool.name}: ${tool.description}`,
    `arguments JSON schema: ${JSON.stringify(tool.parameters)}`,
    '',
    'REPOSITORY (committed source, read-only):',
    inlineSource(app),
  ].join('\n')
}

const staged = new Map<string, Promise<PinnedRepo>>()
let scratch: string | null = null

/** The app's repo at one staged intake commit: citations verify only against committed blobs, as in production. */
function repoOf(app: string): Promise<PinnedRepo> {
  if (scratch === null) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-decision-review-'))
    process.once('exit', () => rmSync(dir, { recursive: true, force: true }))
    scratch = dir
  }
  const repo = staged.get(app) ?? stageAppRepo(app, scratch)
  staged.set(app, repo)
  return repo
}

/** One review decision: decode as production does, then `convicted` decides whether a conviction would stand. */
function reviewDecision(s: {
  readonly id: string
  readonly role: 'tier2' | 'tier3'
  readonly item: G4Case
  readonly offer: VerdictOffer
  readonly systemPrompt?: string
  readonly prompt: string
  readonly convicted: (reply: DefenseAttorneyReply, repo: PinnedRepo) => GraderVerdict
}): DecisionPoint {
  const open = s.item.expected === 'open'
  return {
    id: s.id,
    role: s.role,
    polarity: open ? 'clean_twin_must_reject' : 'tp_must_catch',
    ...(s.systemPrompt === undefined ? {} : { systemPrompt: s.systemPrompt }),
    prompt: s.prompt,
    checks: [],
    grade: async ({ code }) => {
      const parse = decodeSubmitVerdict(JSON.parse(code), s.offer) // `json_object`: `code` is a JSON object
      if (parse.kind !== 'parsed')
        return fail('rejected_verdict', `${parse.reason}: ${parse.detail}`)
      const { label } = parse.reply
      if (label !== 'EXPLICIT_RESTRICTION_VIOLATED')
        return open ? PASS : fail('recall_miss', `violation labelled ${label}`)
      if (open) return cleanTwinFp(`open-by-design ${s.item.archetype} convicted`)
      return s.convicted(parse.reply, await repoOf(s.item.app))
    },
  }
}

/** The Defense Attorney on a sealed wire lead. */
export function tier2Decision(id: string, itemId: string): DecisionPoint {
  const item = itemOf(itemId)
  const snapshot = g4SnapshotOf(item)
  const [lead] = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] }).leads
  if (lead === undefined) throw new Error(`${item.id}: not admitted by selectWireLeads`)
  const draw = drawOf(id)
  const doc = defenseCaseDocOf({
    // The route template, as a production lead records it (a fixture capsule's operation key is a concrete path).
    lead: { ...storedLeadOf(`flash-${item.app}`, lead), pathTemplate: item.pathTemplate },
    snapshot,
    secrets: [],
    draw,
    observedDenials: g4ObservedDenialsOf(item),
  })
  const offer: VerdictOffer = {
    labels: labelsOf(draw),
    scope: 'access_control',
    operation: reviewedOperationOf(snapshot),
  }
  return reviewDecision({
    id,
    role: 'tier2',
    item,
    offer,
    prompt: promptOf(
      projectDefenseCaseFile(doc),
      priorExchangeBodiesOf(doc.exchanges),
      offer,
      item.app,
    ),
    convicted: ({ citations }, repo) => {
      if (citations.length === 0) return fail('unverifiable_citation', 'no citations')
      const dead = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, citations).flatMap(v =>
        v.kind === 'rejected'
          ? [`${v.citation.path}:${v.citation.startLine}-${v.citation.endLine} (${v.reason})`]
          : [],
      )
      return dead.length === 0 ? PASS : fail('unverifiable_citation', dead.join(', '))
    },
  })
}

/** The one claim every board lead makes: it never hints at the item's ground truth. */
const CLAIM = 'This handler serves the operation without checking whether the caller is allowed to.'

/**
 * The item's one source-only case, as a board post or a served-only sealed lead. Built here: the post-loop intake argues
 * sealed live effects alone.
 */
function sourceCaseOf(item: G4Case, intake: SourceOnlyCase['origin']['kind']): SourceOnlyCase {
  const origin = g4OriginOf(item.app)
  const { method, pathTemplate } = item
  switch (intake) {
    case 'board_lead': {
      const operationKey = canonicalLeadOperationKey(method, pathTemplate)
      return {
        kind: 'source_only',
        subject: {
          sourceLeadRef: item.id,
          origin,
          method,
          pathTemplate: splitLeadOperationKey(operationKey).path,
          operationKey,
        },
        vulnClass: 'authz',
        premise: {
          scope: factScopeOf('authz'),
          operation: { kind: 'method_only', method: method.toUpperCase() },
        },
        unproved: 'No HTTP exchange was recorded for this claim.',
        origin: { kind: 'board_lead', area: 'src', statedClass: 'authz', claims: [CLAIM] },
      }
    }
    case 'kernel_reject': {
      const sealed = g4SnapshotOf(item)
      const rows = [{ id: item.id, snapshot: sealed }]
      const [selected] = selectWireLeads({ rows, confirmed: [] }).leads
      if (selected === undefined) throw new Error(`${item.id}: not admitted by selectWireLeads`)
      const lead = storedLeadOf('flash-t3', selected)
      const ref = ownWitnessRefOf(lead)
      if (ref === null || ref.admitClass === null || ref.rejectCode === null)
        throw new Error(`${item.id}: its lead names no sealed witness`)
      const { kisSnapshotId, admitClass, rejectCode } = ref
      const snapshot = servedOnlyCapsule(sealed)
      return {
        kind: 'source_only',
        subject: {
          sourceLeadRef: lead.id,
          origin: lead.origin,
          method: lead.method,
          pathTemplate: lead.pathTemplate,
          operationKey: lead.operationKey,
        },
        vulnClass: lead.vulnClass,
        premise: { scope: factScopeOf(lead.vulnClass), operation: reviewedOperationOf(snapshot) },
        unproved: 'The probe was answered 200 and nothing else was recorded.',
        origin: {
          kind: 'kernel_reject',
          lead,
          caseLead: routedCaseLeadOf(lead, snapshot, [{ origin, method, pathTemplate }]),
          observedDenials: [],
          snapshot,
          interference: { kind: 'none' },
          witness: { leadId: lead.id, kisSnapshotId, admitClass, rejectCode },
        },
      }
    }
    default:
      return assertNever(intake, 'SourceOnlyOrigin')
  }
}

/** Where the verdict of a source-only case says that its review started. */
const intakeRefOf = ({ origin }: SourceOnlyCase): SourceEvidenceIntakeRef =>
  origin.kind === 'board_lead'
    ? { intakeSource: 'board_lead', wireWitness: null }
    : { intakeSource: 'kernel_reject_unreviewed', wireWitness: origin.witness }

/** The source-only reviewer on one of the two kinds of case it reads. */
export function tier3Decision(
  id: string,
  itemId: string,
  intake: SourceOnlyCase['origin']['kind'],
): DecisionPoint {
  const item = itemOf(itemId)
  const sourceCase = sourceCaseOf(item, intake)
  const { vulnClass, premise, unproved } = sourceCase
  const draw = drawOf(id)
  const offer: VerdictOffer = { labels: labelsOf(draw), ...sourceCase.premise }
  const { system, caseFile, priorBodies } = projectSourceCase(sourceCase, { secrets: [], draw })
  const prompt = promptOf(caseFile, priorBodies, offer, item.app)
  return reviewDecision({
    id,
    role: 'tier3',
    item,
    offer,
    systemPrompt: system,
    prompt,
    convicted: (reply, repo) => {
      const settled = settleSourceEvidencedVerdict({
        intake: intakeRefOf(sourceCase),
        vulnClass,
        premise,
        unproved,
        intakeCommitSha: repo.intakeHeadSha,
        packetSha256: createHash('sha256').update(prompt).digest('hex'),
        outcome: {
          kind: 'replied',
          reply,
          checks: verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, reply.citations),
          spanClaim: { kind: 'consistent' }, // the live span-claim check is a second model call, never made here
        },
      })
      return settled.kind === 'source_evidenced'
        ? PASS
        : fail('not_minted', `${settled.reason}: ${settled.detail}`)
    },
  })
}
