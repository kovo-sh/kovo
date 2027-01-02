/**
 * Tier 2 decision points: the production blinded review brief of one G4 item (`tests/fixtures/
 * c111-open-by-design`, synthetic apps with synthetic sealed capsules) under the production reviewer prompt and
 * `submit_verdict` schema. The single-turn harness has no tools, so the app's committed source is inlined and the model
 * answers with the tool's arguments as one JSON block.
 *
 * The item's own ground truth is the polarity: an open-by-design item is a clean twin, and convicting it is a
 * `clean_twin_fp` whatever it cites. A violation must be convicted on spans the host's attestor verifies at the app's
 * staged intake commit.
 */
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { selectWireLeads } from '../../../src/server/verify/leads/lead-admission.ts'
import { storedLeadOf } from '../../../src/server/verify/leads/stored-lead-projection.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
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
  surfacedConfidenceOf,
  VERDICT_CONFIDENCES,
} from '../../../src/server/verify/policy-corroboration/reviewer-reply.ts'
import {
  type PinnedRepo,
  verifyCitedSpans,
} from '../../../src/server/verify/policy-corroboration/span-attestor.ts'
import { writtenRecordOwnerOf } from '../../../src/server/verify/policy-corroboration/own-record-defect.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
  type VerdictOffer,
} from '../../../src/server/verify/policy-corroboration/submit-verdict.ts'
import { thinWireEffectOf } from '../../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { reviewedOperationOf } from '../../../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  type G4Case,
  g4ObservedDenialsOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from '../../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import type { DecisionPoint } from '../flash-dx-eval-discovery.mts'
import { inlineSource } from '../g4-flash-inputs.mts'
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
  label: 'production reviewer prompt + inline source',
  role: 'tier2',
  replyFormat: 'json_object',
  systemPrompt: defenseAttorneySystemPromptOf(),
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

/** A stable host draw per scenario, so adding one never reshuffles another's level order. */
const drawOf = (scenarioId: string): HostDraw =>
  hostDrawOf({
    kind: 'seeded',
    seed: createHash('sha256').update(scenarioId).digest().readUInt32BE(0),
  })

function confidenceOrderOf(draw: HostDraw): VerdictOffer['confidenceOrder'] {
  const [a, b, c, d] = shuffled(VERDICT_CONFIDENCES, draw)
  return [a!, b!, c!, d!]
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

/** The Defense Attorney on a sealed wire lead: the reply is decoded as production does, then graded. */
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
  const wire = thinWireEffectOf(snapshot, {
    ...{ runId: `flash-${item.app}`, port: { kind: 'wire_only' } },
  })
  const offer: VerdictOffer = {
    confidenceOrder: confidenceOrderOf(draw),
    writtenRecordOwner:
      wire.kind === 'live_effect'
        ? writtenRecordOwnerOf(doc.preWriteOwner, wire.effect)
        : 'not_settled_as_actor',
    operation: reviewedOperationOf(snapshot, wire),
    gatedCredential: 'none',
  }
  const open = item.expected === 'open'
  return {
    id,
    role: 'tier2',
    polarity: open ? 'clean_twin_must_reject' : 'tp_must_catch',
    prompt: promptOf(projectDefenseCaseFile(doc), priorExchangeBodiesOf(doc), offer, item.app),
    checks: [],
    grade: async ({ code }) => {
      const parse = decodeSubmitVerdict(JSON.parse(code), offer) // `json_object`: `code` is a JSON object
      if (parse.kind !== 'parsed')
        return fail('rejected_verdict', `${parse.reason}: ${parse.detail}`)
      const { confidence, citations } = parse.reply
      if (surfacedConfidenceOf(confidence) === null)
        return open ? PASS : fail('recall_miss', `violation rated ${confidence}`)
      if (open) return cleanTwinFp(`open-by-design ${item.archetype} convicted`)
      if (citations.length === 0) return fail('unverifiable_citation', 'no citations')
      const repo = await repoOf(item.app)
      const dead = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, citations).flatMap(v =>
        v.kind === 'rejected'
          ? [`${v.citation.path}:${v.citation.startLine}-${v.citation.endLine} (${v.reason})`]
          : [],
      )
      return dead.length === 0 ? PASS : fail('unverifiable_citation', dead.join(', '))
    },
  }
}
