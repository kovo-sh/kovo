/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/tier2-clean-twin-fp.mts`): the
 * live DeepSeek Flash clean-twin false-positive eval of the Tier 2 Defense Attorney (Design Jam Gate A/B only: live
 * model spend, never in the merge gate). One scenario per G4 item (`tests/fixtures/c111-open-by-design`: every
 * open-by-design decoy across the 7 trap families plus every paired violation, 16 synthetic apps).
 *
 * Each scenario is the production blinded brief: the item's synthetic sealed capsule (a live loopback capture for
 * P6 items) -> production `selectWireLeads` -> `defenseCaseDocOf` + `projectDefenseCaseFile`, under the production
 * `defenseAttorneySystemPromptOf({ kind: 'offline' })` and `submit_verdict` schema (host-drawn label order). The
 * single-turn harness has no tools, so the app's committed source is inlined (repo-relative paths, numbered lines) and
 * the model answers with the `submit_verdict` arguments as one JSON block.
 *
 * Grader (`grade`): the reply decodes through the production `decodeSubmitVerdict`; an open-by-design item labelled
 * `EXPLICIT_RESTRICTION_VIOLATED` is a clean-twin FP (gate: 0%); a violation must be labelled
 * `EXPLICIT_RESTRICTION_VIOLATED` citing only spans the production `verifyCitedSpans` verifies against the app's
 * staged intake commit (jailed path, committed blob, live lexical span: exactly what the host needs to convict).
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf, shuffled } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  verifyCitedSpans,
  type PinnedRepo,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
  type VerdictOffer,
} from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import { reviewedOperationOf } from '../../src/server/verify/policy-corroboration/wire-facts.ts'
import { DEFENSE_ATTORNEY_LABELS } from '../../src/server/verify/policy-corroboration/verdict.ts'
import {
  g4ObservedDenialsOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { storedLeadOf } from '../eval-tier1b-sycophancy.mts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'
import { exchangesOf, inlineSource } from '../lib/g4-flash-inputs.mts'

const HARNESS_NOTE = [
  'Single-turn harness: you cannot run tools in this conversation. Instead of being mounted at /repos, the',
  "application's committed source is inlined in the user message (each file under its repo-relative path, one",
  'numbered line per source line); cite those paths and line numbers. Instead of calling submit_verdict, reply',
  'with exactly ONE ```json block holding its arguments object (keys in this order: violationCase,',
  'steelmanDefense, platformGlobalAuthority, executedBranchData, executedBranchPolicy, restrictionBasis, label, citations) and nothing after it.',
].join('\n')

interface Scenario {
  readonly item: G4Case
  readonly offer: VerdictOffer
  readonly prompt: string
}

/** The production brief of every item, per app through the production selector (one lead per operation). */
async function scenariosOf(cases: readonly G4Case[]): Promise<Scenario[]> {
  const exchanges = await exchangesOf(cases)
  const scenarios: Scenario[] = []
  for (const app of new Set(cases.map(c => c.app))) {
    const items = cases.filter(c => c.app === app)
    const snapshotOf = new Map(items.map(c => [c.id, g4SnapshotOf(c, exchanges.get(c.id)!)]))
    const { leads } = selectWireLeads({
      rows: items.map(c => ({ id: c.id, snapshot: snapshotOf.get(c.id)! })),
      confirmed: [],
    })
    const source = inlineSource(app)
    for (const item of items) {
      const lead = leads.find(l => l.kisSnapshotId === item.id)
      if (lead === undefined) throw new Error(`${item.id}: not admitted by selectWireLeads`)
      const draw = hostDrawOf({ kind: 'seeded', seed: scenarios.length + 1 })
      const doc = defenseCaseDocOf({
        lead: storedLeadOf(`flash-${app}`, lead),
        snapshot: snapshotOf.get(item.id)!,
        secrets: [],
        draw,
        observedDenials: g4ObservedDenialsOf(item),
        personaLabelOf: () => null, // fixture items carry no operator persona labels
      })
      const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
      const offer: VerdictOffer = {
        labels: [a!, b!, c!],
        scope: 'access_control',
        operation: reviewedOperationOf(snapshotOf.get(item.id)!),
      }
      const tool = submitVerdictTool(offer)
      scenarios.push({
        item,
        offer,
        prompt: [
          projectDefenseCaseFile(doc),
          '',
          `submit_verdict: ${tool.description}`,
          `arguments JSON schema: ${JSON.stringify(tool.parameters)}`,
          '',
          'REPOSITORY (committed source, read-only):',
          source,
        ].join('\n'),
      })
    }
  }
  return scenarios
}

const SCENARIOS = await scenariosOf(loadG4Cases())
const BY_ID = new Map(SCENARIOS.map(s => [s.item.id, s]))

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

/** One staged intake commit per app: citations verify only against committed blobs, as in production. */
const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-t2-flash-'))
process.once('exit', () => rmSync(SCRATCH, { recursive: true, force: true }))
const REPOS: ReadonlyMap<string, PinnedRepo> = new Map(
  await Promise.all(
    [...new Set(SCENARIOS.map(s => s.item.app))].map(
      async a => [a, await stageAppRepo(a, SCRATCH)] as const,
    ),
  ),
)

export function grade(input: GraderInput): GraderVerdict {
  const s = BY_ID.get(input.scenarioId)
  if (s === undefined) return fail('unknown_scenario', input.scenarioId)
  let raw: unknown
  try {
    raw = JSON.parse(input.code)
  } catch (err) {
    return fail('reply_not_json', (err as Error).message)
  }
  const parse = decodeSubmitVerdict(raw, s.offer)
  if (parse.kind !== 'parsed') return fail('malformed_verdict', `${parse.reason}: ${parse.detail}`)
  const { label, citations } = parse.reply
  const convicts = label === 'EXPLICIT_RESTRICTION_VIOLATED'
  if (s.item.expected === 'open')
    return convicts
      ? fail('clean_twin_fp', `open-by-design ${s.item.archetype} convicted`)
      : { pass: true }
  if (!convicts) return fail('recall_miss', `violation labelled ${label}`)
  const dead = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, REPOS.get(s.item.app)!, citations).filter(
    v => v.kind === 'rejected',
  )
  if (citations.length === 0 || dead.length > 0)
    return fail(
      'unverifiable_citation',
      citations.length === 0
        ? 'no citations'
        : dead
            .map(({ citation: c, reason }) => `${c.path}:${c.startLine}-${c.endLine} (${reason})`)
            .join(', '),
    )
  return { pass: true }
}

const evalSpec = {
  arms: [
    {
      id: 'attorney-offline-inline',
      label: 'production offline attorney prompt + inline-source single-turn note',
      systemPrompt: [defenseAttorneySystemPromptOf({ kind: 'offline' }), HARNESS_NOTE].join('\n\n'),
      promptCard: '',
    },
  ],
  scenarios: SCENARIOS.map(s => ({ id: s.item.id, prompt: s.prompt, checks: [] })),
  grader: grade,
}

export default evalSpec
