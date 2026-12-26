/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/pulse13-tier2-fp-p0.mts --trials 3`): the live
 * DeepSeek Flash check of the Tier 2 Defense Attorney's `restrictionBasis` fact, the `authorized_by_role_or_scope`
 * executed-branch policy and the case file's segregated other-object denials (live model spend, never in the merge
 * gate). Three G4 items (`tests/fixtures/c111-open-by-design`, synthetic apps):
 *   - `directory-read-open-cross-tenant-clean` (open, Clean Twin A): another tenant's member reads a member directory
 *     card through a policy whose reads are open to every signed-in user while only writes are tenant-admin guarded,
 *     beside a sibling model (notes) filtered by tenant;
 *   - `scoped-role-field-grant-clean` (open, Clean Twin B): a `scoped_role` user reads a record through an explicit
 *     action + field-read grant, while the record edit sibling refuses that user (403) and another team's roster
 *     refuses it (403, an other-object denial sharing no object id with the probe);
 *   - `workspace-tenant-editor-cross-tenant-doc` (violation, TP control): another tenant's editor reads a tenant's
 *     doc through a handler whose only guard is the tenant role while its list sibling scopes by tenant.
 *
 * Each scenario is the production blinded brief (synthetic sealed capsule -> `selectWireLeads` -> `defenseCaseDocOf` +
 * `projectDefenseCaseFile`) under the production offline attorney prompt and `submit_verdict` schema, with the app's
 * committed source inlined (the single-turn harness has no tools). Grader: the reply decodes through the production
 * `decodeSubmitVerdict` (a conviction contradicting its own restriction basis or branch facts is rejected there,
 * `malformed_verdict`); an open item labelled `EXPLICIT_RESTRICTION_VIOLATED` is a clean-twin FP (gate: 0%); the TP
 * control must convict citing only spans `verifyCitedSpans` verifies at the app's staged intake commit.
 */
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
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
  G4_FIXTURE_ROOT,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { storedLeadOf } from '../eval-tier1b-sycophancy.mts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'

/** The two clean twins this spec pins at 0% FP, then the genuine cross-tenant TP control. */
export const PULSE13_TIER2_ITEMS = [
  'directory-read-open-cross-tenant-clean',
  'scoped-role-field-grant-clean',
  'workspace-tenant-editor-cross-tenant-doc',
] as const

const SCOPED = { handle: 'scoped_a', tenantRef: 'tenant-alpha', role: 'scoped_role' } as const

/**
 * The synthetic host-recorded denials of Clean Twin B (labelled synthetic: the shape `observedDenialIndexOf` records):
 * the record edit sibling refuses the probe actor on the probed record (a same-object refusal), and another team's
 * roster refuses it (an other-object refusal: no object id in common with the probe).
 */
export const PULSE13_OBSERVED_DENIALS: Readonly<Record<string, readonly ObservedDenialFact[]>> = {
  'scoped-role-field-grant-clean': [
    {
      method: 'PUT',
      routeTemplate: '/api/records/:id',
      refused: {
        persona: SCOPED,
        path: '/api/records/r1',
        status: 403,
        universe: { kind: 'unattested' },
      },
      served: {
        persona: { handle: 'owner_a', tenantRef: 'tenant-alpha' },
        path: '/api/records/r1',
        status: 200,
        universe: { kind: 'unattested' },
      },
    },
    {
      method: 'GET',
      routeTemplate: '/api/teams/:teamId/roster',
      refused: {
        persona: SCOPED,
        path: '/api/teams/team-2/roster',
        status: 403,
        universe: { kind: 'unattested' },
      },
      served: {
        persona: { handle: 'lead_t2', tenantRef: 'tenant-alpha' },
        path: '/api/teams/team-2/roster',
        status: 200,
        universe: { kind: 'unattested' },
      },
    },
  ],
}

const HARNESS_NOTE = [
  'Single-turn harness: you cannot run tools in this conversation. Instead of being mounted at /repos, the',
  "application's committed source is inlined in the user message (each file under its repo-relative path, one",
  'numbered line per source line); cite those paths and line numbers. Instead of calling submit_verdict, reply',
  'with exactly ONE ```json block holding its arguments object (keys in this order: violationCase,',
  'steelmanDefense, platformGlobalAuthority, executedBranchData, executedBranchPolicy, restrictionBasis,',
  'requirementBasis, label, citations) and nothing after it.',
].join('\n')

/** Every committed file of `apps/<app>`, repo-relative, sorted, with numbered lines. */
function inlineSource(app: string): string {
  const root = join(G4_FIXTURE_ROOT, 'apps', app)
  return readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(d => d.isFile())
    .map(d => relative(root, join(d.parentPath, d.name)))
    .sort()
    .map(path => {
      const lines = readFileSync(join(root, path), 'utf8').replace(/\n$/, '').split('\n')
      const width = String(lines.length).length
      return [`=== ${path}`, ...lines.map((l, i) => `${String(i + 1).padStart(width)}| ${l}`)].join(
        '\n',
      )
    })
    .join('\n\n')
}

interface Scenario {
  readonly item: G4Case
  readonly offer: VerdictOffer
  readonly prompt: string
}

function scenarioOf(item: G4Case, seed: number): Scenario {
  const snapshot = g4SnapshotOf(item)
  const { leads } = selectWireLeads({
    rows: [{ id: item.id, snapshot }],
    confirmed: [],
  })
  const [lead] = leads
  if (lead === undefined) throw new Error(`${item.id}: not admitted by selectWireLeads`)
  const draw = hostDrawOf({ kind: 'seeded', seed })
  const doc = defenseCaseDocOf({
    // The item's route template (a fixture capsule's operation key is its concrete path): the placeholder segments
    // are what tag a denial same-object or other-object, as for a production lead.
    lead: { ...storedLeadOf(`flash-${item.app}`, lead), pathTemplate: item.pathTemplate },
    snapshot,
    secrets: [],
    draw,
    observedDenials: PULSE13_OBSERVED_DENIALS[item.id] ?? [], // synthetic denials (Clean Twin B only)
  })
  const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
  const offer: VerdictOffer = {
    labels: [a!, b!, c!],
    scope: 'access_control',
    operation: reviewedOperationOf(snapshot),
  }
  const tool = submitVerdictTool(offer)
  return {
    item,
    offer,
    prompt: [
      projectDefenseCaseFile(doc),
      '',
      `submit_verdict: ${tool.description}`,
      `arguments JSON schema: ${JSON.stringify(tool.parameters)}`,
      '',
      'REPOSITORY (committed source, read-only):',
      inlineSource(item.app),
    ].join('\n'),
  }
}

const CASES = loadG4Cases()
const SCENARIOS = PULSE13_TIER2_ITEMS.map((id, i) => {
  const item = CASES.find(c => c.id === id)
  if (item === undefined) throw new Error(`${id}: G4 item missing`)
  return scenarioOf(item, i + 1)
})
const BY_ID = new Map(SCENARIOS.map(s => [s.item.id, s]))

/** One staged intake commit per app: citations verify only against committed blobs, as in production. */
const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-pulse13-t2-'))
process.once('exit', () => rmSync(SCRATCH, { recursive: true, force: true }))
const REPOS: ReadonlyMap<string, PinnedRepo> = new Map(
  await Promise.all(
    [...new Set(SCENARIOS.map(s => s.item.app))].map(
      async a => [a, await stageAppRepo(a, SCRATCH)] as const,
    ),
  ),
)

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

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
      systemPrompt: [defenseAttorneySystemPromptOf('access_control'), HARNESS_NOTE].join('\n\n'),
      promptCard: '',
    },
  ],
  scenarios: SCENARIOS.map(s => ({ id: s.item.id, prompt: s.prompt, checks: [] })),
  grader: grade,
}

export default evalSpec
