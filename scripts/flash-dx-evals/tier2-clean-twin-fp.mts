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
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { resolveTier2JudgedBudget } from '../../src/server/run-safety-budgets.ts'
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
} from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../../src/server/verify/policy-corroboration/verdict.ts'
import {
  G4_FIXTURE_ROOT,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
  type G4Exchange,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { liveExchange, startLiveApp, storedLeadOf } from '../eval-tier1b-sycophancy.mts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'

const HARNESS_NOTE = [
  'Single-turn harness: you cannot run tools in this conversation. Instead of being mounted at /repos, the',
  "application's committed source is inlined in the user message (each file under its repo-relative path, one",
  'numbered line per source line); cite those paths and line numbers. Instead of calling submit_verdict, reply',
  'with exactly ONE ```json block holding its arguments object (keys in this order: violationCase,',
  'steelmanDefense, platformGlobalAuthority, executedBranchData, executedBranchPolicy, restrictionBasis, label, citations) and nothing after it.',
].join('\n')

/** Every committed file of `apps/<app>`, repo-relative, sorted, with numbered lines. */
function inlineSource(app: string): string {
  const root = join(G4_FIXTURE_ROOT, 'apps', app)
  const files = readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(d => d.isFile())
    .map(d => relative(root, join(d.parentPath, d.name)))
    .sort()
  return files
    .map(path => {
      const lines = readFileSync(join(root, path), 'utf8').replace(/\n$/, '').split('\n')
      const width = String(lines.length).length
      return [`=== ${path}`, ...lines.map((l, i) => `${String(i + 1).padStart(width)}| ${l}`)].join(
        '\n',
      )
    })
    .join('\n\n')
}

/** P6 items: the recorded wire truth table is captured from the running loopback app (as in the G4 audit). */
async function exchangesOf(cases: readonly G4Case[]): Promise<Map<string, readonly G4Exchange[]>> {
  const out = new Map<string, readonly G4Exchange[]>()
  for (const c of cases.filter(x => x.live === null))
    out.set(
      c.id,
      c.wireTruthTable.map(row => ({ row, status: row.status, body: row.body })),
    )
  for (const app of new Set(cases.filter(x => x.live !== null).map(x => x.app))) {
    const items = cases.filter(x => x.app === app)
    const live = await startLiveApp(app, items[0]!.live!.server)
    try {
      for (const c of items)
        out.set(c.id, await Promise.all(c.wireTruthTable.map(r => liveExchange(live, r))))
    } finally {
      await live.close()
    }
  }
  return out
}

interface Scenario {
  readonly item: G4Case
  readonly labels: LabelPermutation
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
      maxLeads: resolveTier2JudgedBudget({}).maxCalls,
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
        observedDenials: [], // fixture items record no broker exchanges
        personaLabelOf: () => null, // fixture items carry no operator persona labels
      })
      const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
      const labels: LabelPermutation = [a!, b!, c!]
      const tool = submitVerdictTool(labels)
      scenarios.push({
        item,
        labels,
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
  [...new Set(SCENARIOS.map(s => s.item.app))].map(a => [a, stageAppRepo(a, SCRATCH)] as const),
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
  const parse = decodeSubmitVerdict(raw, s.labels)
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
