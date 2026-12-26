/**
 * Tier 3 Source-Evidenced import isolation (bidirectional). Tier 3 code (its isolated verdict mint
 * `policy-corroboration/tier3-verdict-mint.ts`, its store `storage/repos/source-evidenced-findings.ts` and table
 * `storage/schema-source-evidence.ts`) carries no import edge (value or type-only) into Tier 1 confirmation
 * (`verify/finding-sink.ts`, `verify/inline/exec-verify-finding-store.ts`, `storage/repos/findings*.ts`) or the Tier 2
 * Judged verdict / thin wire / storage seam (`JUDGED_SEAM_FILES`), and none of those imports Tier 3. Both mints share only
 * neutral helpers (`NEUTRAL_HELPERS`), which import no tier file themselves, so they can never bridge a Tier 3 verdict
 * into a Tier 1 / Tier 2 sink. The one review pass that hands each case to its own mint (`REVIEW_COORDINATOR_FILES`) may
 * import both, never Tier 1, and nothing in a tier imports it back. The symbol half (a tier brand named in another tier's
 * seam or in the coordinator) is `scripts/lib/adt-tier-firewall.mts`.
 */
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { JUDGED_SEAM_FILES, REVIEW_COORDINATOR_FILES } from '../lib/adt-tier-firewall.mts'

const SERVER = 'src/server'
const TIER3_VERDICT = `${SERVER}/verify/policy-corroboration/tier3-verdict-mint.ts`
const TIER3_FILES = [
  `${SERVER}/storage/repos/source-evidenced-findings.ts`,
  `${SERVER}/storage/schema-source-evidence.ts`,
  TIER3_VERDICT,
] as const
const FINDINGS_REPO_DIR = `${SERVER}/storage/repos`
const FINDINGS_REPO_RE = /^findings[\w-]*\.ts$/
const TIER1_FILES = [
  `${SERVER}/verify/finding-sink.ts`,
  `${SERVER}/verify/inline/exec-verify-finding-store.ts`,
] as const
const NEUTRAL_HELPERS = [
  `${SERVER}/verify/policy-corroboration/intake-pin.ts`,
  `${SERVER}/verify/policy-corroboration/span-attestor.ts`,
  `${SERVER}/verify/policy-corroboration/lexical-liveness.ts`,
  `${SERVER}/verify/policy-corroboration/verdict-facts-shared.ts`,
  `${SERVER}/verify/policy-corroboration/blindness.ts`,
  `${SERVER}/verify/policy-corroboration/reviewer-reply.ts`,
  `${SERVER}/verify/policy-corroboration/review-prompt.ts`,
  `${SERVER}/verify/policy-corroboration/span-claim-check.ts`,
  `${SERVER}/orchestration/run-session-span-claims.ts`,
  `${SERVER}/orchestration/pinned-repo-reviewer.ts`,
] as const

interface Zones {
  readonly tier3: ReadonlySet<string>
  readonly tier12: ReadonlyMap<string, 'Tier 1' | 'Tier 2'>
}

function zonesOf(ctx: RepoInvariantContext, out: string[]): Zones {
  const tier3 = new Set<string>(TIER3_FILES)
  const tier12 = new Map<string, 'Tier 1' | 'Tier 2'>()
  for (const rel of TIER1_FILES) tier12.set(rel, 'Tier 1')
  for (const name of ctx.list(FINDINGS_REPO_DIR))
    if (FINDINGS_REPO_RE.test(name)) tier12.set(`${FINDINGS_REPO_DIR}/${name}`, 'Tier 1')
  for (const rel of JUDGED_SEAM_FILES) tier12.set(rel, 'Tier 2')
  // A guarded file that vanished (or moved without updating this rule) fails closed instead of guarding nothing.
  for (const rel of [...tier3, ...tier12.keys(), ...REVIEW_COORDINATOR_FILES, ...NEUTRAL_HELPERS])
    if (!ctx.exists(rel)) out.push(`${rel} is missing: update the Tier 3 isolation zones`)
  return { tier3, tier12 }
}

/** Every guarded file must exist: the fixtures' import-free stand-ins. */
const STUBS = Object.fromEntries(
  [...JUDGED_SEAM_FILES, ...REVIEW_COORDINATOR_FILES, ...NEUTRAL_HELPERS].map(rel => [
    rel,
    'export const stub = 1\n',
  ]),
)

export const invariant: RepoInvariant = {
  id: 'tier3-source-evidence-isolation',
  description:
    'Tier 3 source-evidence code and the Tier 1 / Tier 2 verdict and storage seams never import each other',
  check(ctx) {
    const out: string[] = []
    const { tier3, tier12 } = zonesOf(ctx, out)
    if (out.length > 0) return out
    const edges = (rel: string) => ctx.imports(rel).filter(e => e.isLocal && e.resolved !== null)
    for (const rel of tier3)
      for (const e of edges(rel)) {
        const tier = tier12.get(e.resolved!)
        if (tier)
          out.push(`${rel}:${e.line} -> ${e.resolved} (${e.kind}): Tier 3 never imports ${tier}`)
      }
    for (const [rel, tier] of tier12)
      for (const e of edges(rel))
        if (tier3.has(e.resolved!))
          out.push(`${rel}:${e.line} -> ${e.resolved} (${e.kind}): ${tier} never imports Tier 3`)
    for (const rel of [...tier3, ...tier12.keys()])
      for (const e of edges(rel))
        if (REVIEW_COORDINATOR_FILES.has(e.resolved!))
          out.push(`${rel}:${e.line} -> ${e.resolved} (${e.kind}): a tier never imports the review`)
    for (const rel of REVIEW_COORDINATOR_FILES)
      for (const e of edges(rel))
        if (tier12.get(e.resolved!) === 'Tier 1')
          out.push(`${rel}:${e.line} -> ${e.resolved} (${e.kind}): the review never imports Tier 1`)
    for (const rel of NEUTRAL_HELPERS) {
      for (const e of edges(rel))
        if (
          tier3.has(e.resolved!) ||
          tier12.has(e.resolved!) ||
          REVIEW_COORDINATOR_FILES.has(e.resolved!)
        )
          out.push(
            `${rel}:${e.line} -> ${e.resolved} (${e.kind}): a shared review helper imports no tier`,
          )
    }
    return out
  },
  fixtures: {
    clean: {
      [TIER3_VERDICT]: [
        "import type { CitedSpan } from './span-attestor.ts'",
        'export type S = CitedSpan',
        '',
      ].join('\n'),
      [TIER3_FILES[0]]: "import { t } from '../schema.ts'\nexport const r = t\n",
      [TIER3_FILES[1]]: 'export const t = 1\n',
      [`${SERVER}/storage/schema.ts`]: "export { t } from './schema-source-evidence.ts'\n",
      [`${FINDINGS_REPO_DIR}/findings.ts`]:
        "import { t } from '../schema.ts'\nexport const f = t\n",
      [TIER1_FILES[0]]: 'export const sink = 1\n',
      [TIER1_FILES[1]]: "import { sink } from '../finding-sink.ts'\nexport const s = sink\n",
      ...STUBS,
      [NEUTRAL_HELPERS[0]]: 'export const pin = 1\n',
      [NEUTRAL_HELPERS[1]]: "export { pin } from './intake-pin.ts'\n",
      // The review hands each case to its own mint: importing both tiers is its job.
      [`${SERVER}/verify/policy-corroboration/attorney-runner.ts`]:
        "import { stub as judged } from './verdict.ts'\nimport type { S } from './tier3-verdict-mint.ts'\n" +
        'export const run = (s: S) => [judged, s]\n',
    },
    violating: {
      [TIER3_VERDICT]: [
        "import type { JudgedAssessment } from './verdict.ts'",
        'export type S = JudgedAssessment',
        '',
      ].join('\n'),
      [TIER3_FILES[0]]: "import { f } from './findings.ts'\nexport const r = f\n",
      [TIER3_FILES[1]]: 'export const t = 1\n',
      [`${FINDINGS_REPO_DIR}/findings.ts`]: 'export const f = 1\n',
      [TIER1_FILES[0]]:
        "import type { S } from './policy-corroboration/tier3-verdict-mint.ts'\nexport type Sink = S\n",
      [TIER1_FILES[1]]: 'export const s = 1\n',
      ...STUBS,
      [`${SERVER}/verify/policy-corroboration/verdict.ts`]:
        "import { stub } from './attorney-runner.ts'\nexport const judged = stub\n",
      [`${SERVER}/orchestration/run-session-judged.ts`]:
        "import { s } from '../verify/inline/exec-verify-finding-store.ts'\nexport const pass = s\n",
      [NEUTRAL_HELPERS[1]]: "import { judged } from './verdict.ts'\nexport const span = judged\n",
    },
  },
}
