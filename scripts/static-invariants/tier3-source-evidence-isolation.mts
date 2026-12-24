/**
 * Tier 3 Source-Evidenced import isolation (bidirectional). Tier 3 code (`src/server/verify/source-evidence/**`, its
 * isolated verdict mint `policy-corroboration/tier3-verdict-mint.ts`, its store `storage/repos/source-evidenced-findings.ts` and table `storage/schema-source-evidence.ts`) carries no import
 * edge (value or type-only) into Tier 1 confirmation (`verify/finding-sink.ts`,
 * `verify/inline/exec-verify-finding-store.ts`, `storage/repos/findings*.ts`) or the Tier 2 Judged verdict / gate /
 * storage seam (`JUDGED_SEAM_FILES`), and none of those imports Tier 3. Both review tiers share only neutral helpers
 * (`intake-pin.ts`, `span-attestor.ts`, `lexical-liveness.ts`, `verdict-facts-shared.ts`, `post-run-exchanges.ts`,
 * `run-session-span-claims.ts`, `pinned-repo-reviewer.ts`), which import no tier file themselves, so they can never bridge a Tier 3 verdict into a
 * Tier 1 / Tier 2 sink. The symbol half
 * (`SourceEvidencedVerdict` named inside a confirmation or Judged seam file) is `scripts/lib/adt-tier-firewall.mts`.
 */
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { JUDGED_SEAM_FILES } from '../lib/adt-tier-firewall.mts'

const SERVER = 'src/server'
const TIER3_DIR = `${SERVER}/verify/source-evidence`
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
  `${SERVER}/verify/policy-corroboration/post-run-exchanges.ts`,
  `${SERVER}/orchestration/run-session-span-claims.ts`,
  `${SERVER}/orchestration/pinned-repo-reviewer.ts`,
] as const

const isSource = (rel: string): boolean =>
  /\.tsx?$/.test(rel) && !/\.(?:test|spec)\.tsx?$/.test(rel)

interface Zones {
  readonly tier3: ReadonlySet<string>
  readonly tier12: ReadonlyMap<string, 'Tier 1' | 'Tier 2'>
}

function zonesOf(ctx: RepoInvariantContext, out: string[]): Zones {
  const tier3 = new Set<string>(TIER3_FILES)
  if (ctx.exists(TIER3_DIR))
    for (const rel of ctx.files(TIER3_DIR)) if (isSource(rel)) tier3.add(rel)
  const tier12 = new Map<string, 'Tier 1' | 'Tier 2'>()
  for (const rel of TIER1_FILES) tier12.set(rel, 'Tier 1')
  for (const name of ctx.list(FINDINGS_REPO_DIR))
    if (FINDINGS_REPO_RE.test(name)) tier12.set(`${FINDINGS_REPO_DIR}/${name}`, 'Tier 1')
  for (const rel of JUDGED_SEAM_FILES) tier12.set(rel, 'Tier 2')
  // A guarded file that vanished (or moved without updating this rule) fails closed instead of guarding nothing.
  for (const rel of [...tier3, ...tier12.keys()])
    if (!ctx.exists(rel)) out.push(`${rel} is missing: update the Tier 3 isolation zones`)
  return { tier3, tier12 }
}

export const invariant: RepoInvariant = {
  id: 'tier3-source-evidence-isolation',
  description:
    'Tier 3 source-evidence code and the Tier 1 / Tier 2 verdict, gate and storage seams never import each other',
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
    for (const rel of NEUTRAL_HELPERS) {
      if (!ctx.exists(rel)) continue
      for (const e of edges(rel))
        if (tier3.has(e.resolved!) || tier12.has(e.resolved!))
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
      ...Object.fromEntries([...JUDGED_SEAM_FILES].map(rel => [rel, 'export const judged = 1\n'])),
      [NEUTRAL_HELPERS[1]]: "export { pin } from './intake-pin.ts'\n",
      [NEUTRAL_HELPERS[0]]: 'export const pin = 1\n',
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
      ...Object.fromEntries([...JUDGED_SEAM_FILES].map(rel => [rel, 'export const judged = 1\n'])),
      [NEUTRAL_HELPERS[1]]: "import { judged } from './verdict.ts'\nexport const span = judged\n",
    },
  },
}
