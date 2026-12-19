/**
 * Unverified-leads static isolation (Synth-LLM I9), static half of `tests/synth-llm-clean-twin-lead-guards.test.ts`
 * (anti-settling and the I9 / lead-folding behaviour stay runtime tests there):
 *
 * - the lead layer (`verify/leads/**`, `verification-leads*` modules) never reaches the confirmed-finding
 *   persistence seam: no import of `finding-sink.ts` / `exec-verify-finding-store.ts`, no `upsertChainFinding` /
 *   `FindingSink` reference;
 * - `sarif-export.ts` and `remediation/**` never import a lead module (they only ever see kernel-confirmed findings).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SERVER = 'src/server'
const SARIF = `${SERVER}/sarif-export.ts`
const REMEDIATION = `${SERVER}/remediation`
/** Confirmed-finding persistence seam modules a lead module must never reach. */
const CONFIRMED_SEAM_MODULES: ReadonlySet<string> = new Set([
  `${SERVER}/verify/finding-sink.ts`,
  `${SERVER}/verify/inline/exec-verify-finding-store.ts`,
])
const CONFIRMED_SEAM_SYMBOLS = ['upsertChainFinding', 'FindingSink'] as const

const isLeadModule = (rel: string): boolean =>
  rel.startsWith(`${SERVER}/verify/leads/`) ||
  rel.split('/').at(-1)!.startsWith('verification-leads')

const importTargets = (ctx: RepoInvariantContext, rel: string): string[] =>
  ctx.imports(rel).flatMap(e => (e.resolved ? [e.resolved] : []))

function referencedIdentifiers(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node)) names.add(node.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return names
}

const LEAD = `${SERVER}/verify/leads/admission.ts`
const STORE_LEADS = `${SERVER}/storage/repos/verification-leads.ts`
const SINK = `${SERVER}/verify/finding-sink.ts`

export const invariant: RepoInvariant = {
  id: 'synth-llm-clean-twin-lead-guards',
  description:
    'lead modules never reach the confirmed-finding seam; SARIF / remediation never import leads',
  check(ctx) {
    const out: string[] = []
    for (const file of ctx.files(SERVER).filter(f => f.endsWith('.ts') && isLeadModule(f))) {
      for (const target of importTargets(ctx, file))
        if (CONFIRMED_SEAM_MODULES.has(target)) out.push(`${file}: imports ${target}`)
      const ids = referencedIdentifiers(ctx.sourceFile(file))
      for (const symbol of CONFIRMED_SEAM_SYMBOLS)
        if (ids.has(symbol)) out.push(`${file}: references ${symbol}`)
    }
    if (!ctx.exists(SARIF)) out.push(`${SARIF} must exist (the guard would be vacuous)`)
    const remediation = ctx.files(REMEDIATION).filter(f => f.endsWith('.ts'))
    if (remediation.length === 0)
      out.push(`${REMEDIATION}/** must exist (the guard would be vacuous)`)
    for (const file of [SARIF, ...remediation].filter(f => ctx.exists(f)))
      for (const target of importTargets(ctx, file).filter(isLeadModule))
        out.push(`${file}: imports lead module ${target}`)
    return out
  },
  fixtures: {
    clean: {
      [LEAD]:
        "import { countLeads } from '../../storage/repos/verification-leads.ts'\nexport const a = countLeads\n",
      [STORE_LEADS]: 'export const countLeads = 1\n',
      [SINK]: 'export class FindingSink {}\n',
      [SARIF]:
        "import { FindingSink } from './verify/finding-sink.ts'\nexport const s = FindingSink\n",
      [`${REMEDIATION}/patch.ts`]: 'export const patch = 1\n',
    },
    violating: {
      [LEAD]: "import { FindingSink } from '../finding-sink.ts'\nexport const a = FindingSink\n",
      [STORE_LEADS]:
        'export const countLeads = (upsertChainFinding: unknown) => upsertChainFinding\n',
      [SINK]: 'export class FindingSink {}\n',
      [SARIF]:
        "import { countLeads } from './storage/repos/verification-leads.ts'\nexport const s = countLeads\n",
      [`${REMEDIATION}/patch.ts`]: 'export const patch = 1\n',
    },
  },
}
