/**
 * Wave A #2b/#4 source pins (static half of `tests/wavea-route-template.test.ts`; the `normalizeRouteTemplate` and
 * canary-marker behaviour stays a runtime test there):
 *
 * - phase-0 declared-surface ingestion imports the canonical `core/url/route-template.ts` and holds no private
 *   normalizer; `exec-recon-planner` holds no private id regex and no `default_tenant` origin fallback;
 * - `oracle-invariants.ts` carries no leaked `rbc_` / `rbs_` benchmark literals or `CANARY_VALUE_RE`;
 * - `ModelProfileSheet.tsx` hardcodes no provider model copy.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const PHASE0 = 'src/server/discovery/providers/phase0/declared-surface.ts'
const PLANNER = 'src/server/exec-recon-planner.ts'
const ORACLE = 'src/server/oracle-invariants.ts'
const SHEET = 'src/components/settings/ModelProfileSheet.tsx'
const CANONICAL_IMPORT = /from '\.\.\/\.\.\/\.\.\/core\/url\/route-template\.ts'/
const LEAKED_CANARY = /rb[cs]_|rbc_|rbs_|CANARY_VALUE_RE/
const MODEL_COPY = /DeepSeek V4\.1 Flash/i

export const invariant: RepoInvariant = {
  id: 'wavea-route-template',
  description:
    'canonical route-template import, no planner/oracle legacy literals, no hardcoded model copy',
  check(ctx) {
    const out: string[] = []
    const phase0 = ctx.read(PHASE0)
    if (!CANONICAL_IMPORT.test(phase0)) out.push(`${PHASE0} must import core/url/route-template.ts`)
    if (/function normalizeRouteTemplate\(/.test(phase0))
      out.push(`${PHASE0} holds a private normalizeRouteTemplate`)
    const plannerRel = ctx.canonical(PLANNER)
    const planner = ctx.read(plannerRel)
    if (/SHORT_PREFIXED_DIGIT_ID_RE/.test(planner))
      out.push(`${plannerRel} holds a private id normalizer`)
    if (planner.includes('default_tenant'))
      out.push(`${plannerRel} contains a default_tenant literal`)
    if (LEAKED_CANARY.test(ctx.read(ORACLE)))
      out.push(`${ORACLE} contains leaked benchmark canary literals`)
    if (MODEL_COPY.test(ctx.read(SHEET))) out.push(`${SHEET} hardcodes provider model copy`)
    return out
  },
  fixtures: {
    clean: {
      [PHASE0]: "import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'\n",
      [PLANNER]: 'export const plan = 1\n',
      [ORACLE]: 'export const markers = []\n',
      [SHEET]: 'export const Sheet = () => null\n',
    },
    violating: {
      [PHASE0]: 'function normalizeRouteTemplate(p) { return p }\n',
      [PLANNER]: "const SHORT_PREFIXED_DIGIT_ID_RE = /x/\nconst t = 'default_tenant'\n",
      [ORACLE]: "const m = 'rbc_1'\n",
      [SHEET]: 'const label = "DeepSeek V4.1 Flash"\n',
    },
  },
}
