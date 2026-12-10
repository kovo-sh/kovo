/**
 * NestJS `mixin(...)` guard factories and the policy-model extractor's ONE guard index (`buildPolicyGuardIndex`): body
 * verdicts of concise-arrow mixin factories merged into the `canActivate` / middleware body verdicts. Split out of
 * `policy-callee-guards.ts` (which re-exports these symbols) to keep each module within single-read limits.
 */
import {
  collectGuardBodyVerdicts,
  collectVacuousGuardNames,
  type GuardBodyEvidence,
  type GuardVerdictIndex,
} from './guard-body-liveness.ts'
import {
  memberFlagGrants,
  type FlagGrantIndex,
  type FlagGrantRoleTools,
} from './policy-nest-permission-flags.ts'

/** Concise-arrow guard factory returning an inline mixin class: `export const XGuard = (flag): Type<CanActivate> => mixin(class .. {`. */
const CONCISE_MIXIN_FACTORY_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:<[^>()]*>\s*)?\([^)]*\)\s*(?::\s*[^=;{]+?)?=>\s*mixin\s*\(\s*(class\b[^{]*)\{/g
/** Index of the `}` closing `text[open]`, skipping string / template literals and comments; -1 when unbalanced. */
function closeBraceAt(text: string, open: number): number {
  for (let k = open, d = 0; k < text.length; k += 1) {
    const ch = text[k]!
    if (ch === '"' || ch === "'" || ch === '`') {
      for (k += 1; k < text.length && text[k] !== ch; k += text[k] === '\\' ? 2 : 1);
      continue
    }
    if (ch === '/' && text[k + 1] === '/') {
      k = text.indexOf('\n', k)
      if (k < 0) return -1
      continue
    }
    if (ch === '/' && text[k + 1] === '*') {
      k = text.indexOf('*/', k + 2) + 1
      if (k <= 0) return -1
      continue
    }
    if (ch === '{') d += 1
    else if (ch === '}' && (d -= 1) === 0) return k
  }
  return -1
}
/**
 * Body verdicts of concise-arrow NestJS `mixin(class ..)` guard factories, recorded under the FACTORY name the call sites use
 * (`@UseGuards(SettingsPermissionsGuard(FLAG))`). Each inline class is classified by the same `canActivate` body classifier
 * as block-bodied factories (`collectGuardBodyVerdicts`), so a factory is never "unresolved" merely for its arrow shape.
 */
export function collectMixinFactoryVerdicts(
  files: Iterable<{ readonly text: string }>,
): Map<string, GuardBodyEvidence> {
  const shims: Array<{ readonly text: string }> = [],
    names = new Set<string>(),
    all = [...files]
  for (const f of all) {
    if (!f.text.includes('mixin') || !f.text.includes('canActivate')) continue
    for (const m of f.text.matchAll(CONCISE_MIXIN_FACTORY_RE)) {
      const open = m.index + m[0].length - 1,
        close = closeBraceAt(f.text, open)
      if (close > open) {
        shims.push({ text: `const ${m[1]} = () => {\n${m[2]}${f.text.slice(open, close + 1)}\n}` })
        names.add(m[1]!)
      }
    }
  }
  // Factory names only; a delegating `canActivate` resolves its 1-hop callee across the whole source index.
  return new Map(
    shims.length ? [...collectGuardBodyVerdicts(shims, all)].filter(([n]) => names.has(n)) : [],
  )
}
/**
 * The extractor's ONE guard index: `canActivate` / middleware body verdicts, concise mixin-factory verdicts, and the repo's
 * structural member grants of static permission flags (`memberFlagGrants`, role vocabulary injected via `tools`).
 */
export function buildPolicyGuardIndex(
  files: readonly { readonly rel: string; readonly text: string }[],
  tools: FlagGrantRoleTools,
): FlagGrantIndex {
  const index = withMixinFactoryVerdicts(
    collectVacuousGuardNames(files),
    collectMixinFactoryVerdicts(files),
  )
  const verdicts = index.verdicts ? { verdicts: index.verdicts } : {}
  return Object.assign(new Set(index), {
    ...verdicts,
    memberGranted: memberFlagGrants(files, tools),
  })
}
/** `index` plus mixin-factory verdicts; a name resolved both ways keeps a verdict only when both agree (ambiguity never certifies). */
export function withMixinFactoryVerdicts(
  index: GuardVerdictIndex,
  mixins: ReadonlyMap<string, GuardBodyEvidence>,
): GuardVerdictIndex {
  if (mixins.size === 0) return index
  const verdicts = new Map(index.verdicts ?? [])
  for (const [name, ev] of mixins) {
    const prev = verdicts.get(name)
    const agreed =
      prev?.verdict === ev.verdict
        ? { verdict: ev.verdict, admin: prev.admin && ev.admin, tenant: prev.tenant && ev.tenant }
        : undefined
    verdicts.set(name, !prev ? ev : (agreed ?? { verdict: 'unknown', admin: false, tenant: false }))
  }
  return Object.assign(
    new Set([...verdicts].filter(([, e]) => e.verdict === 'vacuous').map(([n]) => n)),
    { verdicts },
  )
}
