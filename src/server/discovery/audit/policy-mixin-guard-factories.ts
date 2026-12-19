/**
 * NestJS `mixin(...)` guard factories and the policy-model extractor's ONE guard index (`buildPolicyGuardIndex`): body
 * verdicts of concise-arrow mixin factories merged into the `canActivate` / middleware body verdicts. Split out of
 * `policy-callee-guards.ts` (which re-exports these symbols) to keep each module within single-read limits.
 */
import ts from 'typescript-v6'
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

function unparen(expr: ts.Expression): ts.Expression {
  while (ts.isParenthesizedExpression(expr)) expr = expr.expression
  return expr
}

function inlineMixin(expr: ts.Expression): ts.ClassExpression | undefined {
  const call = unparen(expr)
  if (
    !ts.isCallExpression(call) ||
    !ts.isIdentifier(call.expression) ||
    call.expression.text !== 'mixin'
  )
    return undefined
  const arg = call.arguments[0] && unparen(call.arguments[0])
  return arg && ts.isClassExpression(arg) ? arg : undefined
}

/**
 * Body verdicts of concise-arrow NestJS `mixin(class ..)` guard factories, recorded under the FACTORY name the call sites use
 * (`@UseGuards(SettingsPermissionsGuard(FLAG))`). Each inline class is classified by the same `canActivate` body classifier
 * as block-bodied factories (`collectGuardBodyVerdicts`), so a factory is never "unresolved" merely for its arrow shape.
 */
export function collectMixinFactoryVerdicts(
  files: Iterable<{ readonly rel?: string; readonly text: string }>,
): Map<string, GuardBodyEvidence> {
  const shims: Array<{ readonly text: string }> = [],
    names = new Set<string>(),
    all = [...files]
  for (const f of all) {
    if (!f.text.includes('mixin') || !f.text.includes('canActivate')) continue
    const sf = ts.createSourceFile(f.rel ?? 'guard.ts', f.text, ts.ScriptTarget.Latest, false)
    const visit = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        const factory = unparen(node.initializer)
        if (ts.isArrowFunction(factory) && !ts.isBlock(factory.body)) {
          const cls = inlineMixin(factory.body)
          if (cls) {
            const name = node.name.text
            // Adapt the AST-selected class to the existing block-factory verdict and delegate classifier.
            shims.push({
              text: `const ${name} = () => {
return ${cls.getText(sf)}
}`,
            })
            names.add(name)
          }
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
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
