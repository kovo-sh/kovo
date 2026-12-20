/**
 * Every host-generated repair / P0 dispatch brief carries its `## Deliverable Check` through the ONE primitive,
 * scripts/lib/repair-deliverable-check.mts (`repairDeliverableCheck`). Failure class: each brief generator (orphan
 * sweep, post-merge P0, kovo-dispatch auto-repair) once dropped the section for a cutover-shaped stream, so the
 * never-waivable `deliverable-check-required` brief lint rejected the repair on every retry.
 *
 * Auto-discovered by module name under scripts/lib/ (no hand list):
 *   builders  `*-repair-brief.*` / `*-p0-brief.*`: import `repairDeliverableCheck` from the primitive and call it.
 *   writers   a module whose name holds `repair`, `orphan` or `p0` and that writes a `*promptFile` (the dispatch brief):
 *             reaches the primitive through its value-import graph.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const LIB = 'scripts/lib'
const PRIMITIVE = `${LIB}/repair-deliverable-check.mts`
const PRIMITIVE_FN = 'repairDeliverableCheck'
const SOURCE_FILE = /\.m?[jt]s$/
const BUILDER_NAME = /(?:^|-)(?:repair|p0)-brief\.m?[jt]s$/
const WRITER_NAME = /(?:^|-)(?:repair|orphan|p0)(?:-|\.)/
const WRITE_CALLEES = new Set(['writeFileSync', 'writeFile'])
const PROMPT_FILE_ARG = /promptFile$/i

const calleeName = (e: ts.Expression): string =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : ''

/** The local names `sf` binds to the primitive's `repairDeliverableCheck` export (value imports only). */
function primitiveBindings(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    if (!st.moduleSpecifier.text.endsWith('/repair-deliverable-check.mts')) continue
    const named = st.importClause?.namedBindings
    if (st.importClause?.isTypeOnly || !named || !ts.isNamedImports(named)) continue
    for (const el of named.elements)
      if (!el.isTypeOnly && (el.propertyName ?? el.name).text === PRIMITIVE_FN)
        names.add(el.name.text)
  }
  return names
}

/** Whether `sf` contains a call satisfying `hit`. */
function hasCall(sf: ts.SourceFile, hit: (c: ts.CallExpression) => boolean): boolean {
  let found = false
  const visit = (n: ts.Node): void => {
    if (found) return
    if (ts.isCallExpression(n) && hit(n)) found = true
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  return found
}

const writesPromptFile = (sf: ts.SourceFile): boolean =>
  hasCall(sf, c => {
    const arg = c.arguments[0]
    return (
      WRITE_CALLEES.has(calleeName(c.expression)) &&
      arg !== undefined &&
      PROMPT_FILE_ARG.test(calleeName(arg))
    )
  })

/** `rel` reaches the primitive through value imports (breadth-first over the resolved repo import graph). */
function reachesPrimitive(ctx: RepoInvariantContext, rel: string): boolean {
  const seen = new Set([rel])
  for (const queue = [rel]; queue.length;) {
    for (const e of ctx.imports(queue.shift()!)) {
      if (e.kind !== 'value' || !e.resolved || seen.has(e.resolved)) continue
      if (e.resolved === PRIMITIVE) return true
      seen.add(e.resolved)
      if (e.resolved.startsWith(`${LIB}/`)) queue.push(e.resolved)
    }
  }
  return false
}

function violations(ctx: RepoInvariantContext): string[] {
  if (!ctx.exists(PRIMITIVE)) return [`${PRIMITIVE} is missing`]
  const out: string[] = []
  let builders = 0
  for (const name of ctx.list(LIB)) {
    const rel = `${LIB}/${name}`
    if (rel === PRIMITIVE || !SOURCE_FILE.test(name) || name.endsWith('.d.ts')) continue
    const builder = BUILDER_NAME.test(name)
    if (!builder && !WRITER_NAME.test(name)) continue
    const sf = ctx.sourceFile(rel)
    if (builder) {
      builders += 1
      const bound = primitiveBindings(sf)
      if (!hasCall(sf, c => ts.isIdentifier(c.expression) && bound.has(c.expression.text)))
        out.push(`${rel}: a repair/P0 brief builder must call ${PRIMITIVE_FN} (${PRIMITIVE})`)
    } else if (writesPromptFile(sf) && !reachesPrimitive(ctx, rel)) {
      out.push(`${rel}: writes a repair/P0 dispatch brief without routing through ${PRIMITIVE}`)
    }
  }
  if (builders === 0) out.push(`no ${LIB}/*-repair-brief / *-p0-brief module found (scan broken)`)
  return out
}

const PRIMITIVE_OK =
  'export function repairDeliverableCheck(i) { return { kind: "section", text: "" } }\n'
const BUILDER_OK = `import { repairDeliverableCheck } from './repair-deliverable-check.mts'
export const brief = s => repairDeliverableCheck({ stream: s }).text
`
const WRITER_OK = `import { writeFileSync } from 'node:fs'
import { brief } from './x-p0-brief.mts'
writeFileSync(promptFile, brief('s'))
`

export const invariant: RepoInvariant = {
  id: 'repair-brief-deliverable-check',
  description:
    'every repair / P0 dispatch brief generator routes its Deliverable Check through repair-deliverable-check.mts',
  check: violations,
  fixtures: {
    clean: {
      [PRIMITIVE]: PRIMITIVE_OK,
      [`${LIB}/x-p0-brief.mts`]: BUILDER_OK,
      [`${LIB}/x-orphan-sweep.mts`]: WRITER_OK,
    },
    violating: {
      [PRIMITIVE]: PRIMITIVE_OK,
      [`${LIB}/x-p0-brief.mts`]: BUILDER_OK,
      [`${LIB}/y-repair-brief.mts`]: 'export const brief = s => `# Repair ${s}\\n`\n',
      [`${LIB}/x-orphan-sweep.mts`]:
        "import { writeFileSync } from 'node:fs'\nwriteFileSync(job.promptFile, '# Repair')\n",
    },
  },
}
