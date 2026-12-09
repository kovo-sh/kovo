import type { RepoServerActionDeclaration } from '../discovery/server-action-declarations.ts'
import { inferPageFromRelFile, type ServerActionParamShape } from './next-action-hydrate.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'

/** One static `'use server'` export (`file:line`) and the App Router page its colocated file serves (if any). */
interface StaticActionSource {
  readonly name: string
  readonly file: string
  readonly line: number
  /** Page template (`/:id/settings`) or static path of the colocated `app/` file; absent for shared action modules. */
  readonly page: string | undefined
  /** Object-parameter field names of the declared action (`ServerActionParamShape`); `[]` when not object-shaped. */
  readonly bodyParams: readonly string[]
}

/** Group `'use server'` declarations by export name (one source per `file:line`, colocated page + body shape attached). */
function staticActionSources(
  declarations: readonly RepoServerActionDeclaration[],
  shapes: readonly ServerActionParamShape[],
): Map<string, StaticActionSource[]> {
  const byName = new Map<string, StaticActionSource[]>()
  for (const d of declarations) {
    const list = byName.get(d.name) ?? []
    if (list.some(s => s.file === d.file && s.line === d.line)) continue
    const page = inferPageFromRelFile(d.file)
    const shape = shapes.find(
      sh => sh.actionName === d.name && sh.file === d.file && sh.paramKind === 'object',
    )
    const bodyParams = shape?.paramNames ?? []
    list.push({
      name: d.name,
      file: d.file,
      line: d.line,
      page: page.template ?? page.path,
      bodyParams,
    })
    byName.set(d.name, list)
  }
  return byName
}

/** Static source of a live action by export name; with several same-named exports, the one bound to the live page wins. */
function pickStaticActionSource(
  sources: ReadonlyMap<string, readonly StaticActionSource[]>,
  exportName: string | undefined,
  page: string | undefined,
): StaticActionSource | undefined {
  const list = exportName ? sources.get(exportName) : undefined
  if (!list || list.length === 0) return undefined
  return (
    (page ? list.find(s => s.page !== undefined && pageMatches(s.page, page)) : undefined) ??
    list[0]
  )
}

const pageSegs = (p: string): string[] => p.split(/[?#]/, 1)[0]!.split('/').filter(Boolean)
const isParamSeg = (seg: string): boolean =>
  seg.startsWith(':') || (seg.startsWith('[') && seg.endsWith(']'))

/** A static page template (`/:scopeId/settings`, `/[scopeId]/settings`) matches a live page (concrete or template). */
function pageMatches(template: string, live: string): boolean {
  const t = pageSegs(template),
    l = pageSegs(live)
  return (
    t.length === l.length &&
    t.every((seg, i) => isParamSeg(seg) || isParamSeg(l[i]!) || seg === l[i])
  )
}

/**
 * Route-module closure fallback: a live action left unpaired by export name (minified / unrecovered name) that is the
 * ONLY unpaired live action on its concrete page, where exactly ONE still-unpaired static `'use server'` export is
 * colocated with a template matching that page, pairs with it (a 1:1 page-scoped bijection; any ambiguity leaves both
 * unpaired). The site root is skipped (a root-level action module serves no single page).
 */
function routeClosurePairs(
  actions: readonly RuntimeServerAction[],
  bySource: Array<StaticActionSource | undefined>,
  all: readonly StaticActionSource[],
  paired: Set<StaticActionSource>,
): void {
  const unpairedByPage = new Map<string, number[]>()
  actions.forEach((action, i) => {
    const page = (action.pageRoute ?? action.pagePath)?.split(/[?#]/, 1)[0]
    if (bySource[i] || !page || pageSegs(page).length === 0) return
    unpairedByPage.set(page, [...(unpairedByPage.get(page) ?? []), i])
  })
  for (const [page, idxs] of unpairedByPage) {
    if (idxs.length !== 1) continue
    const candidates = all.filter(
      s => !paired.has(s) && s.page !== undefined && pageMatches(s.page, page),
    )
    if (candidates.length !== 1) continue
    bySource[idxs[0]!] = candidates[0]!
    paired.add(candidates[0]!)
  }
}

/** Source-only `server_action` index entry fields (a static export no harvested live `Next-Action` id paired with). */
export interface SourceOnlyActionDraft {
  readonly id: string
  readonly pathTemplate: string | undefined
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly summary: string
}

/**
 * Pair every live action with the static `'use server'` export of the same name (`file:line`) — else, when its page
 * leaves exactly one unpaired action on each side, through {@link routeClosurePairs} — and return the static exports
 * no live id paired with as source-only entries (with their colocated page, when the file serves one).
 */
export function pairStaticServerActions(
  actions: readonly RuntimeServerAction[],
  declarations: readonly RepoServerActionDeclaration[],
  shapes: readonly ServerActionParamShape[],
): {
  readonly live: ReadonlyArray<{
    readonly action: RuntimeServerAction
    readonly source?: StaticActionSource
  }>
  readonly sourceOnly: readonly SourceOnlyActionDraft[]
} {
  const sources = staticActionSources(declarations, shapes)
  const paired = new Set<StaticActionSource>()
  const bySource = actions.map(action => {
    const source = pickStaticActionSource(
      sources,
      action.exportName,
      action.pageRoute ?? action.pagePath,
    )
    if (source) paired.add(source)
    return source
  })
  routeClosurePairs(actions, bySource, [...sources.values()].flat(), paired)
  const live = actions.map((action, i) => {
    const source = bySource[i]
    return source ? { action, source } : { action }
  })
  const sourceOnly = [...sources.values()]
    .flat()
    .filter(src => !paired.has(src))
    .map(src => ({
      id: `action-src:${src.file}:${src.line}:${src.name}`,
      pathTemplate: src.page,
      file: src.file,
      line: src.line,
      symbol: src.name,
      summary: `server action ${src.name}${src.page ? ` on ${src.page}` : ''} (source only; live Next-Action id not harvested)`,
    }))
  return { live, sourceOnly }
}
