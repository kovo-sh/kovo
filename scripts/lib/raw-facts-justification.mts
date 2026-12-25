/**
 * The Bitter-Lesson raw-facts / subtraction vocabulary shared by the brief lint (raw-facts-brief-gate.mts), the seam
 * review contract (seam-rules-contract.mts) and every machine-generated brief writer. Leaf module: no imports, so a
 * brief writer never pulls the lint graph in.
 */

/** Host dirs where new code competes with "raw host facts + LLM reasoning". */
export const RAW_FACTS_SCOPE_DIRS: readonly string[] = Object.freeze([
  'src/server/engine/',
  'src/server/discovery/',
  'src/server/verify/coding-prove/',
])

export const RAW_FACTS_LABEL = 'Raw-Facts / Subtraction:'

/** A path, directory or glob that lies in, or covers, a raw-facts scope dir (`src/server/**` covers all of them). */
export function touchesRawFactsScope(token: string): boolean {
  const path = token.replace(/^\.\//, '')
  const root = path.split('*')[0]!
  const dirLike = root !== path || path.endsWith('/')
  return RAW_FACTS_SCOPE_DIRS.some(
    dir => `${path}/`.startsWith(dir) || (dirLike && dir.startsWith(root)),
  )
}

const NO_NEW_CHOREOGRAPHY =
  'never add host-side route projection, ranking, link folding, pruning or multi-step auto-arming.'

/**
 * The justification a machine-generated brief states and its worker must honour: `repair` fixes a defect in code that
 * already exists; `backlog` is a triaged row whose design the worker still owns.
 */
const GENERATED_JUSTIFICATIONS = Object.freeze({
  repair:
    'this repairs a defect in existing code, which LLM reasoning over raw host facts cannot do; ' +
    `prefer a net deletion and ${NO_NEW_CHOREOGRAPHY}`,
  backlog:
    'delete the host code this change replaces; if raw host facts + LLM reasoning already solve the goal, ' +
    `stop without commits and say so; ${NO_NEW_CHOREOGRAPHY}`,
})
export type GeneratedJustification = keyof typeof GENERATED_JUSTIFICATIONS

export const generatedRawFactsLine = (kind: GeneratedJustification): string =>
  `${RAW_FACTS_LABEL} ${GENERATED_JUSTIFICATIONS[kind]}`

/** `brief` with its generated justification under the title line (ahead of any quoted log fence); idempotent. */
export function withGeneratedRawFactsLine(brief: string, kind: GeneratedJustification): string {
  const line = generatedRawFactsLine(kind)
  if (brief.includes(line)) return brief
  const [title = '', ...rest] = brief.split('\n')
  return [title, '', line, ...rest].join('\n')
}
