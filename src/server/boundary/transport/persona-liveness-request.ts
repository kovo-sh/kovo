/**
 * Persona liveness request identity: a route template (path-only) plus the exact query string. A `2xx` recorded on
 * `/r?<q>` never stands for the bare `/r` (nor the reverse) — a query-carried credential would otherwise be stripped
 * when liveness migrates onto the template, and its `401` on the bare path read as the persona's session dying. Likewise
 * a public `/index.php` never answers for `/index.php?q=private`, which one script serves to signed-in users only.
 */
import type { LivenessTemplate } from './persona-custody-host.ts'

const searchOf = (pathAndQuery: string): string => {
  const at = pathAndQuery.indexOf('?')
  return at < 0 ? '' : pathAndQuery.slice(at)
}

/** Key of every per-persona liveness store (verdicts, `2xx` GETs, demoted templates): template AND exact query. */
export const livenessKey = (
  personaKey: string,
  x: Pick<LivenessTemplate, 'template' | 'pathAndQuery'>,
): string => `${personaKey}\0${x.template}${searchOf(x.pathAndQuery)}`

/** `true` when `x` re-sends exactly the recorded liveness request `t` (same template AND byte-equal query). */
export function sameLivenessRequest(
  t: LivenessTemplate | undefined,
  x: Pick<LivenessTemplate, 'template' | 'pathAndQuery'>,
): boolean {
  return (
    t !== undefined &&
    t.template === x.template &&
    searchOf(t.pathAndQuery) === searchOf(x.pathAndQuery)
  )
}
