/**
 * Server-served race fresh state (`layer: verify`): the identity of a `role:'freshState'` setup whose request carried
 * no host-minted `mutationCanary` handle, read from host custody alone (never a script claim).
 *
 * The setup's recorded 2xx JSON response is walked whole (any depth, up to the node ceiling) for scalar leaves; a leaf the setup's own request already
 * sent is requester-supplied and never counts. The served value is the ONE remaining leaf that EVERY race arm of the
 * setup's run transmits (path segment, query value, body leaf or decoded argument). Zero or >= 2 such values (or a
 * non-2xx / non-JSON response, or a response, setup or arm body past the node ceiling) bind nothing: the run stays
 * `fresh_state_unbound` (fail closed). The value is only the twin's identity token; the untouched kernel still judges the race transcript (a reused value shared by two
 * runs is the kernel's own fresh-state-reuse rejection).
 */
import { walkJsonBfs } from '../inline/live-tenancy-baseline-helpers.ts'
import { requestJsonOf } from './prove-csrf-request-view.ts'
import { tryParseJson } from './prove-handle-subst.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, requestTargetsOf } from './prove-request-targets.ts'

/**
 * Distinct non-empty scalar leaves of a JSON document at any depth (a rich-text body nests far below its id); `null`
 * past the node ceiling.
 */
function scalarLeavesOf(json: unknown): ReadonlySet<string> | null {
  const leaves = new Set<string>()
  const visit = (node: object): void => {
    for (const v of Object.values(node)) {
      const text =
        typeof v === 'string'
          ? v.trim()
          : typeof v === 'number' && Number.isFinite(v)
            ? String(v)
            : ''
      if (text.length > 0) leaves.add(text)
    }
  }
  const walk = walkJsonBfs(json, visit, { maxDepth: Number.POSITIVE_INFINITY })
  return walk.kind === 'complete' ? leaves : null
}

/** Every value `ex` sent: its request targets and its body's scalar leaves at any depth; `null` past the node ceiling. */
function sentValuesOf(ex: RecordedProveExchange): ReadonlySet<string> | null {
  const body = scalarLeavesOf(requestJsonOf(ex) ?? tryParseJson(ex.requestBody))
  return body === null ? null : new Set([...requestTargetsOf(ex), ...body])
}

/** The ONE server-served value of `fresh`'s 2xx JSON response every arm transmits (see the module doc); else `null`. */
export function servedFreshStateValue(
  fresh: RecordedProveExchange,
  arms: readonly RecordedProveExchange[],
): string | null {
  if (arms.length === 0 || !isHttp2xx(fresh.status)) return null
  const leaves = scalarLeavesOf(fresh.responseJson)
  if (leaves === null) return null
  // An unread setup body may hide that it sent the value itself; an unread arm body, a second served value.
  const supplied = sentValuesOf(fresh)
  if (supplied === null) return null
  const sent: ReadonlySet<string>[] = []
  for (const arm of arms) {
    const values = sentValuesOf(arm)
    if (values === null) return null
    sent.push(values)
  }
  const served = [...leaves].filter(v => !supplied.has(v) && sent.every(s => s.has(v)))
  return served.length === 1 ? served[0]! : null
}
