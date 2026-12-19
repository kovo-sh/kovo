/**
 * `kovo-run --premise '<METHOD> <path>' --as <persona> [--guard-anchor <relPath:line> [--guard-scope target|sibling]]`
 * (`layer: engine`): the CLI side of the zero-send `intra_tenant_rbac` premise query. Validates the parsed argv into
 * the host's typed `RbacPremiseQuery` (fail closed on a script, a missing `--as` or a malformed operation) and renders
 * the host answer (`rt.kernel.queryRbacPremise`) as one JSON document. The query never sends a request.
 * Argument-less `kovo-run --premise` is the `guard_anchor_listing` query: every verified route guard anchor
 * `{ operationKey, requiredRole, anchor }` of the mounted repo (no operation, persona or anchor flags).
 */
import type {
  RbacPremiseQuery,
  RbacPremiseQueryResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { KOVO_RUN_EXIT, proveGuardAnchorOf, type KovoRunArgs } from './kovo-run-render.ts'

const usage = (why: string): { readonly usage: string } => ({
  usage: `kovo-run: ${why}. Run: kovo-run --help`,
})

/** Whitespace-separated tokens (a char is whitespace iff `String#trim` strips it), without a regex. */
const whitespaceTokens = (text: string): readonly string[] => {
  const tokens: string[] = []
  let current = ''
  for (const c of text) {
    if (c.trim() === '') {
      if (current !== '') tokens.push(current)
      current = ''
    } else current += c
  }
  if (current !== '') tokens.push(current)
  return tokens
}

const isMethodToken = (m: string): boolean =>
  m.length > 0 && [...m].every(c => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))

/** The typed premise query of a parsed `--premise` argv, or the usage text to return (exit 2, nothing sent). */
export function premiseQueryOf(
  args: KovoRunArgs & { readonly premise: string },
  script: string | undefined,
): RbacPremiseQuery | { readonly usage: string } {
  if (script !== undefined)
    return usage('--premise takes no script (the query sends no request); drop the heredoc / stdin')
  // `parseKovoRunArgv` yields '' only for an argument-less `--premise` (a blank value is a usage error there).
  if (args.premise === '')
    return args.as === undefined && args.guardAnchor === undefined && args.guardScope === undefined
      ? { kind: 'guard_anchor_listing' }
      : usage(
          "argument-less --premise lists every verified route guard anchor; name '<METHOD> <path>' to query " +
            'one operation with --as / --guard-anchor',
        )
  if (args.as === undefined)
    return usage('--premise needs --as <persona> (the configured persona the query probes as)')
  const tokens = whitespaceTokens(args.premise)
  const [method, target] = tokens
  if (tokens.length !== 2 || method === undefined || target === undefined || !isMethodToken(method))
    return usage(
      `--premise needs '<METHOD> <path>', e.g. 'DELETE /api/items/1' (got '${args.premise}')`,
    )
  const anchored = proveGuardAnchorOf(args)
  if (typeof anchored === 'string') return { usage: anchored }
  return {
    kind: 'operation',
    method: method.toUpperCase(),
    target,
    persona: args.as.trim(),
    guardAnchor: anchored.guardAnchor ?? null,
  }
}

/** The host answer as one JSON document: exit 0 for an answered query, 2 for a refused one (zero requests sent). */
export function renderPremiseQuery(result: RbacPremiseQueryResult): {
  readonly exitCode: number
  readonly text: string
} {
  return {
    exitCode: result.ok ? KOVO_RUN_EXIT.ok : KOVO_RUN_EXIT.refused,
    text: JSON.stringify(result, null, 2),
  }
}
