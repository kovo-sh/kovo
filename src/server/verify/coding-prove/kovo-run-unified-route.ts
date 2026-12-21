/**
 * The ONE `kovo-run` script-shape router (`layer: verify`): which host path one parsed `kovo-run` call takes, from its
 * flags and its script's syntax tree alone (no LLM, no request, no heuristic over prose):
 *
 *   - `premise`: `--premise '<METHOD> <path>'` (the zero-send RBAC premise query);
 *   - `prove_oracle`: a named oracle (`--oracle <o>`, or the legacy `--prove <o>` alias) settles two isolated rounds;
 *   - `prove_inline`: a bare `--prove`, or a script that calls `kovo.prove(...)` (or `kovo.proveSlot(...)`, which marks
 *     its probe through `kovo.prove`), settles through the universal witness-gated set settlement (no CLI mode switch
 *     needed: the script's own proof mark selects it);
 *   - `explore`: everything else runs one zero-custody recon round that never settles.
 *
 * `scriptCallsKovoProve` reads the TypeScript AST (`typescript-v6`, the parser every script preflight shares), so a
 * `kovo.prove` inside a comment, a string or a template literal never routes a script into a proof round.
 */
import ts from 'typescript-v6'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'

export type UnifiedKovoRunKind = 'explore' | 'prove_inline' | 'prove_oracle' | 'premise'

/**
 * The routing view of the engine's parsed `kovo-run` argv (`KovoRunArgs` in `engine/coding-swarm/kovo-run-render.ts`):
 * declared here structurally so the verify layer never imports the engine.
 */
interface KovoRunRouteArgs {
  /** `--prove [<oracle>]` / `--oracle <o>`: the named oracle, or `UNIVERSAL_PROVE_ORACLE` for a bare `--prove`. */
  readonly prove?: string
  readonly premise?: string
}

const KOVO_GLOBAL = 'kovo'
/** The `kovo` members that mark a probe: `kovo.prove` and `kovo.proveSlot` (its one-slot choreography over it). */
// @syntactic-regex: the probe-marking `kovo` SDK member names an AST callee is matched against (no vocabulary)
const PROVE_MEMBERS: ReadonlySet<string> = new Set(['prove', 'proveSlot'])

/** `kovo.prove` / `kovo?.prove` / `kovo['prove']` (or `proveSlot`): the callee names a `kovo` probe-marking member. */
function isKovoProveCallee(callee: ts.Expression): boolean {
  const target = ts.isParenthesizedExpression(callee) ? callee.expression : callee
  if (ts.isPropertyAccessExpression(target))
    return (
      ts.isIdentifier(target.expression) &&
      target.expression.text === KOVO_GLOBAL &&
      PROVE_MEMBERS.has(target.name.text)
    )
  if (ts.isElementAccessExpression(target))
    return (
      ts.isIdentifier(target.expression) &&
      target.expression.text === KOVO_GLOBAL &&
      ts.isStringLiteralLike(target.argumentExpression) &&
      PROVE_MEMBERS.has(target.argumentExpression.text)
    )
  return false
}

/** True when the script's syntax tree holds a `kovo.prove(...)` / `kovo.proveSlot(...)` call (never in comments / strings). */
export function scriptCallsKovoProve(scriptSource: string): boolean {
  if (scriptSource.length === 0) return false
  // A script is the BODY of an async function (the round realm's compile shape): parse it as one, so a top-level
  // `await (kovo.prove)(...)` or `return` reads exactly as the host runs it (never `await` as an identifier).
  const sf = ts.createSourceFile(
    '/kovo-run-script.ts',
    `(async () => {\n${scriptSource}\n})`,
    ts.ScriptTarget.Latest,
    false,
    ts.ScriptKind.TS,
  )
  const visit = (node: ts.Node): boolean =>
    (ts.isCallExpression(node) && isKovoProveCallee(node.expression)) ||
    (ts.forEachChild(node, visit) ?? false)
  return visit(sf)
}

/** The host path of one parsed `kovo-run` call (`scriptSource`: the heredoc / stdin / `-e` script, `''` when none). */
export function classifyUnifiedKovoRun(
  args: KovoRunRouteArgs,
  scriptSource: string,
): UnifiedKovoRunKind {
  if (args.premise !== undefined) return 'premise'
  if (args.prove !== undefined && !isUniversalProveOracle(args.prove)) return 'prove_oracle'
  if (args.prove !== undefined || scriptCallsKovoProve(scriptSource)) return 'prove_inline'
  return 'explore'
}
