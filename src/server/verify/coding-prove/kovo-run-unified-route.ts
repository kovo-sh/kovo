/**
 * The ONE `kovo-run` script-shape router (`layer: verify`): which host path one parsed `kovo-run` call takes, from its
 * flags and its script's syntax tree alone (no LLM, no request, no heuristic over prose):
 *
 *   - `premise`: `--premise '<METHOD> <path>'` (the zero-send RBAC premise query);
 *   - `prove_oracle`: a named oracle (`--oracle <o>`, or the legacy `--prove <o>` alias) settles two isolated rounds;
 *   - `prove_inline`: a bare `--prove`, or a script that calls a proof primitive (`kovo.probe`, `kovo.control`,
 *     `kovo.forgeSession`, or `kovo.crossSite(...)` itself), settles through the universal witness-gated set
 *     settlement (no CLI mode switch needed: the script's own proof mark selects it);
 *   - `explore`: everything else runs one zero-custody recon round that never settles. That includes the one-call
 *     transports `kovo.crossSite.submitForm(...)` and `kovo.crossSite.ws(...)` outside a proof block: they only send.
 *
 * `scriptCallsKovoProve` reads the TypeScript AST (`typescript-v6`, the parser every script preflight shares), so a
 * proof mark inside a comment, a string or a template literal never routes a script into a proof round.
 */
import type ts from 'typescript-v6'
import { compiler } from './ts-compiler.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'

export type UnifiedKovoRunKind = 'explore' | 'prove_inline' | 'prove_oracle' | 'premise'

/**
 * The routing view of the engine's parsed `kovo-run` argv (`KovoRunCommand` in `engine/coding-swarm/kovo-run-render.ts`):
 * declared here structurally so the verify layer never imports the engine.
 */
interface KovoRunRouteArgs {
  /** `--prove [<oracle>]` / `--oracle <o>`: the named oracle, or `UNIVERSAL_PROVE_ORACLE` for a bare `--prove`. */
  readonly prove?: string
  readonly premise?: string
}

const KOVO_GLOBAL = 'kovo'
/**
 * The `kovo` members whose direct call only a proof round settles. `kovo.crossSite(...)` is one; a call to its members
 * (`kovo.crossSite.submitForm(...)`, `kovo.crossSite.ws(...)`) is not, and neither is `kovo.setup(...)`.
 */
const isProofMember = (name: string): boolean =>
  name === 'probe' || name === 'control' || name === 'forgeSession' || name === 'crossSite'

/** `kovo.probe` / `kovo?.probe` / `kovo['probe']`: the callee is a proof member read directly off `kovo`. */
function isKovoProveCallee(callee: ts.Expression): boolean {
  const ts = compiler()
  const target = ts.isParenthesizedExpression(callee) ? callee.expression : callee
  if (ts.isPropertyAccessExpression(target))
    return (
      ts.isIdentifier(target.expression) &&
      target.expression.text === KOVO_GLOBAL &&
      isProofMember(target.name.text)
    )
  if (ts.isElementAccessExpression(target))
    return (
      ts.isIdentifier(target.expression) &&
      target.expression.text === KOVO_GLOBAL &&
      ts.isStringLiteralLike(target.argumentExpression) &&
      isProofMember(target.argumentExpression.text)
    )
  return false
}

/** True when the script's syntax tree holds a proof primitive's call (never in comments / strings). */
export function scriptCallsKovoProve(scriptSource: string): boolean {
  const ts = compiler()
  if (scriptSource.length === 0) return false
  // A script is the BODY of an async function (the round realm's compile shape): parse it as one, so a top-level
  // `await (kovo.probe)(...)` or `return` reads exactly as the host runs it (never `await` as an identifier).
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
