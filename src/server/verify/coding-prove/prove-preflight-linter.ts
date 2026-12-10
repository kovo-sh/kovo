/**
 * Static pre-flight linter for `--prove` scripts (`layer: verify`): runs before Round 1 opens a sandbox, a broker
 * session or a route-family lease, so an unambiguous typo costs one cheap `ProveDiagnostic` instead of two rounds.
 * It rejects ONLY what can never run:
 *   - an `--oracle` no host settlement routes (`routesOracle`), with the closest routable name;
 *   - `--args` that are not a plain object (the sandbox would silently spread a string / array into `kovo.args`);
 *   - a script V8 cannot compile (the exact compile path of the rounds), with its line / column;
 *   - a non-optional call / dereference of a `kovo.<member>` the frozen sandbox API does not have;
 *   - a string-literal `kovo.mint('<kind>')` the host does not mint.
 * Dynamic scripts always pass: computed members (`kovo[x]`), optional chains (`kovo.x?.()`), non-literal mint kinds
 * and scripts that declare or reassign their own `kovo` binding are never member-linted.
 */
import ts from 'typescript'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { ALLOWED_MINT_KINDS } from './prove-dialects-catalog.ts'
import {
  compileProveScript,
  kovoHttpVerbs,
  sandboxScopeMetadataOf,
  scriptLineOf,
} from './prove-explore.ts'
import { describeOracles, oracleNotRoutableHint } from './prove-oracle-routing.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import type { ProveMintKind } from './prove-round-state.ts'
import { kovoMintUsage } from './prove-sandbox-api.ts'

const HTTP_VERB_MEMBERS: readonly string[] = Object.keys(
  kovoHttpVerbs(() => Promise.resolve(), null),
)

/**
 * Own members of the frozen round `kovo` (`openRoundSandbox`): verbs (enumerated, never called) and scope metadata
 * come from their real builders; the rest mirror the sandbox literal (drift-guarded against a live round's keys).
 */
const KOVO_SANDBOX_MEMBERS: ReadonlySet<string> = new Set([
  ...'round args http mint ws defer note bind adopt browser matrix state'.split(' '),
  ...HTTP_VERB_MEMBERS,
  ...Object.keys(sandboxScopeMetadataOf('', [], [])),
])

/** The kinds `kovo.mint` accepts in a proof round (the host's `PROVE_HOST_MINT_KINDS`). */
const PROVE_MINT_KINDS: ReadonlySet<string> = new Set([
  ...ALLOWED_MINT_KINDS,
  'booleanOperands' satisfies ProveMintKind,
])

const LINT_FILENAME = 'kovo-prove-preflight.js'
const KOVO_RUN_USAGE_LINE = 'kovo-run --help prints every --prove flag'

/** Optimal-string-alignment distance (adjacent transpositions cost 1), case-insensitive. */
function typoDistance(rawA: string, rawB: string): number {
  const [a, b] = [rawA.toLowerCase(), rawB.toLowerCase()]
  const rows: number[][] = [Array.from({ length: b.length + 1 }, (_, j) => j)]
  for (let i = 1; i <= a.length; i += 1) {
    const row = [i]
    for (let j = 1; j <= b.length; j += 1) {
      const swap =
        i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]
          ? rows[i - 2]![j - 2]! + 1
          : Number.POSITIVE_INFINITY
      const edit = rows[i - 1]![j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1)
      row.push(Math.min(rows[i - 1]![j]! + 1, row[j - 1]! + 1, edit, swap))
    }
    rows.push(row)
  }
  return rows[a.length]![b.length]!
}

/** `short` is an in-order (case-insensitive) subsequence of `long`: an abbreviation such as `mutCanary`. */
function abbreviates(short: string, long: string): boolean {
  const [a, b] = [short.toLowerCase(), long.toLowerCase()]
  let i = 0
  for (let j = 0; j < b.length && i < a.length; j += 1) if (a[i] === b[j]) i += 1
  return i === a.length
}

/**
 * The candidate nearest to `name`: abbreviations of a candidate rank first, then by typo distance (ties keep
 * candidate order); `undefined` for an empty candidate list.
 */
function closestOf(
  name: string,
  candidates: Iterable<string>,
): { readonly name: string; readonly distance: number } | undefined {
  const ranked = [...candidates].map(c => ({
    name: c,
    distance: typoDistance(name, c),
    rank: abbreviates(name, c) ? 0 : 1,
  }))
  // `Array#sort` is stable: equal-score candidates keep their order.
  return ranked.sort((x, y) => x.rank - y.rank || x.distance - y.distance)[0]
}

/** A one-character slip per three characters of the name reads as a typo of the candidate, not another intent. */
const isTypoOf = (name: string, distance: number): boolean =>
  distance <= Math.max(1, Math.floor(name.length / 3))

interface LintFinding {
  readonly line: number
  readonly column: number
  readonly message: string
  readonly fix: string
}

/** `kovo` resolves to something else when the script declares or assigns its own binding of that name. */
function scriptRebindsKovo(sf: ts.SourceFile): boolean {
  let rebinds = false
  const visit = (node: ts.Node): void => {
    if (rebinds) return
    if (ts.isIdentifier(node) && node.text === 'kovo') {
      const p = node.parent
      const declares =
        (ts.isVariableDeclaration(p) ||
          ts.isParameter(p) ||
          ts.isBindingElement(p) ||
          ts.isFunctionDeclaration(p) ||
          ts.isFunctionExpression(p) ||
          ts.isClassDeclaration(p) ||
          ts.isClassExpression(p)) &&
        p.name === node
      const assigns = ts.isBinaryExpression(p) && p.left === node
      // `({ kovo } = value)`: a destructuring assignment target.
      const pattern = ts.isShorthandPropertyAssignment(p) ? p.parent.parent : undefined
      const destructures =
        pattern !== undefined && ts.isBinaryExpression(pattern) && pattern.left === p.parent
      if (declares || assigns || destructures) {
        rebinds = true
        return
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return rebinds
}

/** A `kovo.<member>` read whose value is then called or dereferenced without an optional chain. */
function isHardUse(access: ts.PropertyAccessExpression): boolean {
  if (access.questionDotToken) return false
  const p = access.parent
  if (ts.isCallExpression(p)) return p.expression === access && !p.questionDotToken
  if (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) {
    return p.expression === access && !p.questionDotToken
  }
  return false
}

function memberFinding(sf: ts.SourceFile, access: ts.PropertyAccessExpression): LintFinding {
  const name = access.name.text
  const at = sf.getLineAndCharacterOfPosition(access.name.getStart(sf))
  const near = closestOf(name, KOVO_SANDBOX_MEMBERS)
  const verbs = HTTP_VERB_MEMBERS.filter(v => v !== 'fetchPageBundles').join('/')
  const fix =
    near && isTypoOf(name, near.distance)
      ? `did you mean "kovo.${near.name}"?`
      : `send requests with kovo.http(persona, 'METHOD /path', opts?) or kovo.${verbs}(persona, url, opts?)`
  return {
    line: at.line + 1,
    column: at.character + 1,
    message: `kovo.${name} is not a kovo member`,
    fix: `${fix} (members: ${[...KOVO_SANDBOX_MEMBERS].join(', ')})`,
  }
}

function mintFinding(sf: ts.SourceFile, kindArg: ts.StringLiteralLike): LintFinding {
  const at = sf.getLineAndCharacterOfPosition(kindArg.getStart(sf))
  const near = closestOf(kindArg.text, PROVE_MINT_KINDS)
  return {
    line: at.line + 1,
    column: at.character + 1,
    message: `kovo.mint(${JSON.stringify(kindArg.text)}) is not a host mint kind`,
    fix: `${near ? `did you mean "${near.name}"? ` : ''}${kovoMintUsage(PROVE_MINT_KINDS)}`,
  }
}

/** Member + mint-kind findings over the script AST (empty when the script rebinds `kovo`). */
function kovoApiFindings(script: string): LintFinding[] {
  const sf = ts.createSourceFile(
    LINT_FILENAME,
    script,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  )
  if (scriptRebindsKovo(sf)) return []
  const findings: LintFinding[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isPropertyAccessExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'kovo'
    ) {
      if (!KOVO_SANDBOX_MEMBERS.has(node.name.text) && isHardUse(node)) {
        findings.push(memberFinding(sf, node))
      }
      const call = node.parent
      const kind =
        ts.isCallExpression(call) && call.expression === node ? call.arguments[0] : undefined
      if (node.name.text === 'mint' && kind && ts.isStringLiteralLike(kind)) {
        if (!PROVE_MINT_KINDS.has(kind.text)) findings.push(mintFinding(sf, kind))
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return findings
}

/** 1-based column of a V8 compile error: the caret line under the offending source line of its stack. */
function syntaxColumnOf(err: SyntaxError): number | undefined {
  const lines = (err.stack ?? '').split('\n')
  const caret = lines.findIndex(l => /^\s*\^+\s*$/.test(l))
  return caret > 0 ? lines[caret]!.indexOf('^') + 1 : undefined
}

function syntaxDiagnostic(input: ProofScriptInput, err: SyntaxError): ProveDiagnostic {
  const line = scriptLineOf(err, LINT_FILENAME)
  const column = syntaxColumnOf(err)
  const source = line === undefined ? undefined : input.script.split('\n')[line - 1]?.trim()
  const where = line === undefined ? '' : ` at line ${line}${column ? `:${column}` : ''}`
  return {
    code: 'script_error',
    observed: `preflight: SyntaxError${where}: ${err.message}; no round ran, no request sent`,
    expected: 'a script that compiles as the body of an async function',
    fix: [
      ...(source ? [`line ${line}: ${source}`] : []),
      `fix the syntax, then re-run kovo-run --prove ${input.oracle}`,
    ],
    ...(line !== undefined ? { errorLine: line } : {}),
  }
}

/** The same `sandbox_api_misuse` the round would raise at runtime, caught statically with every site listed. */
function findingsDiagnostic(findings: readonly LintFinding[]): ProveDiagnostic {
  const first = findings[0]!
  return {
    code: 'sandbox_api_misuse',
    observed: `preflight: ${findings.map(f => `${f.message} (line ${f.line}:${f.column})`).join('; ')}; no request sent`,
    expected: 'kovo.* calls the frozen round sandbox provides',
    fix: [...new Set(findings.map(f => `line ${f.line}: ${f.fix}`))],
    errorLine: first.line,
  }
}

/** A pre-flight rejection: the diagnostic, and whether it faults the script text (vs the call's oracle / args). */
export interface ProvePreflightRejection {
  readonly diagnostic: ProveDiagnostic
  readonly scriptError: boolean
}

/** Host-side oracle facts the lint needs (`CodingProveHost.routesOracle` / `listOracles`). */
export interface ProvePreflightOracles {
  readonly routesOracle: (oracle: string) => boolean
  readonly listOracles: () => readonly string[]
}

/**
 * Static pre-flight of a `--prove` call; `null` when nothing is unambiguously wrong. Never touches the target,
 * the broker, the mint oracle or a route-family lease (the caller has validated `oracle` / `script` are strings).
 */
export function lintProofScriptBeforeRun(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProvePreflightRejection | null {
  if (!oracles.routesOracle(input.oracle)) {
    // Aliases route too (`resolveOracleRoute`), so a typo of an alias suggests that alias.
    const aliases = describeOracles().flatMap(r => r.aliases)
    const near = closestOf(input.oracle.trim(), [...oracles.listOracles(), ...aliases])
    const diagnostic: ProveDiagnostic = {
      code: 'oracle_not_routable',
      observed: `preflight: --prove ${JSON.stringify(input.oracle)} routes to no host settlement; no request sent`,
      expected: oracleNotRoutableHint(input.oracle),
      fix: [
        ...(near ? [`did you mean "${near.name}"? kovo-run --prove ${near.name}`] : []),
        KOVO_RUN_USAGE_LINE,
      ],
    }
    return { diagnostic, scriptError: false }
  }
  const args: unknown = input.args
  if (args !== undefined && (args === null || typeof args !== 'object' || Array.isArray(args))) {
    const diagnostic: ProveDiagnostic = {
      code: 'invalid_args',
      observed: `preflight: args is ${Array.isArray(args) ? 'an array' : args === null ? 'null' : typeof args}`,
      expected: 'args: a plain JSON object (read in the script as kovo.args.<key>)',
      fix: ['pass args as { key: value } or omit them', KOVO_RUN_USAGE_LINE],
    }
    return { diagnostic, scriptError: false }
  }
  try {
    compileProveScript(input.script, LINT_FILENAME, false)
  } catch (err) {
    if (err instanceof SyntaxError)
      return { diagnostic: syntaxDiagnostic(input, err), scriptError: true }
    throw err
  }
  const findings = kovoApiFindings(input.script)
  if (findings.length === 0) return null
  return { diagnostic: findingsDiagnostic(findings), scriptError: true }
}
