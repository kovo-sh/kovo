/**
 * Runtime-facing execution ports (Council 15 Phase 2B).
 *
 * The runtime layer (sandbox worker backend, agent prompt builders) applies two transforms without importing the
 * verify layer:
 *  - the inline `kovo_verify` script normalizer `prepareVerifyScript` — a pure string primitive that lives HERE as
 *    the single definition; `verify/script/verify-runner.ts` (local attempts) re-exports it and the sandbox
 *    worker backend (`runtime/sandbox/worker-backend.ts`) stages scripts through it;
 *  - the response-policy evidence projection (`response-checks.ts:responseEvidence`), whose rule table lives in
 *    the storage layer, so `response-checks.ts` registers it here at load time. There is no inert default: a
 *    response-analysis prompt built without it registered is a wiring bug and fails closed.
 */
import ts from 'typescript'
import type { PreparedObservation, ResponseCheckId } from '../../../domain.ts'
import { defineLatePort } from './late-port.ts'

/** Structural view of an observation the response-evidence projection reads. */
export interface ResponseEvidenceObservation extends PreparedObservation {
  origin: string
  finalOrigin: string
  source: string
}

/** Projects the observed fields for the selected response checks. */
export type ResponseEvidenceBuilder = (
  observation: ResponseEvidenceObservation,
  checks: readonly ResponseCheckId[],
) => Record<string, unknown>

const responseEvidenceBuilder = defineLatePort<ResponseEvidenceBuilder>(
  'The response evidence builder',
  'response-checks.ts',
)

/** Install the response-evidence projection (called once by `response-checks.ts` at load). */
export const registerResponseEvidenceBuilder = responseEvidenceBuilder.register

/** Project response-check evidence through the registered builder. */
export function buildResponseEvidence(
  observation: ResponseEvidenceObservation,
  checks: readonly ResponseCheckId[],
): Record<string, unknown> {
  return responseEvidenceBuilder.get()(observation, checks)
}

/** Strip accidental outer markdown code fences (```ts ... ```) from LLM scripts. */
export function stripCodeFences(rawCode: string): string {
  const trimmed = rawCode.trim()
  const match = /^```[a-zA-Z0-9_-]*[ \t]*\r?\n([\s\S]*?)\r?\n```$/.exec(trimmed)
  return match ? match[1]! : rawCode
}

const SDK_MODULE = './kovo_verify.ts'
const SDK_SPECIFIER_RE = /^(?:\.\/)?kovo_verify(?:\.(?:ts|mts|js|mjs))?$/
const SELF_RUNNERS: ReadonlySet<string> = new Set([
  'runVerification',
  'runEntrypoint',
  '__kovo_run',
])
const HOOKS = ['verify', 'setup', 'cleanup'] as const
type TextEdit = readonly [start: number, end: number, text: string]

/**
 * Shape of an inline `kovo_verify` script from ONE TypeScript AST pass (shared with the alias detector):
 * SDK module specifiers as written, self-run (`runEntrypoint(...)` / `KOVO_PROOF_RESULT_FILE`), top-level
 * `export default`, top-level `verify` / `setup` / `cleanup` hooks, `ctx` identifiers, object-literal keys.
 */
export function verifyScriptShape(code: string) {
  const file = ts.createSourceFile('kovo_verify_script.ts', code, ts.ScriptTarget.Latest, true)
  const sdkSpecifiers: string[] = []
  const edits: TextEdit[] = []
  const hooks = new Set<string>()
  const propertyKeys = new Set<string>()
  let [runsItself, callsDefineVerification, importsDefineVerification, usesCtx] = [
    false,
    false,
    false,
    false,
  ]
  const sdkSpecifier = (node: ts.Node | undefined): void => {
    if (!node || !ts.isStringLiteralLike(node) || !SDK_SPECIFIER_RE.test(node.text)) return
    sdkSpecifiers.push(node.text)
    edits.push([node.getStart(file), node.getEnd(), `'${SDK_MODULE}'`])
  }
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node) || ts.isStringLiteralLike(node)) {
      usesCtx ||= ts.isIdentifier(node) && node.text === 'ctx'
      runsItself ||= node.text === 'KOVO_PROOF_RESULT_FILE'
    } else if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      sdkSpecifier(node.moduleSpecifier)
    } else if (ts.isImportSpecifier(node)) {
      importsDefineVerification ||= (node.propertyName ?? node.name).text === 'defineVerification'
    } else if (ts.isPropertyAssignment(node) && !ts.isComputedPropertyName(node.name)) {
      propertyKeys.add(node.name.text)
    } else if (ts.isCallExpression(node)) {
      const callee = ts.isPropertyAccessExpression(node.expression)
        ? node.expression.name
        : node.expression
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) sdkSpecifier(node.arguments[0])
      runsItself ||= ts.isIdentifier(callee) && SELF_RUNNERS.has(callee.text)
      callsDefineVerification ||= ts.isIdentifier(callee) && callee.text === 'defineVerification'
    }
    ts.forEachChild(node, visit)
  }
  visit(file)
  let exportsDefault = false
  for (const stmt of file.statements) {
    const defaultKw = ts.canHaveModifiers(stmt)
      ? ts.getModifiers(stmt)?.find(m => m.kind === ts.SyntaxKind.DefaultKeyword)
      : undefined
    if ((ts.isExportAssignment(stmt) && !stmt.isExportEquals) || defaultKw) {
      // `export default` (trailing whitespace kept) -> the binding the wrapper invokes.
      const end = ts.isExportAssignment(stmt) ? stmt.expression.getFullStart() : defaultKw!.getEnd()
      edits.push([stmt.getStart(file), end, 'const __kovo_default_export ='])
      exportsDefault = true
    } else if (ts.isFunctionDeclaration(stmt) && stmt.name) {
      hooks.add(stmt.name.text)
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name)) hooks.add(decl.name.text)
      }
    }
  }
  edits.sort((x, y) => x[0] - y[0])
  return {
    statements: file.statements,
    edits,
    sdkSpecifiers,
    runsItself,
    callsDefineVerification,
    importsDefineVerification,
    exportsDefault,
    hooks: new Set(HOOKS.filter(hook => hooks.has(hook))),
    usesCtx,
    propertyKeys,
  }
}

/** `code[from, to)` with every edit inside that range applied (edits are sorted and disjoint). */
function applyEdits(code: string, edits: readonly TextEdit[], from = 0, to = code.length): string {
  let out = ''
  let cursor = from
  for (const [start, end, text] of edits) {
    if (start < from || end > to) continue
    out += code.slice(cursor, start) + text
    cursor = end
  }
  return out + code.slice(cursor, to)
}

/** A lone `async (ctx) => {...}` / `function (ctx) {...}` statement: the script IS the entrypoint. */
function standaloneEntrypoint(stmt: ts.Statement): ts.Node | undefined {
  const fn = ts.isExpressionStatement(stmt) ? stmt.expression : stmt
  const anonymousDecl = ts.isFunctionDeclaration(fn) && !fn.name?.text
  if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn) && !anonymousDecl) return undefined
  const first = fn.parameters[0]?.name
  return first && ts.isIdentifier(first) && first.text === 'ctx' ? fn : undefined
}

/**
 * Normalize an inline `kovo_verify` script so every documented authoring style works identically:
 *   1. Explicit `runVerification(...)` / `runEntrypoint(...)` / `KOVO_PROOF_RESULT_FILE` -> run as-is (with SDK import paths normalized).
 *   2. `export default async (ctx) => ...` / `export default defineVerification(...)` / `export default { verify(ctx) {} }` -> invoke via `runEntrypoint`.
 *   3. Named `export async function verify(ctx)` / `async function verify(ctx)` -> invoke via `runEntrypoint`.
 *   4. Bare inline script body using `ctx` (`await ctx.prove_access_boundary(...)`) -> wrap in `runEntrypoint(async (ctx) => { ... })`.
 *   5. Standalone scripts without `ctx` (e.g. stdout-only or raw probes) -> run verbatim (fail closed as `claims_missing`).
 *
 * Idempotent: calling twice produces the exact same output. Never fabricates claims.
 */
export function prepareVerifyScript(
  rawCode: string,
  runtime: 'ts' = 'ts',
  defaultTitle?: string,
): string {
  if (runtime !== 'ts') {
    throw new Error(
      `Unsupported verification runtime: ${String(runtime)}. kovo_verify supports TypeScript only (runtime='ts').`,
    )
  }
  const unfenced = stripCodeFences(rawCode)
  if (!unfenced.trim()) return rawCode
  const titleLiteral = JSON.stringify(defaultTitle?.trim() || 'Verification script proof')
  const shape = verifyScriptShape(unfenced)
  const { edits, statements } = shape
  if (shape.runsItself) return applyEdits(unfenced, edits)

  const needsDefineAlias = shape.callsDefineVerification && !shape.importsDefineVerification
  const sdkImport = needsDefineAlias
    ? `import { defineVerification, runEntrypoint as __kovo_run } from '${SDK_MODULE}'\n`
    : `import { runEntrypoint as __kovo_run } from '${SDK_MODULE}'\n`

  if (shape.exportsDefault) {
    const rewritten = applyEdits(unfenced, edits)
    return `${sdkImport}${rewritten}\n;\nawait __kovo_run(__kovo_default_export, ${titleLiteral})\n`
  }

  if (shape.hooks.has('verify')) {
    const hooks = [...shape.hooks].join(', ')
    return `${sdkImport}${applyEdits(unfenced, edits)}\n;\nawait __kovo_run({ ${hooks} }, ${titleLiteral})\n`
  }

  if (!shape.usesCtx) return applyEdits(unfenced, edits)
  const leading = statements.findIndex(
    st => !ts.isImportDeclaration(st) && !ts.isImportEqualsDeclaration(st),
  )
  const importCount = leading === -1 ? statements.length : leading
  const importsEnd = importCount > 0 ? statements[importCount - 1]!.getEnd() : 0
  const imports = applyEdits(unfenced, edits, 0, importsEnd)
  const prefix = importCount > 0 ? `${sdkImport}${imports}\n` : sdkImport
  const body = statements.slice(importCount)
  const entry = body.length === 1 ? standaloneEntrypoint(body[0]!) : undefined
  if (entry) {
    const expr = applyEdits(unfenced, edits, entry.getStart(), entry.getEnd())
    return `${prefix}await __kovo_run((\n${expr}\n), ${titleLiteral})\n`
  }
  return `${prefix}await __kovo_run(async (ctx) => {\n${applyEdits(unfenced, edits, importsEnd)}\n}, ${titleLiteral})\n`
}
