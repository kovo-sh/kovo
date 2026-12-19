/**
 * c111 W0-B static guard: every LIVE `kernel.evaluateCausalProof` settlement in `src/server/verify/` runs through the
 * run's KIS tap (`evaluateCausalProofWithKis`), so each confirmed AND rejected causal evaluation persists a replayable
 * capsule. A private, un-tapped causal kernel (the deleted `OOB_CAUSAL_KERNEL`) would settle rounds no replay can see.
 *
 * The only other value-level reach for `evaluateCausalProof` is the offline counterfactual replay, which re-evaluates an
 * already-persisted capsule (never a live verdict).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const VERIFY_ROOT = join(REPO_ROOT, 'src', 'server', 'verify')
/** The ONE live call site (`file`, enclosing function). */
const TAP = {
  file: 'src/server/verify/coding-prove/prove-causal-authz-settlement.ts',
  fn: 'evaluateCausalProofWithKis',
}
/** Offline replay of an already-persisted capsule (`scripts/check-kis-flips.mts`, `kovo-why`): not a live settlement. */
const OFFLINE_REPLAY = 'src/server/verify/diagnostics/counterfactual-diff.ts'
const PRIVATE_KERNEL = 'OOB_CAUSAL_KERNEL'

function* tsFiles(dir: string): Generator<string> {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) yield* tsFiles(p)
    else if (e.name.endsWith('.ts') && !e.name.endsWith('.d.ts')) yield p
  }
}

function enclosingFunctionName(node: ts.Node): string | null {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent)
    if (ts.isFunctionDeclaration(n) && n.name) return n.name.text
  return null
}

interface TapViolation {
  readonly file: string
  readonly line: number
  readonly rule: string
}

interface TapScan {
  readonly violations: TapViolation[]
  /** Value-level `evaluateCausalProof` reaches inside the one live tap function. */
  readonly tapped: number
}

function scanTap(file: string, source: string): TapScan {
  if (!source.includes('evaluateCausalProof') && !source.includes(PRIVATE_KERNEL))
    return { violations: [], tapped: 0 }
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true)
  const out: TapViolation[] = []
  let tapped = 0
  const at = (node: ts.Node, rule: string) =>
    out.push({ file, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, rule })
  const visit = (node: ts.Node): void => {
    // Any value-level reach: `x.evaluateCausalProof`, `x?.evaluateCausalProof`, `x['evaluateCausalProof']`, or a
    // destructured `{ evaluateCausalProof }` binding.
    const reached =
      (ts.isPropertyAccessExpression(node) && node.name.text === 'evaluateCausalProof') ||
      (ts.isElementAccessExpression(node) &&
        ts.isStringLiteralLike(node.argumentExpression) &&
        node.argumentExpression.text === 'evaluateCausalProof') ||
      (ts.isBindingElement(node) &&
        (node.propertyName ?? node.name).getText(sf) === 'evaluateCausalProof')
    if (reached) {
      const live = file === TAP.file && enclosingFunctionName(node) === TAP.fn
      if (live) tapped += 1
      else if (file !== OFFLINE_REPLAY) at(node, 'untapped_evaluate_causal_proof')
    }
    if (ts.isIdentifier(node) && node.text === PRIVATE_KERNEL) at(node, 'private_causal_kernel')
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { violations: out, tapped }
}

const violationsOf = (file: string, source: string): TapViolation[] =>
  scanTap(file, source).violations

/** Argument texts of every `callee(...)` call in one source file (AST, not text probing). */
function callArgsOf(file: string, source: string, callee: string): string[][] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true)
  const calls: string[][] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && node.expression.getText(sf) === callee)
      calls.push(node.arguments.map(a => a.getText(sf)))
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return calls
}

describe('c111 W0-B causal proof KIS tap guard', () => {
  it('zero un-tapped evaluateCausalProof reaches and zero private causal kernels in src/server/verify/', () => {
    const violations: TapViolation[] = []
    let tapped = 0
    for (const path of tsFiles(VERIFY_ROOT)) {
      const file = relative(REPO_ROOT, path)
      const scan = scanTap(file, readFileSync(path, 'utf8'))
      violations.push(...scan.violations)
      if (file === TAP.file) tapped = scan.tapped
    }
    assert.deepEqual(violations, [])
    assert.equal(tapped, 1, 'the KIS tap is the one live evaluateCausalProof call site')
  })

  it('the OOB causal settlement routes through the KIS tap', () => {
    const producer = 'src/server/verify/coding-prove/prove-causal-oob-producer.ts'
    assert.deepEqual(
      callArgsOf(
        producer,
        readFileSync(join(REPO_ROOT, producer), 'utf8'),
        'evaluateCausalProofWithKis',
      ),
      [['core', 'arming.request']],
    )
  })

  it('the detector is not vacuous: each un-tapped shape is flagged', () => {
    const bad = [
      'const OOB_CAUSAL_KERNEL = createProveHostKernel()',
      'const r = kernel.evaluateCausalProof(request)',
      "const s = kernel['evaluateCausalProof'](request)",
      'const { evaluateCausalProof } = kernel',
    ].join('\n')
    assert.deepEqual(
      violationsOf('src/server/verify/coding-prove/x.ts', bad).map(v => [v.line, v.rule]),
      [
        [1, 'private_causal_kernel'],
        [2, 'untapped_evaluate_causal_proof'],
        [3, 'untapped_evaluate_causal_proof'],
        [4, 'untapped_evaluate_causal_proof'],
      ],
    )
    const tap =
      'function evaluateCausalProofWithKis(core, request) { return core.kernel.evaluateCausalProof(request) }'
    assert.deepEqual(violationsOf(TAP.file, tap), [])
    assert.equal(
      violationsOf(TAP.file, `function other(k, r) { return k.evaluateCausalProof(r) }`).length,
      1,
    )
  })
})
