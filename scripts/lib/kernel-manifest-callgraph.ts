/**
 * Confirmation-kernel call-graph attribution for `scripts/gen-kernel-manifest.ts` (Seed 3).
 *
 * Every root is walked independently over a memoized callee-edge graph, so a helper reached from
 * several roots lists every one of them in `reachableFrom`. (The previous single shared `visited` set
 * was first-visitor-wins: a helper already walked from an earlier root was never re-attributed to a later
 * root, so `reachableFrom` depended on worklist order.) Kernel membership is the union over roots and is
 * unchanged by per-root attribution.
 */
import { relative } from 'node:path'
import ts from 'typescript-v6'

export interface CallGraphRoot {
  node: ts.Node
  /** `<file>::<symbol>` label recorded in `reachableFrom` of every file the root reaches. */
  originLabel: string
}

export interface KernelCallGraphOptions {
  checker: ts.TypeChecker
  absRoot: string
  roots: readonly CallGraphRoot[]
  /** Files eligible for kernel membership (`src/server/**` non-test `.ts`). */
  isServerSource: (rel: string) => boolean
  /** Non-verdict infrastructure boundaries where the walk stops. */
  isInfraBoundary: (rel: string) => boolean
}

interface CalleeEdge {
  targetRel: string
  callable: ts.Node | null
}

const normalizeRel = (absRoot: string, absPath: string): string =>
  relative(absRoot, absPath).replace(/\\/g, '/')

function resolveTargetSymbol(checker: ts.TypeChecker, node: ts.Node): ts.Symbol | undefined {
  const sym = checker.getSymbolAtLocation(node)
  if (!sym) return undefined
  if ((sym.flags & ts.SymbolFlags.Alias) === 0) return sym
  try {
    return checker.getAliasedSymbol(sym)
  } catch {
    // Unresolvable alias (e.g. a re-export of a missing module): attribute to the alias itself.
    return sym
  }
}

function unwrapCallableDeclaration(decl: ts.Declaration): ts.Node | null {
  if (
    ts.isFunctionDeclaration(decl) ||
    ts.isMethodDeclaration(decl) ||
    ts.isArrowFunction(decl) ||
    ts.isFunctionExpression(decl) ||
    ts.isClassDeclaration(decl)
  ) {
    return decl
  }
  if (ts.isVariableDeclaration(decl) && decl.initializer) return decl.initializer
  return null
}

/**
 * Walk every root's transitive callees. Returns, per reached kernel file, the set of root labels that
 * reach it (a root's own file is never attributed to itself).
 */
export function walkKernelCallGraph(opts: KernelCallGraphOptions): Map<string, Set<string>> {
  const edgesByNode = new Map<ts.Node, CalleeEdge[]>()
  const edgesOf = (node: ts.Node): CalleeEdge[] => {
    const cached = edgesByNode.get(node)
    if (cached) return cached
    const edges: CalleeEdge[] = []
    const visit = (curr: ts.Node): void => {
      if (ts.isCallExpression(curr) || ts.isNewExpression(curr)) {
        const calleeExpr = curr.expression
        const target = ts.isPropertyAccessExpression(calleeExpr) ? calleeExpr.name : calleeExpr
        for (const decl of resolveTargetSymbol(opts.checker, target)?.declarations ?? []) {
          const targetRel = normalizeRel(opts.absRoot, decl.getSourceFile().fileName)
          if (!opts.isServerSource(targetRel) || opts.isInfraBoundary(targetRel)) continue
          edges.push({ targetRel, callable: unwrapCallableDeclaration(decl) })
        }
      }
      ts.forEachChild(curr, visit)
    }
    visit(node)
    edgesByNode.set(node, edges)
    return edges
  }

  const reachableFrom = new Map<string, Set<string>>()
  for (const root of opts.roots) {
    const visited = new Set<ts.Node>([root.node])
    const stack: ts.Node[] = [root.node]
    while (stack.length > 0) {
      for (const { targetRel, callable } of edgesOf(stack.pop()!)) {
        let origins = reachableFrom.get(targetRel)
        if (!origins) reachableFrom.set(targetRel, (origins = new Set()))
        if (!root.originLabel.startsWith(`${targetRel}::`)) origins.add(root.originLabel)
        if (callable && !visited.has(callable)) {
          visited.add(callable)
          stack.push(callable)
        }
      }
    }
  }
  return reachableFrom
}
