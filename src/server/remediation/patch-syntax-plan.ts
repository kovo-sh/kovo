/**
 * The single per-file syntax-check plan for patch Gate 1 (Council c76 M10).
 *
 * One `path.extname` switch decides which host-local native parser (if any) checks a patched file; the static AST
 * check, the offline syntax run, and the unparsed partition all consume this plan instead of re-matching extensions.
 * Every extension outside the switch (any language, rare spellings included) is `build_required`: verified only by the
 * repo's own build/test run, fail closed otherwise.
 */
import { extname } from 'node:path'

export type PatchSyntaxPlan =
  /** Plain JavaScript: TypeScript transpile parse, or `node --check` when the compiler is absent. */
  | { readonly kind: 'javascript' }
  /** TypeScript / JSX: TypeScript transpile parse only (`node --check` cannot parse them). */
  | { readonly kind: 'typescript' }
  | { readonly kind: 'python' }
  | { readonly kind: 'json' }
  /** No host-local parser: only a passing repo build/test run verifies this file. */
  | { readonly kind: 'build_required'; readonly extension: string }

export function patchSyntaxPlan(relPath: string): PatchSyntaxPlan {
  const ext = extname(relPath).toLowerCase()
  switch (ext) {
    case '.js':
    case '.cjs':
    case '.mjs':
      return { kind: 'javascript' }
    case '.ts':
    case '.cts':
    case '.mts':
    case '.tsx':
    case '.jsx':
      return { kind: 'typescript' }
    case '.py':
      return { kind: 'python' }
    case '.json':
      return { kind: 'json' }
    default:
      return { kind: 'build_required', extension: ext.slice(1) }
  }
}
