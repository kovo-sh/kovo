/**
 * Kernel origin-kind fence (`check-layer-boundaries.ts` rule 11, EP-W1 M4c).
 *
 * `ExchangeOriginKind` (`src/server/evidence-provenance.ts`) is telemetry only: which host surface (phase0, browser,
 * explore, prove round, watchdog) put an exchange on the wire. A confirmation must rest on wire facts and host order,
 * never on where the traffic came from, so no `src/server/kernel/**` file may name the type at all: no import (type or
 * value, aliased or not), no `import('...').ExchangeOriginKind` type query, no re-export. The scan is over the parsed
 * AST (every `Identifier` node), never a text pattern, so comments and string literals never trip it. Never baselineable.
 */
import ts from 'typescript-v6'

export const KERNEL_FENCED_SYMBOL = 'ExchangeOriginKind'
const KERNEL_PREFIX = 'src/server/kernel/'

export interface KernelOriginKindReference {
  readonly file: string
  readonly line: number
  readonly detail: string
}

/** Every AST reference to `ExchangeOriginKind` in a `src/server/kernel/**` file among `files`. */
export function kernelOriginKindReferences(
  files: readonly string[],
  textOf: (file: string) => string,
): KernelOriginKindReference[] {
  const out: KernelOriginKindReference[] = []
  for (const file of files) {
    if (!file.startsWith(KERNEL_PREFIX)) continue
    const text = textOf(file)
    // Exact-symbol pre-filter: a file that never spells the name cannot reference it (skips the parse).
    if (!text.includes(KERNEL_FENCED_SYMBOL)) continue
    const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
    const visit = (node: ts.Node): void => {
      if (ts.isIdentifier(node) && node.text === KERNEL_FENCED_SYMBOL) {
        out.push({
          file,
          line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1,
          detail:
            `kernel file references telemetry-only ${KERNEL_FENCED_SYMBOL}; a verdict reads wire facts and host ` +
            'order, never the host surface that sent the exchange',
        })
      }
      ts.forEachChild(node, visit)
    }
    visit(source)
  }
  return out
}
