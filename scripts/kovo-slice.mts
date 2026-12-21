#!/usr/bin/env node
/**
 * `kovo-slice`: backward def-use slice of one source line (language-agnostic, Tree-sitter grammars).
 *
 *   node scripts/kovo-slice.mts --file <path> --line <n> [--symbol <name>] [--json]
 *
 * Without `--symbol` the criterion is every name read on the line. Text output is `grep -n` style (`NN:source`,
 * `--` between non-adjacent groups) followed by `# unresolved:` and `# import` lines; `--json` prints the full result.
 * Exit 0 sliced, 1 not sliceable (unsupported language / line out of range / parse failure), 2 usage error.
 */
import { parseArgs } from 'node:util'
import {
  backwardSlice,
  SLICE_SUPPORTED_EXTENSIONS,
  type BackwardSliceResult,
} from '../src/server/verify/fuzzer/index.ts'

const USAGE = `Usage: node scripts/kovo-slice.mts --file <path> --line <n> [--symbol <name>] [--json]

Backward def-use slice feeding <path>:<n>: the lines binding the needed names (followed transitively), the header
line of every enclosing function / branch / loop, and one hop into relatively imported top-level definitions.

Options:
  --file <path>     source file (${SLICE_SUPPORTED_EXTENSIONS.join(' ')})
  --line <n>        1-based criterion line
  --symbol <name>   slice only the value of <name> at that line (default: every name read on the line)
  --json            print the full JSON result
  --help            show this help`

function renderText(result: Extract<BackwardSliceResult, { kind: 'sliced' }>): string {
  const out = [result.text]
  if (result.unresolvedSymbols.length > 0)
    out.push(`# unresolved: ${result.unresolvedSymbols.join(' ')}`)
  for (const hop of result.imports) {
    out.push(
      `# import ${hop.symbol} from '${hop.specifier}' -> ${hop.resolvedFile ?? '(unresolved)'}`,
    )
    for (const def of hop.definitions) out.push(def.text)
  }
  return out.join('\n')
}

async function main(argv: readonly string[]): Promise<number> {
  let values: { file?: string; line?: string; symbol?: string; json?: boolean; help?: boolean }
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        file: { type: 'string' },
        line: { type: 'string' },
        symbol: { type: 'string' },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', default: false },
      },
      strict: true,
    }).values
  } catch (err) {
    process.stderr.write(
      `kovo-slice: ${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`,
    )
    return 2
  }
  if (values.help === true) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const line = Number(values.line)
  if (values.file === undefined || !Number.isInteger(line) || line < 1) {
    process.stderr.write(
      `kovo-slice: --file and a positive integer --line are required\n${USAGE}\n`,
    )
    return 2
  }
  const result = await backwardSlice({
    file: values.file,
    line,
    criterion:
      values.symbol === undefined ? { kind: 'line_uses' } : { kind: 'symbol', name: values.symbol },
  })
  if (values.json === true) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  switch (result.kind) {
    case 'sliced':
      if (values.json !== true) process.stdout.write(`${renderText(result)}\n`)
      return 0
    case 'unsupported_language':
      process.stderr.write(
        `kovo-slice: unsupported extension "${result.extension}" (supported: ${result.supported.join(' ')})\n`,
      )
      return 1
    case 'line_out_of_range':
      process.stderr.write(
        `kovo-slice: line ${result.line} is outside ${result.file} (1..${result.lineCount})\n`,
      )
      return 1
    case 'parse_failed':
      process.stderr.write(`kovo-slice: Tree-sitter could not parse ${result.file}\n`)
      return 1
    default: {
      const never: never = result
      throw new Error(`kovo-slice: unhandled result ${JSON.stringify(never)}`)
    }
  }
}

process.exitCode = await main(process.argv.slice(2))
