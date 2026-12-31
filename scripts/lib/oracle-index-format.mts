/** The oxfmt-stable source lines of a generated oracle index (`scripts/gen-oracle-module-index.mts`; pure). */

// oxfmt print width (`.oxfmtrc.json`): a longer index entry is emitted in oxfmt's wrapped form.
const OXFMT_PRINT_WIDTH = 100

/** One single-binding import (oxfmt never wraps a one-specifier import, whatever its width). */
export function importLine(binding: string, from: string, typeOnly: boolean): string {
  return `${typeOnly ? 'import type' : 'import'} { ${binding} } from '${from}'`
}

/** A multi-binding value import in oxfmt's form: past the print width each binding moves to its own line. */
export function importLines(bindings: readonly string[], from: string): string[] {
  const oneLine = importLine(bindings.join(', '), from, false)
  if (oneLine.length <= OXFMT_PRINT_WIDTH) return [oneLine]
  return ['import {', ...bindings.map(b => `  ${b},`), `} from '${from}'`]
}

/** One `  key: value,` entry in oxfmt's form: past the print width the value moves to its own line. */
export function entryLines(key: string, value: string): string[] {
  const oneLine = `  ${key}: ${value},`
  return oneLine.length <= OXFMT_PRINT_WIDTH ? [oneLine] : [`  ${key}:`, `    ${value},`]
}

/** `const NAME = {...}` in oxfmt's form (an empty literal stays on one line). */
export function objectLiteral(name: string, entries: readonly string[]): string[] {
  return entries.length === 0 ? [`const ${name} = {}`] : [`const ${name} = {`, ...entries, '}']
}

/** `const NAME = {...} satisfies TYPE` in oxfmt's form (an excess key is a tsc error). */
export function satisfiesLiteral(name: string, entries: readonly string[], type: string): string[] {
  return entries.length === 0
    ? [`const ${name} = {} satisfies ${type}`]
    : [`const ${name} = {`, ...entries, `} satisfies ${type}`]
}
