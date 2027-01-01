/**
 * Text a target or a worker wrote, as one inert run of a host line: it can neither end the line nor close a list, row or
 * fact of it. The one escaper of those lines; a leaf, so the board's lead table and the Root's lines share it.
 */

// Every character that could end a line, hide text or close a list, row or fact of a host line.
// @syntactic-regex: lexer `formatPolicySealedFootholdsLine` — the delimiters of the host's own line, and ECMA-262 `\u` escapes
const LINE_SYNTAX = /[\p{C}\p{Z}\\;,()[\]]/gu

/** Target text as one inert run of a host line: each `LINE_SYNTAX` character but `keep` is spelled `\uXXXX`. */
export const inertText = (text: string, keep: string): string =>
  text.replace(LINE_SYNTAX, found =>
    found === keep
      ? found
      : found
          .split('')
          .map(unit => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`)
          .join(''),
  )
