// The quoted literals of source code that stand as the value of a name: `password: 'x'`, `API_KEY="x"`, `'token' => "x"`.
// It knows no language: only the signs between a name and its value, and the quotes.

const QUOTE = String.raw`\\*(?:"""|'''|["'${'`'}])`
// `password`, `"password"`, `'db.password'`, `config["password"]`. An unquoted name starts anew after `.`, `$` or `--`.
const NAME = String.raw`(?:(?<!\\)(?<nameQuote>${QUOTE})(?:[\w$-]+[.:/ ])*(?<quoted>[\w-]+)\k<nameQuote>\]?|(?<!\w|\w-)(?<bare>[A-Za-z_][\w-]*)[?!]?)`
// `password: string | null = 'x'`. What stands there can also be the name itself: `if debug: password = 'x'`.
const WORD = String.raw`[^\s:=,;(){}"'${'`'}]+`
const TYPE = String.raw`(?:\s*:\s*(?<type>${WORD}(?:[ \t]+${WORD})*)(?=\s*=))?`
// A quoted word with a `:` after it is the next key, not a value.
const SIGN = String.raw`\s*(?:=>|:=|=|:)\s*(?!(?<keyQuote>["'])[^"'\r\n]*\k<keyQuote>\s*:)`
// Backticks and triple quotes go over lines; the others end with theirs. A cut-off literal ends where the text does.
const BLOCK = String.raw`(?<blockQuote>\\*(?:"""|'''|${'`'}))(?<block>(?:\\[^]?|[^\\])*?)(?<blockEnd>\k<blockQuote>|$)`
const LINE = String.raw`(?<lineQuote>\\*["'])(?<line>(?:\\[^]?|[^\\\r\n])*?)(?<lineEnd>\k<lineQuote>|(?=[\r\n])|$)`
// A literal without a name before it is read as one, so the quote that closes `"?token="` opens nothing. `it's` opens none.
const OTHER = String.raw`(?<otherQuote>"""|'''|["${'`'}]|(?<!\w)')(?<other>(?:\\.|[^\\\r\n])*?)\k<otherQuote>`
const LITERAL_RE = new RegExp(`${NAME}${TYPE}${SIGN}(?<prefix>[A-Za-z@$]{0,2})(?:${BLOCK}|${LINE})|${OTHER}`, 'g')

// `[redacted]`, `<your key>`, `$API_KEY`, `%s`, `{password}`: nothing is written there.
const PLACEHOLDER_RE = /^(?:\[[^\]]*\]|<[^<>]*>|\{[^{}]*\}|\$\w+|%\w)$/
// `${…}`, `#{…}`, `{{…}}`: the code puts the value in.
const INTERPOLATION_START_RE = /[$#{]\{/

/** Whether the literal holds a value, and not a place for one. `prefix`: what stands before its quote, as in `f"{token}"`. */
function isWritten(value, prefix) {
  const at = value.search(INTERPOLATION_START_RE)
  if (at !== -1 && value.includes('}', at)) return false
  return value !== '' && !PLACEHOLDER_RE.test(value) && !(prefix !== '' && /\{[^{}]+\}/.test(value))
}

/**
 * Replace what stands between the quotes of every literal whose name is a secret one. An expression, a type, a number, an empty
 * string, a placeholder and a string with an interpolation stay.
 * @param {string} text @param {(name: string) => boolean} isSecretName @param {string} mask @returns {string}
 */
export function maskNamedLiterals(text, isSecretName, mask) {
  return text.replace(LITERAL_RE, (...match) => {
    const all = match[0]
    const g = match.at(-1)
    const value = g.block ?? g.line ?? g.other
    const names = [g.quoted ?? g.bare, g.type?.match(/[\w-]+$/)?.[0]]
    const secret = g.otherQuote === undefined && names.some(name => name !== undefined && isSecretName(name)) && isWritten(value, g.prefix)
    // Code can stand in a string too: `'{"password":"x"}'`.
    const shown = secret ? mask : maskNamedLiterals(value, isSecretName, mask)
    const end = all.length - (g.blockEnd ?? g.lineEnd ?? g.otherQuote).length
    return all.slice(0, end - value.length) + shown + all.slice(end)
  })
}
