// The quoted literals of source code that stand as the value of a name: `password: 'x'`, `API_KEY="x"`, `'token' => "x"`, or as its
// fallback: `env.API_KEY || 'x'`, `getenv("API_KEY", "x")`.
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
// `getenv("X"`, `os.environ.get("X"`, `ENV.fetch('X'`: the call reads the environment, so its first argument names a value, and what
// follows is the value's default. In `label("password", "Your password")` the same signs say nothing of the kind.
const ENV_ARGUMENT = String.raw`(?<=[eE][nN][vV][\w.]*(?:\(\)[\w.]*)?\(\s*["'][\w.-]+["'])`
// What stands between a name and the literal that is used when the name has no value.
const OR = String.raw`(?:\|\|=?|\?\?=?|\?:)\s*`
const DEFAULT = String.raw`${ENV_ARGUMENT}\s*,\s*`
const FALLBACK = String.raw`(?:${DEFAULT}|(?:(?=\))${ENV_ARGUMENT}\))?\s*${OR})`
// `password: options.pw ?? 'x'`. It ends at the next sign, so no stretch of text is read for more than one name. `session => …` is a
// function, `'password' => …` is not.
const EXPRESSION = String.raw`\s*(?:(?<=["']\]?\s*)=>|:=|=(?!>)|:)(?:[\[(]["'][\w.-]+["']|[^\r\n,;:={}"'${'`'}])*(?:${DEFAULT}|${OR})`
const literalsAfter = between => new RegExp(`${NAME}${TYPE}(?:${between})(?<prefix>[A-Za-z@$]{0,2})(?:${BLOCK}|${LINE})|${OTHER}`, 'g')
// Two passes: in `url: env.API_KEY || 'x'` the name beside the literal counts, and so does the one before the expression.
const PASSES = [literalsAfter(`${SIGN}|${FALLBACK}`), literalsAfter(`${SIGN}|${FALLBACK}|${EXPRESSION}`)]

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
 * Replace what stands between the quotes of every literal whose name is a secret one, also where it is only the fallback
 * (`env.API_KEY || 'x'`). An expression, a type, a number, an empty string, a placeholder and a string with an interpolation stay.
 * @param {string} text @param {(name: string) => boolean} isSecretName @param {string} mask @returns {string}
 */
export function maskNamedLiterals(text, isSecretName, mask) {
  return PASSES.reduce((out, literals) => maskPass(out, literals, isSecretName, mask), text)
}

function maskPass(text, literals, isSecretName, mask) {
  return text.replace(literals, (...match) => {
    const all = match[0]
    const g = match.at(-1)
    const value = g.block ?? g.line ?? g.other
    const names = [g.quoted ?? g.bare, g.type?.match(/[\w-]+$/)?.[0]]
    const secret = g.otherQuote === undefined && names.some(name => name !== undefined && isSecretName(name)) && isWritten(value, g.prefix)
    // Code can stand in a string too: `'{"password":"x"}'`.
    const shown = secret ? mask : maskPass(value, literals, isSecretName, mask)
    const end = all.length - (g.blockEnd ?? g.lineEnd ?? g.otherQuote).length
    return all.slice(0, end - value.length) + shown + all.slice(end)
  })
}
