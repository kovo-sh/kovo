// The values of a file that holds settings and not a program: `DB_PASSWORD=x`, `password: x`, `ENV TOKEN=x`. In a program the same
// signs stand before an expression, so the name of the file decides, and this is the one place that lists the kinds.

/** @typedef {{ kind: 'lines' | 'yaml' | 'dockerfile', file: RegExp, comment: RegExp | null }} SettingsKind `comment`: what ends a value */

/** The first whose `file` fits the last part of the path. @type {readonly SettingsKind[]} */
const SETTINGS_KINDS = Object.freeze([
  { kind: 'yaml', file: /\.ya?ml$/i, comment: /[ \t]#/ },
  { kind: 'lines', file: /\.(?:ini|cfg|conf)$/i, comment: /[ \t][#;]/ },
  { kind: 'lines', file: /\.toml$/i, comment: /[ \t]#/ },
  { kind: 'lines', file: /\.properties$/i, comment: null },
  { kind: 'dockerfile', file: /^dockerfile(?:\.|$)|\.dockerfile$/i, comment: null },
  { kind: 'lines', file: /^\.env|\.env$/i, comment: /[ \t]#/ },
])

// What a program puts in: `$X`, `${X}`, `${X:?why}`, `$(command)`, `{{ x }}`, `${{ x }}`, `<%= x %>`, `<your key>`, `#{x}`, `%X%`,
// `%(x)s`, `@x@`. A default is written there, so `${X:-hunter2}` is none of them. No two forms start alike: that keeps it linear.
const FILLED_IN = String.raw`\$[A-Za-z_]\w*|\$\{\??[\w.]+(?::?\?[^{}]*|:?-?)\}|\$\([^()]*\)|\$?\{\{[^{}]*\}\}|<%(?:(?!%>)[^])*%>|<(?!%)[^<>]*>`
  + String.raw`|#\{[^{}]*\}|%\w+%|%\([\w.]+\)s|@[\w.]+@`
// The path of a file: `/run/secrets/db`, `./db.txt`. One `/` alone can start a password too.
const FILE_PATH = String.raw`(?:file:|~|\.{1,2})\/\S*|(?:\/[\w.@-]+){2,}\/?`
// Also not a secret: nothing, a switch, a value that is masked already, and the sign that opens a list or a map on the next lines.
const NOT_WRITTEN_RE = new RegExp(String.raw`^(?:(?:${FILLED_IN})+|${FILE_PATH}|null|~|true|false|\[redacted\]|[{[(])?$`, 'i')
// `!Ref DbPassword`, `!vault |`, `*alias`. `!!str` only names a type.
const YAML_REFERENCE_RE = /^(?:!(?!!)\S|\*[\w-]+$)/
const YAML_BLOCK_RE = /(?:^|[ \t])[|>][-+\d]*$/

const STRINGS = String.raw`"(?:\\[^]|[^"\\])*"|'(?:\\[^]|[^'\\])*'`
const KEY = String.raw`[\w.$/][\w.$/-]*(?:[ \t]+[\w.$/-]+)*`
// `- "DB_PASSWORD=x"`: the quote before the name can close after the value. A setting in a comment holds a value too.
const LINE_RE = new RegExp(String.raw`^([ \t]*(?:[#;]+[ \t]*)?(?:-[ \t]+)*)(["']?)(${KEY})(["']?)([ \t]*[:=])([^]*)$`)
// `'it''s'`, `"a"b`: strings without a space between them are one value.
const QUOTED_RE = new RegExp(String.raw`(?:${STRINGS}|[^\s,"'}\]])+`, 'y')
// `{ user: x, password: y }`
const INLINE_RE = new RegExp(
  String.raw`([{,][ \t]*(["']?)(${KEY})\2[ \t]*[:=][ \t]*)((?:${STRINGS})+|(?!\s)(?:\$?\{\{[^{}]*\}\}|[$#]\{[^{}]*\}|[^,{}[\]"'])+)`, 'g')
const ENV_RE = /^([ \t]*(?:#[ \t]*)?ENV[ \t]+)((?:[^\\\r\n]|\\[ \t]*\r?\n|\\)*)/gim
const ENV_PAIR_RE = new RegExp(String.raw`(?<![\w.-])([\w.-]+)=((?:${STRINGS}|\\[^]|[^\s\\])+)`, 'g')

/** @param {string | undefined} file a path or a URI @returns {SettingsKind | null} null: a program, or nobody knows */
function settingsKind(file) {
  const name = String(file ?? '').split(/[\\/]/).at(-1)
  return SETTINGS_KINDS.find(kind => kind.file.test(name)) ?? null
}

/**
 * Replace the whole value of every setting whose name is a secret one. A reference to a value that stands somewhere else stays.
 * @param {string} text @param {string | undefined} file the path the text comes from; without one nothing is replaced
 * @param {(name: string) => boolean} isSecretName @param {string} mask @returns {string}
 */
export function maskSettings(text, file, isSecretName, mask) {
  const settings = settingsKind(file)
  if (settings === null) return text
  const isSecretKey = key => isSecretName(key.split(/[.$/ \t]/).at(-1))
  const masked = value => {
    const quote = /^["']/.test(value) && value.length > 1 && value.endsWith(value[0]) ? value[0] : ''
    const inner = value.slice(quote.length, value.length - quote.length)
    const stays = NOT_WRITTEN_RE.test(inner.trim()) || (settings.kind === 'yaml' && YAML_REFERENCE_RE.test(inner))
    return stays ? value : `${quote}${mask}${quote}`
  }
  if (settings.kind === 'dockerfile') return text.replace(ENV_RE, (_all, lead, body) => lead + maskEnv(body, isSecretKey, masked))

  const lines = text.split('\n')
  const out = []
  for (let i = 0; i < lines.length; i += 1) {
    const [, lead, open, key, close, sign, tail] = LINE_RE.exec(lines[i]) ?? []
    const value = key !== undefined && isSecretKey(key) ? valueIn(tail, open !== '' && close === '' ? open : '', settings.comment) : null
    if (value === null) {
      out.push(lines[i].replace(INLINE_RE, (all, before, _quote, name, given) => {
        const found = given.trimEnd()
        return isSecretKey(name) ? before + masked(found) + given.slice(found.length) : all
      }))
      continue
    }
    const isBlock = settings.kind === 'yaml' && YAML_BLOCK_RE.test(value.text) && !YAML_REFERENCE_RE.test(value.text)
    const shown = isBlock ? value.text : masked(value.text)
    out.push(lead + open + key + close + sign + tail.slice(0, value.at) + shown + tail.slice(value.at + value.text.length))
    if (!isBlock) continue
    // `password: |`: the value is the lines below that stand deeper than the name.
    let end = i + 1
    for (let next = i + 1; next < lines.length; next += 1) {
      if (lines[next].trim() === '') continue
      if (lines[next].search(/[^ ]/) <= lead.length) break
      end = next + 1
    }
    const block = lines.slice(i + 1, end).join('\n')
    if (block !== '') out.push(block.slice(0, block.search(/\S/)) + masked(block.trim()))
    i = end - 1
  }
  return out.join('\n')
}

/**
 * The value after the sign, and where it starts. @param {string} tail @param {string} closing the quote that stands open before the name
 * @param {RegExp | null} comment @returns {{ at: number, text: string } | null} null: a string that goes on below, so not for this rule
 */
function valueIn(tail, closing, comment) {
  const at = tail.length - tail.trimStart().length
  if (closing !== '') {
    const end = tail.indexOf(closing, at)
    return { at, text: end === -1 ? tail.slice(at).trimEnd() : tail.slice(at, end) }
  }
  if (/["']/.test(tail[at] ?? '')) {
    if (tail.startsWith(tail[at].repeat(3), at)) return null
    QUOTED_RE.lastIndex = at
    const quoted = QUOTED_RE.exec(tail)
    return quoted === null ? null : { at, text: quoted[0] }
  }
  const end = comment === null ? -1 : tail.search(comment)
  // Nothing but a comment follows the sign.
  return end !== -1 && end < at ? { at: end, text: '' } : { at, text: tail.slice(at, end === -1 ? tail.length : end).trimEnd() }
}

/** What follows `ENV`: `A=x B="y z"`, over lines that end in `\`, or the old form with one name and a space, `A x y`. */
function maskEnv(body, isSecretKey, masked) {
  const old = /^([\w.-]+)([ \t]+)([^]*)$/.exec(body)
  if (old === null) return body.replace(ENV_PAIR_RE, (all, name, value) => (isSecretKey(name) ? `${name}=${masked(value)}` : all))
  const [, name, space, rest] = old
  const value = rest.trimEnd()
  return isSecretKey(name) ? name + space + masked(value) + rest.slice(value.length) : body
}
