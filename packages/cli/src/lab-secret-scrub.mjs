// Hides the lab's secrets (the `.kovo/.env` values, its Clerk keys) in text Kovo reports: logs, boot failures, answers of the
// lab's fakes. A value may span lines (a private key), and logs are read line by line, so each of its lines is hidden too.

/** @typedef {{ name: string, value: string, from: string }} NamedSecret `from`: where the value lives, as the user knows it */

/** A shorter value also occurs by chance inside other words, so it is replaced only where it stands alone. */
const SUBSTRING_VALUE_LENGTH = 8

/** HTML's named character references for the characters a secret value may hold. */
const HTML_NAMES = Object.freeze({ '&': 'amp', '<': 'lt', '>': 'gt', '"': 'quot', "'": 'apos', '=': 'equals', '/': 'sol', '+': 'plus' })

/** JSON's short escapes for the characters between and inside the lines of a value. */
const JSON_NAMES = Object.freeze({ '\n': 'n', '\r': 'r', '\t': 't' })

const hex = (n, width) => n.toString(16).padStart(width, '0')
/** Hex digits in either case. @param {string} digits */
const anyCase = digits => digits.replace(/[a-f]/g, d => `[${d}${d.toUpperCase()}]`)

/**
 * One character as a pattern source: itself, or written percent-encoded, as an HTML character reference or as a JSON
 * escape (an encoding applied twice included). Letters and digits are never escaped. @param {string} char
 */
function charPattern(char) {
  if (/[A-Za-z0-9]/.test(char)) return char
  const point = /** @type {number} */ (char.codePointAt(0))
  const literal = char.replace(/[\\^$.*+?()[\]{}|/-]/, '\\$&')
  const named = HTML_NAMES[char]
  const references = [`#0*${point}`, `#[xX]0*${anyCase(hex(point, 1))}`, ...(named === undefined ? [] : [named])]
  return `(?:${[
    [...Buffer.from(char)].map(byte => `%(?:25)*${anyCase(hex(byte, 2))}`).join(''),
    ...(char === ' ' ? ['\\+'] : []),
    `&(?:amp;)*(?:${references.join('|')});`,
    Array.from({ length: char.length }, (_, i) => `\\\\+u${anyCase(hex(char.charCodeAt(i), 4))}`).join(''),
    ...(char in JSON_NAMES ? [`\\\\+${JSON_NAMES[char]}`] : []),
    `\\\\*${literal}`,
  ].join('|')})`
}

/** A line end, whichever of the two kinds the file has and the app prints. */
const LINE_END = `(?:${charPattern('\r')})?${charPattern('\n')}`

/** @param {string} text */
const literalPattern = text => text.replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&')

/** One value as a pattern source. @param {string} value */
function valuePattern(value) {
  const chars = [...value.replaceAll('\r\n', '\n')].map(char => (char === '\n' ? LINE_END : charPattern(char))).join('')
  if (value.length >= SUBSTRING_VALUE_LENGTH) return chars
  // The letter of a JSON line end (`\n`) before it is no part of a word.
  return `(?:(?<=\\\\[nrt])|(?<![A-Za-z0-9]))${chars}(?![A-Za-z0-9])`
}

/** The lines of a value as it is printed; a value of one line as it is. @param {string} value @returns {string[]} */
export function secretLines(value) {
  if (!value.includes('\n')) return [value]
  // Brackets and the like alone on a line (a JSON key file) are no secret, and are everywhere in a log.
  const lines = value.split(/\r?\n/).map(line => line.trim()).filter(line => /[\p{L}\p{N}]/u.test(line))
  return lines.length === 0 ? [value] : lines
}

/**
 * Replaces every secret in a text with `[NAME from <where>]`, longest first. A value of several lines is also replaced line by
 * line, and so is one with `\n` written in it (a PEM key on one line), as the app prints it. What already stands in for a secret
 * stays, so a text can go through twice. @param {NamedSecret[]} secrets
 * @param {(secret: NamedSecret) => string} [shown] what stands in for a secret
 * @returns {(text: string) => string}
 */
export function labSecretScrub(secrets, shown = ({ name, from }) => `[${name} from ${from}]`) {
  const parts = secrets
    .flatMap(secret => {
      const lines = secretLines(secret.value)
      const written = lines.flatMap(line => line.split('\\n')).filter(line => line.length >= SUBSTRING_VALUE_LENGTH)
      return [...new Set([secret.value, ...lines, ...written])].map(value => ({ ...secret, value }))
    })
    .filter(secret => secret.value !== '')
    .sort((a, b) => b.value.length - a.value.length)
  if (parts.length === 0) return text => text
  const done = [...new Set(parts.map(part => shown(part)))].filter(text => text !== '').map(literalPattern)
  const pattern = new RegExp([...done, ...parts.map(part => `(${valuePattern(part.value)})`)].join('|'), 'g')
  return text => text.replace(pattern, (match, ...groups) => {
    const part = parts[groups.findIndex(group => group !== undefined)]
    return part === undefined ? match : shown(part)
  })
}
