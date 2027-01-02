// What Kovo prints when no console shows it on Windows: an agent's PowerShell 5.1 reads the output of a program in the computer's
// old code page, where the UTF-8 bytes of one typographic character are three wrong ones. So the few that Kovo's texts use
// become plain characters, and JSON, whose strings may hold the names of the user's files, names every character by its number.

/** @type {Record<string, string>} */
const PLAIN = {
  '…': '...', '→': '->', '←': '<-', '—': '-', '–': '-', '·': '-', '•': '*', '×': 'x', '✓': 'ok', '√': 'ok', '✗': 'x',
  '‘': "'", '’': "'", '“': '"', '”': '"', ' ': ' ',
}
const TYPOGRAPHIC = new RegExp(`[${Object.keys(PLAIN).join('')}]`, 'g')

/** @param {string} text */
function isJson(text) {
  if (!/^\s*[[{]/.test(text)) return false
  try {
    JSON.parse(text)
    return true
  } catch {
    return false
  }
}

/** @param {string} text one whole output: a text, or a JSON document */
function plainCharacters(text) {
  if (!/[^\x00-\x7f]/.test(text)) return text
  if (!isJson(text)) return text.replace(TYPOGRAPHIC, char => PLAIN[char])
  return text.replace(/[^\x00-\x7f]/g, unit => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`)
}

/**
 * Writes texts to `stream`, in characters its reader gets right.
 * @param {{ isTTY?: boolean, write: (text: string) => unknown }} stream @param {NodeJS.Platform} platform
 * @returns {(text: string) => unknown}
 */
export const textWriter = (stream, platform) => text =>
  stream.write(platform === 'win32' && !stream.isTTY ? plainCharacters(String(text)) : text)
