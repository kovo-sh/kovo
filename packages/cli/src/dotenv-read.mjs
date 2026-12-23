// A minimal dotenv reader for the lab's own `.kovo/.env` and the app's local env files: `NAME=value` lines, optional
// `export`, quotes and ` #` comments as compose reads them. No variable expansion, no command execution, one line per
// value.

const ENV_ASSIGNMENT = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$/

/** One line's assignment, or null for a comment, a blank or anything else. @param {string} line */
export function parseDotenvLine(line) {
  const match = ENV_ASSIGNMENT.exec(line.trim())
  return match === null ? null : { name: match[1], value: unquote(match[2].trim()) }
}

/** Every assignment in file order, empty values included. @param {string} text @returns {{ name: string, value: string }[]} */
export function parseDotenv(text) {
  return text.split(/\r?\n/).flatMap(line => parseDotenvLine(line) ?? [])
}

/** A dotenv value as compose reads it: quotes removed, or an unquoted value cut at ` #`. */
function unquote(raw) {
  const quote = raw[0]
  if ((quote === '"' || quote === "'") && raw.length > 1) {
    const end = raw.indexOf(quote, 1)
    if (end > 0) return raw.slice(1, end)
  }
  const comment = raw.search(/\s#/)
  return (comment === -1 ? raw : raw.slice(0, comment)).trim()
}
