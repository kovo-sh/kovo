// RFC 9110 tokens and quoted strings. A comma only delimits list members outside a quoted value.
const AUTH_PARAM =
  /^([!#$%&'*+.^_\x60|~0-9A-Za-z-]+)[\t ]*=[\t ]*(?:([!#$%&'*+.^_\x60|~0-9A-Za-z-]+)|"((?:[^"\\\r\n]|\\[^\r\n])*)")$/
const CHALLENGE = /^([!#$%&'*+.^_\x60|~0-9A-Za-z-]+)(?:[\t ]+(.+))?$/
const TOKEN68 = /^[A-Za-z0-9._~+/-]+=*$/

function challengeMembers(header: string): string[] | null {
  const members: string[] = []
  let start = 0
  let quoted = false
  for (let i = 0; i < header.length; i += 1) {
    const char = header[i]
    if (quoted && char === '\\') i += 1
    else if (char === '"') quoted = !quoted
    else if (char === ',' && !quoted) {
      members.push(header.substring(start, i))
      start = i + 1
    }
  }
  if (quoted) return null
  members.push(header.substring(start))
  return members
}

type HeaderFields = Readonly<Record<string, string | string[] | undefined>>

interface AuthChallenge {
  /** As spelled on the wire; compared case-insensitively (RFC 9110 §11.1). */
  readonly scheme: string
  readonly params: ReadonlyMap<string, string>
}

/** Every `WWW-Authenticate` challenge across all header field lines; `null` when the list is off its grammar. */
function authChallenges(headers: HeaderFields): AuthChallenge[] | null {
  const fields = Object.entries(headers)
    .filter(([name]) => name.toLowerCase() === 'www-authenticate')
    .flatMap(([, value]) => value ?? [])
  // Multiple field lines form a single HTTP list and can split a challenge at a comma.
  const members = challengeMembers(fields.join(','))
  if (!members) return null
  const challenges: AuthChallenge[] = []
  let params: Map<string, string> | undefined
  for (const raw of members) {
    const member = raw.trim()
    if (!member) continue
    let param = AUTH_PARAM.exec(member)
    if (!param) {
      const challenge = CHALLENGE.exec(member)
      if (!challenge) return null
      const value = challenge[2]
      param = value ? AUTH_PARAM.exec(value) : null
      if (value && !param && !TOKEN68.test(value)) return null
      const own = new Map<string, string>()
      params = param ? own : undefined
      challenges.push({ scheme: challenge[1]!, params: own })
    }
    if (!param) continue
    const name = param[1]!.toLowerCase()
    if (!params || params.has(name)) return null
    params.set(name, param[2] ?? param[3]!.replace(/\\(.)/g, '$1'))
  }
  return challenges
}

/** Read only error parameters belonging to a Bearer challenge. */
export function bearerChallengeErrors(headers: HeaderFields): Set<string> {
  const errors = new Set<string>()
  for (const { scheme, params } of authChallenges(headers) ?? []) {
    const error = params.get('error')
    if (scheme.toLowerCase() === 'bearer' && error !== undefined) errors.add(error)
  }
  return errors
}

/**
 * The auth-scheme a refused request is told to send one opaque token under: `Bearer` when it is offered, else the only
 * other scheme. `Basic` packs a user and password (RFC 7617), never a token. `null` when the challenge names no such
 * scheme, several, or is off its grammar: nothing is guessed.
 */
export function challengedTokenScheme(headers: HeaderFields): string | null {
  const offered = new Map(
    (authChallenges(headers) ?? []).map(({ scheme }) => [scheme.toLowerCase(), scheme]),
  )
  offered.delete('basic')
  if (offered.has('bearer')) return 'Bearer'
  return offered.size === 1 ? [...offered.values()][0]! : null
}
