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

/** Read only error parameters belonging to a Bearer challenge, across all header field lines. */
export function bearerChallengeErrors(
  headers: Readonly<Record<string, string | string[] | undefined>>,
): Set<string> {
  const fields = Object.entries(headers)
    .filter(([name]) => name.toLowerCase() === 'www-authenticate')
    .flatMap(([, value]) => value ?? [])
  const errors = new Set<string>()
  // Multiple field lines form a single HTTP list and can split a challenge at a comma.
  const members = challengeMembers(fields.join(','))
  if (!members) return errors
  let scheme: string | undefined
  let params: Map<string, string> | undefined
  const finish = () => {
    const error = params?.get('error')
    if (scheme === 'bearer' && error !== undefined) errors.add(error)
  }
  for (const raw of members) {
    const member = raw.trim()
    if (!member) continue
    let param = AUTH_PARAM.exec(member)
    if (!param) {
      finish()
      const challenge = CHALLENGE.exec(member)
      if (!challenge) return new Set()
      scheme = challenge[1]?.toLowerCase()
      const value = challenge[2]
      param = value ? AUTH_PARAM.exec(value) : null
      if (value && !param && !TOKEN68.test(value)) return new Set()
      params = param ? new Map() : undefined
    }
    if (!param) continue
    const name = param[1]!.toLowerCase()
    if (!params || params.has(name)) return new Set()
    params.set(name, param[2] ?? param[3]!.replace(/\\(.)/g, '$1'))
  }
  finish()
  return errors
}
