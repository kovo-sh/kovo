/**
 * Fail-closed host check for a fork's verbatim Postgres env (`layer: runtime`, used by `lab-fork-pg-route.ts`): the
 * fork reaches its DB forks only through the `--add-host` pins of its per-fork wire proxies, so every host a Postgres
 * connection form in the env names must be one of those pinned aliases. A host the fork resolves any other way (a
 * pooler or TCP forwarder service, a gateway IP with a published port, `hostaddr`, a unix socket directory) could
 * reach the LIVE server, so the caller refuses the fork (`db_env_unrewritable`).
 *
 * Connection forms read by spec syntax only:
 *   - postgres URLs: `postgres:` / `postgresql:` (optionally `jdbc:`-prefixed or `+driver`-suffixed); every authority
 *     host (comma-separated multi-host lists included) and every `host` / `hostaddr` query parameter;
 *   - libpq key-value conninfo strings naming `host` / `hostaddr`;
 *   - the libpq env slots `PGHOST` / `PGHOSTADDR`.
 * An absent host (libpq's default) names nothing; `hostaddr` / `PGHOSTADDR` bypass DNS, so any non-empty one refuses.
 */

const isConninfoSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v'

/** The hosts a Postgres connection form names (`hostaddr` values tagged), or null when `value` is not one. */
type NamedHosts = readonly { readonly via: 'host' | 'hostaddr'; readonly value: string }[]

/** A libpq key-value conninfo's pairs, or null when `text` is not one (libpq syntax: quoted values, `\` escapes). */
function parseLibpqConninfo(text: string): { key: string; value: string }[] | null {
  const pairs: { key: string; value: string }[] = []
  let i = 0
  for (;;) {
    while (isConninfoSpace(text[i])) i++
    if (i >= text.length) return pairs
    let key = ''
    while (i < text.length && text[i] !== '=' && !isConninfoSpace(text[i])) key += text[i++]
    while (isConninfoSpace(text[i])) i++
    if (key === '' || text[i] !== '=') return null
    i++
    while (isConninfoSpace(text[i])) i++
    let value = ''
    const quoted = text[i] === "'"
    if (quoted) i++
    for (;;) {
      const c = text[i]
      if (c === undefined) {
        if (quoted) return null
        break
      }
      if (quoted ? c === "'" : isConninfoSpace(c)) {
        if (quoted) i++
        break
      }
      if (c === '\\') {
        const escaped = text[i + 1]
        if (escaped === undefined) return null
        value += escaped
        i += 2
      } else {
        value += c
        i++
      }
    }
    pairs.push({ key, value })
  }
}

const isPostgresScheme = (scheme: string): boolean =>
  scheme === 'postgres' ||
  scheme === 'postgresql' ||
  scheme.startsWith('postgres+') ||
  scheme.startsWith('postgresql+')

/** The hosts a postgres URL names: its authority hosts (ports stripped) and its `host` / `hostaddr` parameters. */
function postgresUrlHosts(value: string): NamedHosts | null {
  const rest = value.startsWith('jdbc:') ? value.slice('jdbc:'.length) : value
  const colon = rest.indexOf(':')
  if (colon <= 0 || !isPostgresScheme(rest.slice(0, colon).toLowerCase())) return null
  const afterScheme = rest.slice(colon + 1)
  const hashAt = afterScheme.indexOf('#')
  const body = hashAt < 0 ? afterScheme : afterScheme.slice(0, hashAt)
  const queryAt = body.indexOf('?')
  const hierPart = queryAt < 0 ? body : body.slice(0, queryAt)
  const hosts: { via: 'host' | 'hostaddr'; value: string }[] = []
  if (hierPart.startsWith('//')) {
    const authorityEnd = hierPart.indexOf('/', 2)
    const authority = hierPart.slice(2, authorityEnd < 0 ? undefined : authorityEnd)
    const hostList = authority.slice(authority.lastIndexOf('@') + 1)
    for (const entry of hostList.split(',')) {
      // `[v6]:port` keeps its brackets (never a pinnable alias); `name:port` drops the port.
      const host = entry.startsWith('[') ? entry : (entry.split(':')[0] ?? '')
      hosts.push({ via: 'host', value: host })
    }
  }
  if (queryAt >= 0) {
    const params = new URLSearchParams(body.slice(queryAt + 1))
    for (const via of ['host', 'hostaddr'] as const)
      for (const param of params.getAll(via)) hosts.push({ via, value: param })
  }
  return hosts
}

/** Every host the env value `key=value` names by Postgres spec syntax (empty when it names none). */
function namedHosts(key: string, value: string): NamedHosts {
  if (key === 'PGHOST') return [{ via: 'host', value }]
  if (key === 'PGHOSTADDR') return [{ via: 'hostaddr', value }]
  const url = postgresUrlHosts(value)
  if (url !== null) return url
  const pairs = parseLibpqConninfo(value)
  if (pairs === null) return []
  return pairs.flatMap(p =>
    p.key === 'host' || p.key === 'hostaddr' ? [{ via: p.key, value: p.value }] : [],
  )
}

const decodeOrNull = (text: string): string | null => {
  try {
    return decodeURIComponent(text)
  } catch {
    return null // a malformed `%` escape cannot be attested as a pinned alias: it fails closed below
  }
}

/**
 * Whether any value of `envs` names, by Postgres spec syntax, a host the fork does not resolve to its wire proxy:
 * a host (each entry of a comma list) outside `pinnedAliases` (case-insensitive, `%`-decoded), or any `hostaddr`.
 */
export function envNamesUnpinnedPgHost(
  envs: readonly Readonly<Record<string, string>>[],
  pinnedAliases: readonly string[],
): boolean {
  const pinned = new Set(pinnedAliases.map(alias => alias.toLowerCase()))
  return envs.some(env =>
    Object.entries(env).some(([key, value]) =>
      namedHosts(key, value).some(({ via, value: hostValue }) =>
        hostValue.split(',').some(raw => {
          if (raw === '') return false // libpq's default host for this entry: nothing named
          if (via === 'hostaddr') return true
          const host = decodeOrNull(raw)
          return host === null || !pinned.has(host.toLowerCase())
        }),
      ),
    ),
  )
}
