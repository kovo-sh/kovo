/**
 * The live PostgreSQL server's client authentication file as a cloned fork server installs it (`layer: runtime`, read by
 * `lab-fork-pg-server.ts`). The clone runs the live `pg_hba.conf` verbatim, so every role, database and method admits
 * exactly what it admits live; it only answers on a different network. A record is installed only when it matches
 * the same clients on both networks:
 *
 *   - `local` records, and `host*` records addressed `all` / `samehost` / `samenet` (both resolve against the
 *     server's own interfaces, so the fork app matches them on the bridge exactly as the live app does live), a
 *     zero-length prefix (`0.0.0.0/0`, `::/0`), or loopback (`127.0.0.0/8`, `::1`: never a remote client on either).
 *   - Any other address (a CIDR or hostname naming the live network) would match differently on the fork bridge:
 *     the first-match walk could then reach a later, more permissive record. It throws, as do `include*` directives
 *     and `@file` lists (content the clone cannot attest) and unknown record types.
 */
import { BlockList, isIP } from 'node:net'

const HOST_RECORD_TYPES = new Set(['host', 'hostssl', 'hostnossl', 'hostgssenc', 'hostnogssenc'])
/** Address keywords resolved against the server's own interfaces (identical on the live network and the bridge). */
const SERVER_RELATIVE_ADDRESSES = new Set(['all', 'samehost', 'samenet'])

const loopback = new BlockList()
loopback.addSubnet('127.0.0.0', 8, 'ipv4')
loopback.addAddress('::1', 'ipv6')

/** The records of a `pg_hba.conf` text: fields per non-empty line, quotes kept (`"all"` is a name, not a keyword). */
function hbaRecords(text: string, source: string): string[][] {
  const records: string[][] = []
  for (const line of text.replaceAll('\\\r\n', ' ').replaceAll('\\\n', ' ').split('\n')) {
    const fields: string[] = []
    let field = ''
    let quoted = false
    for (const ch of line) {
      if (ch === '"') quoted = !quoted
      if (!quoted && ch === '#') break
      if (!quoted && (ch === ' ' || ch === '\t' || ch === '\r')) {
        if (field !== '') fields.push(field)
        field = ''
      } else field += ch
    }
    if (quoted) throw new Error(`lab fork pg: ${source} has an unterminated quote: ${line}`)
    if (field !== '') fields.push(field)
    if (fields.length > 0) records.push(fields)
  }
  return records
}

/** The prefix length of a contiguous IPv4 netmask, else `null`. */
function ipv4MaskPrefix(mask: string): number | null {
  if (isIP(mask) !== 4) return null
  const bits = mask
    .split('.')
    .map(octet => Number(octet).toString(2).padStart(8, '0'))
    .join('')
  const prefix = bits.indexOf('0') < 0 ? 32 : bits.indexOf('0')
  return bits.slice(prefix).includes('1') ? null : prefix
}

/** Whether a `host*` record's address (and mask field) matches the same clients on the live network and the bridge. */
function networkIndependent(address: string, mask: string | undefined): boolean {
  if (SERVER_RELATIVE_ADDRESSES.has(address)) return true
  const slash = address.indexOf('/')
  const ip = slash < 0 ? address : address.slice(0, slash)
  const family = isIP(ip)
  if (family === 0) return false
  const prefixText = slash < 0 ? null : address.slice(slash + 1)
  const prefix =
    prefixText === null
      ? family === 4 && mask !== undefined
        ? ipv4MaskPrefix(mask)
        : null
      : /^\d+$/.test(prefixText)
        ? Number(prefixText)
        : null
  if (prefix === null || prefix > (family === 4 ? 32 : 128)) return false
  if (prefix === 0) return true
  return family === 4
    ? prefix >= 8 && loopback.check(ip, 'ipv4')
    : prefix === 128 && loopback.check(ip, 'ipv6')
}

/**
 * The live `pg_hba.conf` text, returned verbatim once every record matches the same clients on the fork bridge as on
 * the live network; throws naming the first record the clone cannot reproduce faithfully.
 */
export function assertNetworkIndependentHba(text: string, source: string): string {
  const records = hbaRecords(text, source)
  if (records.length === 0) throw new Error(`lab fork pg: ${source} admits no client`)
  for (const record of records) {
    const [type = '', database = '', user = ''] = record
    const refuse = (why: string): never => {
      throw new Error(`lab fork pg: ${source} record "${record.join(' ')}" ${why}`)
    }
    if (type !== 'local' && !HOST_RECORD_TYPES.has(type)) refuse('is not a reproducible record')
    if ([database, user].some(list => list.split(',').some(item => item.startsWith('@'))))
      refuse('reads a file the clone cannot attest')
    if (type === 'local') {
      if (record.length < 4) refuse('is incomplete')
      continue
    }
    if (record.length < 5) refuse('is incomplete')
    if (!networkIndependent(record[3] ?? '', record[4]))
      refuse('names a live-network address the fork bridge would match differently')
  }
  return text
}
