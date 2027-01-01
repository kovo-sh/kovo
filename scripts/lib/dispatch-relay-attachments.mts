/**
 * `--attach` / DAG `"attach"` files of a node-relayed dispatch (node side and host gateway; the request itself is
 * dispatch-from-node.mts). `normalizeAttachments` stays the one path policy: the node runs it on the caller's paths
 * before reading a byte, the gateway runs it again on the copies it wrote.
 *
 * A carried attachment is a relay file named `a<N>/<basename>` whose content is base64 (an input file may be binary).
 * The worker sees the basename, so it is kept; the `a<N>/` directory keeps it apart from the other carried files, from
 * the gateway's own `retain.json` / `out<N>`, and from a same-named attachment of another DAG job.
 */
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { ATTACH_MAX_BYTES, ATTACH_NAME_RE, normalizeAttachments } from './dispatch-attachments.mts'

interface CarriedFile {
  name: string
  content: string
}
type RejectClass = new (message: string) => Error

const SLOT_RE = /^a\d{1,6}$/

/** Exactly `a<N>/<plain basename>`: one separator, no `..`, never absolute. */
export function isRelayAttachmentName(name: string): boolean {
  const parts = name.split('/')
  return parts.length === 2 && SLOT_RE.test(parts[0]) && ATTACH_NAME_RE.test(parts[1])
}

/** Why a carried attachment's content is refused (not canonical base64, or over the per-file limit), else null. */
export function relayAttachmentFault(name: string, content: string): string | null {
  const bytes = Buffer.from(content, 'base64')
  if (bytes.toString('base64') !== content) return `attachment ${name}: malformed base64`
  if (bytes.length > ATTACH_MAX_BYTES)
    return `attachment ${name} is ${bytes.length} bytes (max ${ATTACH_MAX_BYTES})`
  return null
}

/**
 * Node side: a function that validates one job's attach value, adds its files to `files` and returns their relay names.
 * A file attached by several DAG jobs is carried once.
 */
export function attachmentCarrier(files: CarriedFile[], UsageError: RejectClass) {
  const carried = new Map<string, string>()
  return (value: unknown, baseDir: string, where: string): string[] =>
    normalizeAttachments(value, { baseDir, where, UsageError }).map(path => {
      const known = carried.get(path)
      if (known) return known
      let content: string
      try {
        content = readFileSync(path).toString('base64')
      } catch (err) {
        throw new UsageError(`${where}: cannot read attach ${path}: ${(err as Error).message}`)
      }
      const name = `a${carried.size}/${basename(path)}`
      carried.set(path, name)
      files.push({ name, content })
      return name
    })
}

/** Gateway side: write one carried attachment into the private request dir, then apply the attachment path policy. */
export function materializeAttachment(f: CarriedFile, dir: string, UsageError: RejectClass): void {
  if (!isRelayAttachmentName(f.name))
    throw new UsageError(`invalid relayed attachment name ${JSON.stringify(f.name)}`)
  const path = join(dir, f.name)
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  chmodSync(dirname(path), 0o700) // independent of the umask
  writeFileSync(path, Buffer.from(f.content, 'base64'), { mode: 0o600, flag: 'wx' })
  normalizeAttachments(f.name, { baseDir: dir, where: 'relayed file', UsageError })
}
