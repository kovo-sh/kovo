/**
 * A launch's `--mount` / `--volume` / `--tmpfs` argv read back as mounts (`layer: runtime`): a booted lab's primary is known by
 * the argv Kovo launched it with. An entry this cannot read is `unreadable`, never a guess at what it mounts.
 */
import type { AttachMount } from './lab-attach-fork-launch.ts'

/** A booted primary's mounts, or the argv entry this cannot read (never a guess at what it mounts). */
export type BootedMounts =
  | { readonly kind: 'read'; readonly mounts: readonly AttachMount[] }
  | { readonly kind: 'unreadable'; readonly detail: string }

/** What an engine reads in a `readonly` field (Go's `strconv.ParseBool`), or null for a value it refuses. */
function readOnlyOf(value: string): boolean | null {
  // @syntactic-regex: wire-grammar OCI engine CLI `--mount` boolean field
  if (/^(1|t|T|TRUE|true|True)$/.test(value)) return true
  // @syntactic-regex: wire-grammar OCI engine CLI `--mount` boolean field
  return /^(0|f|F|FALSE|false|False)$/.test(value) ? false : null
}

/** One `--mount` value: its mount, `none` for a tmpfs (it owns no shared source), or null when unreadable. */
function mountOfSpec(value: string): AttachMount | 'none' | null {
  const fields = new Map(
    value.split(',').map(field => {
      const eq = field.indexOf('=')
      return eq < 0 ? [field, 'true'] : [field.slice(0, eq), field.slice(eq + 1)]
    }),
  )
  const type = fields.get('type')
  if (type === 'tmpfs') return 'none'
  const source = fields.get('source') ?? fields.get('src') ?? ''
  const target = fields.get('target') ?? fields.get('dst') ?? fields.get('destination') ?? ''
  const readOnly = readOnlyOf(fields.get('readonly') ?? fields.get('ro') ?? 'false')
  if (readOnly === null || source === '' || !target.startsWith('/')) return null
  if (type === 'volume') return { kind: 'volume', name: source, target, readOnly }
  return type === 'bind' && source.startsWith('/')
    ? { kind: 'bind', source, target, readOnly }
    : null
}

/** One `-v` value's mount, or null when unreadable (an anonymous volume names no source). */
function mountOfVolume(value: string): AttachMount | null {
  const [source = '', target = '', opts = ''] = value.split(':')
  const readOnly = opts.split(',').includes('ro')
  if (source === '' || !target.startsWith('/')) return null
  return source.startsWith('/')
    ? { kind: 'bind', source, target, readOnly }
    : { kind: 'volume', name: source, target, readOnly }
}

/** A booted primary's `--mount` / `--volume` / `--tmpfs` argv (flag and value pairs) as mounts. */
export function primaryMountsOfArgs(mountArgs: readonly string[]): BootedMounts {
  const mounts: AttachMount[] = []
  for (let at = 0; at < mountArgs.length; at += 2) {
    const [flag, value = ''] = mountArgs.slice(at, at + 2)
    if (flag === '--tmpfs') continue
    const mount =
      flag === '--mount'
        ? mountOfSpec(value)
        : flag === '--volume' || flag === '-v'
          ? mountOfVolume(value)
          : null
    if (mount === null)
      return {
        kind: 'unreadable',
        detail: `unreadable mount argv ${flag} ${JSON.stringify(value)}`,
      }
    if (mount !== 'none') mounts.push(mount)
  }
  return { kind: 'read', mounts }
}

/** The mounts of an argv this process wrote or already admitted; an unreadable one throws. */
export function readableMountsOfArgs(mountArgs: readonly string[]): readonly AttachMount[] {
  const booted = primaryMountsOfArgs(mountArgs)
  if (booted.kind === 'unreadable') throw new Error(`lab fork: ${booted.detail}`)
  return booted.mounts
}
