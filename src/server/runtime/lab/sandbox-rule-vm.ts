/**
 * SANDBOX-RULE for snapshot-fork VMs: a default-deny grammar over the full QEMU argv (after the launcher prefix) of a
 * capture or clone guest. An unnamed flag, `-device`, `-object` or sub-option is refused, so a new QEMU capability is
 * denied until it is reviewed into the grammar here. Container verbs stay in `sandbox-rule.ts`.
 *
 * Shapes the grammar exists to keep out (each fails a snapshot or its isolation):
 * - `memory-backend-file` with `readonly=on`: KVM cannot write its clock MSRs (`0x4b564d02` / `0x4b564d04`) into the
 *   guest's page and QEMU aborts; `share=on` on a restore: a clone's writes would reach the RAM file its siblings map.
 *   Only a capture (no `-incoming`), which writes that file before any clone exists, may map it shared.
 * - `virtio-balloon` / `free-page-reporting`: they punch holes in the RAM file; `-virtfs`: a host directory in the guest.
 * - user networking without `restrict=on`, or a `hostfwd` off `127.0.0.1`: the guest reaches the internet, or the LAN
 *   reaches the guest.
 * - `guestfwd` to `-tcp:` or a `-chardev`: one stream shared by every connection, or a host TCP dial. Only
 *   `-cmd:<ld-musl> ... <socat> - UNIX-CONNECT:<socket>` starts a fresh relay per connection, on one clone's socket.
 * - any `-serial` but `file:/dev/null`: the device state of the capture and of the restore no longer match.
 */
import { channel } from 'node:diagnostics_channel'
import { basename, posix } from 'node:path'
import { parseDottedQuad } from './sandbox-rule-dns.ts'

const admitted = channel('lab.fork.vm_sandbox_rule.admitted')

/** The one `-serial` of every VM. */
export const VM_SERIAL = 'file:/dev/null'
/** The object id the machine's RAM is bound to (it names the RAM block in the migration stream). */
export const VM_RAM_ID = 'ram0'
/** The block node of the one disk and the id of the one user-mode network. */
export const VM_DISK_NODE = 'disk0'
export const VM_NET_ID = 'net0'

type VmViolationCode =
  | 'flag_not_allowlisted'
  | 'forbidden_value'
  | 'missing_required'
  | 'repeated'
  | 'malformed'

export class SandboxRuleVmViolation extends Error {
  readonly code: VmViolationCode

  constructor(code: VmViolationCode, detail: string) {
    super(`SANDBOX-RULE violation [${code}] qemu: ${detail}`)
    this.name = 'SandboxRuleVmViolation'
    this.code = code
  }
}

function refuse(code: VmViolationCode, detail: string): never {
  throw new SandboxRuleVmViolation(code, detail)
}

// @syntactic-regex: wire-grammar host path free of QEMU option (`,`), shell-word (space, quote) and list (`:`) syntax
const PLAIN_ABSOLUTE_PATH = /^\/[A-Za-z0-9._+/-]+$/
// @syntactic-regex: wire-grammar RFC 9562 UUID text form
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/

/** `null` when `path` may appear in a VM argv or QMP migration URI, else why not. */
export function vmHostPathProblem(path: string): string | null {
  if (!PLAIN_ABSOLUTE_PATH.test(path)) return `"${path}" is not a plain absolute host path`
  if (posix.normalize(path) !== path || path.endsWith('/')) return `"${path}" is not normalised`
  if (path === '/tmp' || path.startsWith('/tmp/')) return `"${path}" is under RAM-backed /tmp`
  return null
}

export function assertVmHostPath(path: string, what: string): string {
  const problem = vmHostPathProblem(path)
  return problem === null ? path : refuse('forbidden_value', `${what}: ${problem}`)
}

/** `file:<path>`: the only migration transport of a snapshot (never `exec:`, `tcp:`, `unix:` or `fd:`). */
export type VmFileMigrationUri = string & { readonly __brand: 'VmFileMigrationUri' }

export function vmFileMigrationUri(path: string): VmFileMigrationUri {
  return `file:${assertVmHostPath(path, 'migration file')}` as VmFileMigrationUri
}

/** Admit a raw migration URI (a QMP argument read back at runtime). */
export function assertVmFileMigrationUri(uri: string): VmFileMigrationUri {
  if (!uri.startsWith('file:')) refuse('forbidden_value', `migration "${uri}" is not file:<path>`)
  return vmFileMigrationUri(uri.slice('file:'.length))
}

type ValueCheck = (value: string) => void
/** Option key -> its check. A key absent from the table is refused; a listed key is required unless `optional`. */
interface OptionRow {
  readonly key: string
  readonly check: ValueCheck
  readonly arity: 'one' | 'optional' | 'any'
}

const exactly =
  (what: string, ...allowed: readonly string[]): ValueCheck =>
  value => {
    if (!allowed.includes(value))
      refuse('forbidden_value', `${what} "${value}" (only ${allowed.join(' | ')})`)
  }
const hostPath =
  (what: string): ValueCheck =>
  value => {
    assertVmHostPath(value, what)
  }
const positive =
  (what: string): ValueCheck =>
  value => {
    const n = Number(value)
    if (!Number.isSafeInteger(n) || n < 1 || String(n) !== value)
      refuse('malformed', `${what} "${value}" must be a positive integer`)
  }
/** `<n>M`: one spelling of a RAM size, so `-m` and the backend compare as text. */
const mebibytes =
  (what: string): ValueCheck =>
  value => {
    if (!value.endsWith('M')) refuse('malformed', `${what} "${value}" must be <n>M`)
    positive(what)(value.slice(0, -1))
  }
const one = (key: string, check: ValueCheck): OptionRow => ({ key, check, arity: 'one' })

/** Check a comma-separated QEMU option list; returns every value seen per key. */
function checkOptions(
  what: string,
  fields: readonly string[],
  rows: readonly OptionRow[],
): ReadonlyMap<string, readonly string[]> {
  const seen = new Map<string, string[]>()
  for (const field of fields) {
    const eq = field.indexOf('=')
    if (eq <= 0) refuse('malformed', `${what}: option "${field}" is not key=value`)
    const key = field.slice(0, eq)
    const value = field.slice(eq + 1)
    const row = rows.find(r => r.key === key)
    if (row === undefined) return refuse('flag_not_allowlisted', `${what}: ${key}=${value}`)
    const values = seen.get(key) ?? []
    if (values.length > 0 && row.arity !== 'any') refuse('repeated', `${what}: ${key}`)
    row.check(value)
    seen.set(key, [...values, value])
  }
  for (const row of rows)
    if (row.arity === 'one' && !seen.has(row.key)) refuse('missing_required', `${what}: ${row.key}`)
  return seen
}

/** `tcp:127.0.0.1:<host port>-:<guest port>` */
const checkHostForward: ValueCheck = value => {
  const prefix = 'tcp:127.0.0.1:'
  if (!value.startsWith(prefix))
    refuse('forbidden_value', `hostfwd "${value}" must bind ${prefix}<port>`)
  const [hostPort = '', guestPort = '', ...rest] = value.slice(prefix.length).split('-:')
  if (rest.length > 0) refuse('malformed', `hostfwd "${value}"`)
  checkPort(hostPort, 'hostfwd host port')
  checkPort(guestPort, 'hostfwd guest port')
}

function checkPort(value: string, what: string): void {
  positive(what)(value)
  if (Number(value) > 65_535) refuse('malformed', `${what} "${value}" is not a TCP port`)
}

type MuslLoader = 'ld-musl-x86_64.so.1' | 'ld-musl-aarch64.so.1'
const LOADERS: ReadonlySet<string> = new Set<MuslLoader>([
  'ld-musl-x86_64.so.1',
  'ld-musl-aarch64.so.1',
])

/** `tcp:10.0.2.<n>:<port>-cmd:<ld-musl> --library-path <dirs> <socat> - UNIX-CONNECT:<socket>` */
const checkGuestForward: ValueCheck = value => {
  const dash = value.indexOf('-')
  const [proto, ip = '', port = '', ...extra] = value.slice(0, Math.max(dash, 0)).split(':')
  const target = value.slice(dash + 1)
  if (proto !== 'tcp' || extra.length > 0) refuse('malformed', `guestfwd "${value}"`)
  const address = parseDottedQuad(ip)
  // The slirp network's own .2 (gateway) and .3 (DNS) would shadow it; .0 and .255 are no host.
  const host = address === null ? -1 : address - (parseDottedQuad('10.0.2.0') ?? Number.NaN)
  if (!(host >= 4 && host <= 254))
    refuse('forbidden_value', `guestfwd address "${ip}" is not a free 10.0.2.0/24 host`)
  checkPort(port, 'guestfwd port')
  if (!target.startsWith('cmd:'))
    refuse('forbidden_value', `guestfwd target "${target}" must be cmd:<ld-musl socat launcher>`)
  const words = target.slice('cmd:'.length).split(' ')
  const [loader = '', flag, libraryPath = '', socat = '', stdio, connect = ''] = words
  const unix = 'UNIX-CONNECT:'
  const muslLoader = LOADERS.has(basename(loader))
  if (
    words.length !== 6 ||
    flag !== '--library-path' ||
    stdio !== '-' ||
    !connect.startsWith(unix) ||
    !muslLoader ||
    basename(socat) !== 'socat'
  )
    refuse('forbidden_value', `guestfwd command "${target}" is not the ld-musl socat launcher`)
  assertVmHostPath(loader, 'guestfwd loader')
  assertVmHostPath(socat, 'guestfwd socat')
  for (const dir of libraryPath.split(':')) assertVmHostPath(dir, 'guestfwd library dir')
  assertVmHostPath(connect.slice(unix.length), 'guestfwd socket')
}

const RAM_BACKEND_ROWS: readonly OptionRow[] = [
  one('id', exactly('memory backend id', VM_RAM_ID)),
  one('size', mebibytes('memory backend size')),
  one('mem-path', hostPath('memory backend file')),
  one('share', exactly('memory backend share', 'off', 'on')),
]

/** A qcow2 overlay whose backing image is named in the argv itself: a bare disk image can never pass for one. */
const OVERLAY_DISK_ROWS: readonly OptionRow[] = [
  one('driver', exactly('disk driver', 'qcow2')),
  one('node-name', exactly('disk node', VM_DISK_NODE)),
  one('discard', exactly('disk discard', 'unmap')),
  one('file.driver', exactly('overlay driver', 'file')),
  one('file.filename', hostPath('overlay')),
  one('backing.driver', exactly('backing driver', 'qcow2')),
  one('backing.read-only', exactly('backing read-only', 'on')),
  one('backing.file.driver', exactly('backing file driver', 'file')),
  one('backing.file.filename', hostPath('backing image')),
]

const USER_NET_ROWS: readonly OptionRow[] = [
  one('id', exactly('network id', VM_NET_ID)),
  one('restrict', exactly('network restrict', 'on')),
  { key: 'hostfwd', check: checkHostForward, arity: 'any' },
  { key: 'guestfwd', check: checkGuestForward, arity: 'any' },
]

type VmDeviceDriver = 'virtio-blk-pci' | 'virtio-net-pci' | 'virtio-rng-pci' | 'vmgenid'
/** Every VM has each of these exactly once. */
const DEVICE_ROWS: ReadonlyMap<string, readonly OptionRow[]> = new Map<
  VmDeviceDriver,
  readonly OptionRow[]
>([
  ['virtio-blk-pci', [one('drive', exactly('disk drive', VM_DISK_NODE))]],
  ['virtio-net-pci', [one('netdev', exactly('network device', VM_NET_ID))]],
  ['virtio-rng-pci', []],
  [
    'vmgenid',
    [
      one('guid', value => {
        if (!UUID.test(value)) refuse('malformed', `vmgenid guid "${value}" is not a UUID`)
      }),
    ],
  ],
])

type QemuValueFlag =
  | '-machine'
  | '-accel'
  | '-cpu'
  | '-smp'
  | '-m'
  | '-L'
  | '-object'
  | '-blockdev'
  | '-netdev'
  | '-device'
  | '-qmp'
  | '-serial'
  | '-display'
  | '-pidfile'
  | '-incoming'
interface FlagRow {
  readonly check: ValueCheck
  readonly arity: OptionRow['arity']
}

/** Every flag with one value and its check. */
const VALUE_FLAGS: ReadonlyMap<string, FlagRow> = new Map<QemuValueFlag, FlagRow>([
  ['-machine', { check: exactly('machine', `q35,memory-backend=${VM_RAM_ID}`), arity: 'one' }],
  ['-accel', { check: exactly('accelerator', 'kvm'), arity: 'one' }],
  ['-cpu', { check: exactly('cpu', 'host'), arity: 'one' }],
  ['-smp', { check: positive('cpu count'), arity: 'one' }],
  ['-m', { check: mebibytes('RAM size'), arity: 'one' }],
  ['-L', { check: hostPath('firmware directory'), arity: 'one' }],
  ['-object', { check: typed('-object', 'memory-backend-file', RAM_BACKEND_ROWS), arity: 'one' }],
  ['-blockdev', { check: options('-blockdev', OVERLAY_DISK_ROWS), arity: 'one' }],
  ['-netdev', { check: typed('-netdev', 'user', USER_NET_ROWS), arity: 'one' }],
  ['-device', { check: checkDevice, arity: 'any' }],
  ['-qmp', { check: checkQmp, arity: 'one' }],
  ['-serial', { check: exactly('serial', VM_SERIAL), arity: 'one' }],
  ['-display', { check: exactly('display', 'none'), arity: 'one' }],
  ['-pidfile', { check: hostPath('pidfile'), arity: 'one' }],
  ['-incoming', { check: exactly('incoming', 'defer'), arity: 'optional' }],
])
type QemuBareFlag = '-nodefaults' | '-no-user-config' | '-daemonize'
const BARE_FLAGS: ReadonlySet<string> = new Set<QemuBareFlag>([
  '-nodefaults',
  '-no-user-config',
  '-daemonize',
])

function options(what: string, rows: readonly OptionRow[]): ValueCheck {
  return value => void checkOptions(what, value.split(','), rows)
}

/** `<type>,key=value,...` */
function typed(what: string, type: string, rows: readonly OptionRow[]): ValueCheck {
  return value => {
    const [head, ...fields] = value.split(',')
    if (head !== type) refuse('flag_not_allowlisted', `${what} ${head} (only ${type})`)
    checkOptions(`${what} ${type}`, fields, rows)
  }
}

function checkDevice(value: string): void {
  const [driver = '', ...fields] = value.split(',')
  const rows = DEVICE_ROWS.get(driver)
  if (rows === undefined) return refuse('flag_not_allowlisted', `-device ${driver}`)
  checkOptions(`-device ${driver}`, fields, rows)
}

/** `unix:<path>,server=on,wait=off` */
function checkQmp(value: string): void {
  const [address = '', ...fields] = value.split(',')
  if (!address.startsWith('unix:'))
    refuse('forbidden_value', `-qmp "${address}" is not unix:<path>`)
  assertVmHostPath(address.slice('unix:'.length), 'qmp socket')
  checkOptions('-qmp', fields, [
    one('server', exactly('qmp server', 'on')),
    one('wait', exactly('qmp wait', 'off')),
  ])
}

/** One option of an already-checked `-object memory-backend-file`. */
function backendOption(object: string, key: 'size' | 'share'): string | undefined {
  const prefix = `${key}=`
  return object
    .split(',')
    .find(field => field.startsWith(prefix))
    ?.slice(prefix.length)
}

/**
 * Throws a {@link SandboxRuleVmViolation} unless `argv` (every QEMU argument after the launcher) is admitted. An admitted
 * argv publishes one `lab.fork.vm_sandbox_rule.admitted`.
 */
export function assertSandboxRuleVmArgv(argv: readonly string[]): void {
  const seen = new Map<string, string[]>()
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i] ?? ''
    const spec = VALUE_FLAGS.get(flag)
    if (spec === undefined) {
      if (!BARE_FLAGS.has(flag)) refuse('flag_not_allowlisted', flag)
      if (seen.has(flag)) refuse('repeated', flag)
      seen.set(flag, [])
      continue
    }
    const value = argv[(i += 1)]
    if (value === undefined) return refuse('malformed', `${flag} requires a value`)
    const values = seen.get(flag) ?? []
    if (values.length > 0 && spec.arity !== 'any') refuse('repeated', flag)
    spec.check(value)
    seen.set(flag, [...values, value])
  }
  for (const flag of BARE_FLAGS) if (!seen.has(flag)) refuse('missing_required', flag)
  for (const [flag, spec] of VALUE_FLAGS)
    if (spec.arity === 'one' && !seen.has(flag)) refuse('missing_required', flag)
  const drivers = (seen.get('-device') ?? []).map(value => value.split(',')[0] ?? '')
  for (const driver of DEVICE_ROWS.keys()) {
    const count = drivers.filter(d => d === driver).length
    if (count !== 1) refuse(count === 0 ? 'missing_required' : 'repeated', `-device ${driver}`)
  }
  const ram = seen.get('-m')?.[0]
  const object = seen.get('-object')?.[0] ?? ''
  const backend = backendOption(object, 'size')
  if (ram !== backend)
    refuse('forbidden_value', `-m ${ram} does not match the memory backend's ${backend}`)
  if (seen.has('-incoming') && backendOption(object, 'share') !== 'off')
    refuse('forbidden_value', 'memory backend share "on" on a restore (only off)')
  admitted.publish({ by: 1 })
}
