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
 *   `-cmd:<socat launcher> - UNIX-CONNECT:<socket>` starts a fresh relay per connection, on one clone's socket.
 * - any `-serial` but `file:/dev/null`: the device state of the capture and of the restore no longer match.
 * - `-daemonize`, or a KVM guest without `-run-with exit-with-parent=on`: it outlives a killed Kovo and keeps its memory.
 * - a board, accelerator, device, kernel or relay launcher of another platform ({@link platformRules}).
 */
import { channel } from 'node:diagnostics_channel'
import { basename, posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { parseDottedQuad } from './sandbox-rule-dns.ts'

const admitted = channel('lab.fork.vm_sandbox_rule.admitted')

/** The CPU of a guest and of its host (`-cpu host`), as the artifacts spell it (`qemu-system-<arch>`). */
export type VmArch = 'x86_64' | 'aarch64'
/** What runs the guest's CPU: Linux KVM or Apple's Hypervisor.framework. Never software emulation (TCG). */
export type VmAccel = 'kvm' | 'hvf'

/** The kernel argument that puts a directly booted aarch64 guest's console on the `virt` board's UART. */
const VM_AARCH64_CONSOLE = 'console=ttyAMA0'
/** The one `-serial` of every VM. */
export const VM_SERIAL = 'file:/dev/null'
/** The one `-run-with` of a KVM guest: the operating system ends it with the process that started it. */
export const VM_LIFETIME = 'exit-with-parent=on'
/** The object id the machine's RAM is bound to (it names the RAM block in the migration stream). */
export const VM_RAM_ID = 'ram0'
/** The one `-machine` of each CPU. */
export const VM_MACHINE = {
  x86_64: `q35,memory-backend=${VM_RAM_ID}`,
  aarch64: `virt,memory-backend=${VM_RAM_ID}`,
} as const satisfies Record<VmArch, string>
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
/** What a kernel command line word may hold: no quote, shell or control syntax. */
const KERNEL_WORD_CHARS: ReadonlySet<string> = new Set(
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/=,+-',
)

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

/** `tcp:10.0.2.<n>:<port>-cmd:<command>`; the command itself is {@link checkRelayCommand}'s. */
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
    refuse('forbidden_value', `guestfwd target "${target}" must be cmd:<socat launcher>`)
}

/** How a host runs its socat: through its bundled musl loader (Linux), or as a native program (macOS has no musl). */
type RelayLauncher =
  | { readonly kind: 'musl'; readonly loader: `ld-musl-${VmArch}.so.1` }
  | { readonly kind: 'native' }

/** `[<ld-musl> --library-path <dirs>] <socat> - UNIX-CONNECT:<socket>`, the bracketed part exactly on a musl host. */
function checkRelayCommand(command: string, launcher: RelayLauncher): void {
  const words = command.split(' ')
  const [socat = '', stdio, connect = ''] = words.slice(-3)
  const prefix = words.slice(0, -3)
  const unix = 'UNIX-CONNECT:'
  const refuseLauncher = (): never =>
    refuse(
      'forbidden_value',
      `guestfwd command "${command}" is not the ${launcher.kind} socat launcher`,
    )
  if (stdio !== '-' || !connect.startsWith(unix) || basename(socat) !== 'socat') refuseLauncher()
  switch (launcher.kind) {
    case 'musl': {
      const [loader = '', flag, libraryPath = ''] = prefix
      if (prefix.length !== 3 || flag !== '--library-path' || basename(loader) !== launcher.loader)
        refuseLauncher()
      assertVmHostPath(loader, 'guestfwd loader')
      for (const dir of libraryPath.split(':')) assertVmHostPath(dir, 'guestfwd library dir')
      break
    }
    case 'native':
      if (prefix.length !== 0) refuseLauncher()
      break
    default:
      assertNever(launcher, 'relay launcher')
  }
  assertVmHostPath(socat, 'guestfwd socat')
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
/** Every device a VM may have; {@link platformRules} names the ones it must have. */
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
  | '-run-with'
  | '-incoming'
  | '-kernel'
  | '-initrd'
  | '-append'
interface FlagRow {
  readonly check: ValueCheck
  readonly arity: OptionRow['arity']
}

/** Every flag with one value and its check. */
const VALUE_FLAGS: ReadonlyMap<string, FlagRow> = new Map<QemuValueFlag, FlagRow>([
  ['-machine', { check: exactly('machine', ...Object.values(VM_MACHINE)), arity: 'one' }],
  ['-accel', { check: exactly('accelerator', 'kvm', 'hvf'), arity: 'one' }],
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
  ['-run-with', { check: exactly('run-with', VM_LIFETIME), arity: 'optional' }],
  ['-incoming', { check: exactly('incoming', 'defer'), arity: 'optional' }],
  ['-kernel', { check: hostPath('kernel'), arity: 'optional' }],
  ['-initrd', { check: hostPath('initrd'), arity: 'optional' }],
  ['-append', { check: checkKernelCommandLine, arity: 'optional' }],
])
const DIRECT_KERNEL_FLAGS = ['-kernel', '-initrd', '-append'] as const satisfies QemuValueFlag[]
type QemuBareFlag = '-nodefaults' | '-no-user-config'
const BARE_FLAGS: ReadonlySet<string> = new Set<QemuBareFlag>(['-nodefaults', '-no-user-config'])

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

function checkKernelCommandLine(value: string): void {
  const words = value.split(' ')
  if (words.some(word => word === '' || [...word].some(char => !KERNEL_WORD_CHARS.has(char))))
    refuse('malformed', `-append "${value}" is not plain words one space apart`)
  if (!words.includes(VM_AARCH64_CONSOLE))
    refuse('forbidden_value', `-append "${value}" has no ${VM_AARCH64_CONSOLE}`)
}

/** What the CPU and accelerator of a VM fix of the rest of its argv. */
interface PlatformRules {
  /** Each exactly once, and no other. */
  readonly devices: readonly VmDeviceDriver[]
  readonly relay: RelayLauncher
  /** Whether the guest may boot a kernel the host names, instead of its disk's own boot sector. */
  readonly directKernel: boolean
}

const VIRTIO_DEVICES = ['virtio-blk-pci', 'virtio-net-pci', 'virtio-rng-pci'] as const

function platformRules(arch: VmArch, accel: VmAccel, hostPlatform: NodeJS.Platform): PlatformRules {
  if (accel === 'hvf' && hostPlatform !== 'darwin')
    refuse('forbidden_value', `accelerator "hvf" on a ${hostPlatform} host (only darwin)`)
  switch (arch) {
    case 'x86_64':
      if (accel !== 'kvm')
        refuse('forbidden_value', `accelerator "${accel}" on an x86_64 machine (only kvm)`)
      return {
        devices: [...VIRTIO_DEVICES, 'vmgenid'],
        relay: { kind: 'musl', loader: 'ld-musl-x86_64.so.1' },
        directKernel: false,
      }
    case 'aarch64':
      return {
        // QEMU has `vmgenid` on x86 boards only.
        devices: VIRTIO_DEVICES,
        relay:
          accel === 'hvf' ? { kind: 'native' } : { kind: 'musl', loader: 'ld-musl-aarch64.so.1' },
        directKernel: true,
      }
    default:
      return assertNever(arch, 'VM arch')
  }
}

/** Refuse whatever in an argv, each value of it already checked alone, belongs to another platform than its own. */
function checkPlatform(
  seen: ReadonlyMap<string, readonly string[]>,
  hostPlatform: NodeJS.Platform,
): void {
  const arch: VmArch = seen.get('-machine')?.[0] === VM_MACHINE.aarch64 ? 'aarch64' : 'x86_64'
  const accel: VmAccel = seen.get('-accel')?.[0] === 'hvf' ? 'hvf' : 'kvm'
  const rules = platformRules(arch, accel, hostPlatform)

  if (seen.has('-run-with') !== (accel === 'kvm'))
    refuse(
      accel === 'kvm' ? 'missing_required' : 'forbidden_value',
      `-run-with with accelerator "${accel}" (every kvm guest has it, and no other)`,
    )

  const drivers = (seen.get('-device') ?? []).map(value => value.split(',')[0] ?? '')
  for (const driver of DEVICE_ROWS.keys()) {
    const count = drivers.filter(d => d === driver).length
    if (!rules.devices.some(d => d === driver)) {
      if (count > 0) refuse('forbidden_value', `-device ${driver} on an ${arch} machine`)
    } else if (count !== 1)
      refuse(count === 0 ? 'missing_required' : 'repeated', `-device ${driver}`)
  }

  const kernelFlags = DIRECT_KERNEL_FLAGS.filter(flag => seen.has(flag))
  if (kernelFlags.length > 0) {
    if (!rules.directKernel) refuse('forbidden_value', `${kernelFlags[0]} on an ${arch} machine`)
    for (const flag of DIRECT_KERNEL_FLAGS)
      if (!seen.has(flag)) refuse('missing_required', `${flag} beside ${kernelFlags[0]}`)
  }

  for (const field of seen.get('-netdev')?.[0]?.split(',') ?? [])
    if (field.startsWith('guestfwd='))
      checkRelayCommand(field.slice(field.indexOf('-cmd:') + '-cmd:'.length), rules.relay)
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
 * argv publishes one `lab.fork.vm_sandbox_rule.admitted`. `hostPlatform` is the host that would run it.
 */
export function assertSandboxRuleVmArgv(
  argv: readonly string[],
  hostPlatform: NodeJS.Platform = process.platform,
): void {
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
  checkPlatform(seen, hostPlatform)
  const ram = seen.get('-m')?.[0]
  const object = seen.get('-object')?.[0] ?? ''
  const backend = backendOption(object, 'size')
  if (ram !== backend)
    refuse('forbidden_value', `-m ${ram} does not match the memory backend's ${backend}`)
  if (seen.has('-incoming') && backendOption(object, 'share') !== 'off')
    refuse('forbidden_value', 'memory backend share "on" on a restore (only off)')
  admitted.publish({ by: 1 })
}
