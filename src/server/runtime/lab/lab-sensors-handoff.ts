/**
 * Host-only hand-off of an EXTERNAL lab stack's capture sinks (`kovo scan --local-lab --origin <url>`) to the scan probing
 * it, without `--seed-manifest`. The launcher (warm farm / pre-started stack) writes one 0600 descriptor and names it in
 * `KOVO_LAB_SENSORS_FILE` (mirrors `KOVO_LAB_FS_SENTINEL_FILE`):
 *
 *   `{ "origin": "<lab origin>", "extHost": { "statePath": "<abs ext-host-state.json>", "socketDir": "<abs dir>" },
 *     "bridgePeers": ["<64-hex container id>", ...] }` (at least one of `extHost` / a non-empty `bridgePeers`)
 *
 * `bridgePeers` names, by full engine id only, the external stack's own sidecars an isolated Postgres fork's
 * `--internal` bridge may dual-home (`attestPgForkPeers`): this owner-only, origin-pinned file is the ONLY attestation;
 * a container's `kovo.harness.role` / `dev.kovo.*` labels or its name never are (a target compose file can stamp them).
 *
 * The scan process (the host) rehydrates the external stack's `LabExternalServicesHost` from a PRIVATE 0600 copy of
 * `statePath` and binds its SMTP inbox / HTTP-webhook sink / OIDC listeners into `socketDir` (the dir the stack's
 * relay dials), so every capture is host-attested by THIS process's `LabPhysicalSensorJournal` and
 * `LabRunner.extPlaneCapturesFor(runId)` answers `bound` instead of `no_ext_services_bound`. Nothing an external process
 * wrote is trusted as a capture: the persisted state only seeds keys / routes / prior rings, exactly like the seed path.
 *
 * Fail closed with a typed {@link LabSensorsHandoffError}: a missing file, a symlink, a non-regular file, a group- or
 * world-accessible mode (`(mode & 0o077) !== 0`), a foreign owner, an oversized or malformed JSON body, an unknown key
 * (e.g. a db-tap / net-sinkhole journal path: those sidecars are per-run host sidecars, never file journals), or an
 * origin that is not the scan's primary origin. The env entry is ALWAYS consumed so no sandbox or grandchild inherits it.
 */
import {
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  fstatSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readSync,
  rmSync,
} from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { z } from 'zod'
import { LAB_BOOT_SPEC_MAX_BYTES } from '../../core/budgets/run-safety-budgets-lab.ts'
import { KOVO_SENSOR_BPF_SOCKET_PATH } from './lab-ebpf-sensor-collector.ts'
import { idpIssuanceLedgerPlane } from './ext-oidc-issuance-ledger.ts'
import { LabExternalServicesHost } from './lab-external-host.ts'
import type { LabRunExtServicesBinding } from './lab-run-ext-services.ts'

export const LAB_SENSORS_FILE_ENV = 'KOVO_LAB_SENSORS_FILE'

export type LabSensorsHandoffRefusal =
  | 'missing'
  | 'symlink'
  | 'not_regular_file'
  | 'mode_too_open'
  | 'foreign_owner'
  | 'oversized'
  | 'malformed_json'
  | 'invalid_schema'
  | 'origin_mismatch'

export class LabSensorsHandoffError extends Error {
  readonly code: LabSensorsHandoffRefusal
  constructor(code: LabSensorsHandoffRefusal, message: string) {
    super(`LAB_SENSORS_HANDOFF_${code.toUpperCase()}: ${message}`)
    this.name = 'LabSensorsHandoffError'
    this.code = code
  }
}

const absolutePath = z.string().refine(isAbsolute, 'must be an absolute path')

/** A full engine container id (`docker inspect .Id`): never a short id, a name, or a label value. */
const HEX_DIGITS = '0123456789abcdef'
const containerId = z
  .string()
  .refine(
    id => id.length === 64 && [...id].every(c => HEX_DIGITS.includes(c)),
    'must be a full 64-hex container id',
  )

const descriptorSchema = z
  .strictObject({
    origin: z.url(),
    extHost: z.strictObject({ statePath: absolutePath, socketDir: absolutePath }).optional(),
    bridgePeers: z.array(containerId).optional(),
  })
  .refine(d => d.extHost !== undefined || (d.bridgePeers?.length ?? 0) > 0, {
    message: 'needs extHost or a non-empty bridgePeers',
  })

/** Validated descriptor: the external stack's lab origin, its ext-host state + relay socket dir, its bridge peers. */
export type LabSensorsDescriptor = z.infer<typeof descriptorSchema>

function normalizeOrigin(raw: string): string | undefined {
  const url = URL.parse(raw)
  return url && (url.protocol === 'http:' || url.protocol === 'https:') ? url.origin : undefined
}

function readOwnerOnlyFile(path: string): Buffer {
  let link
  try {
    link = lstatSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT')
      throw new LabSensorsHandoffError('missing', `descriptor ${path} does not exist.`)
    throw err
  }
  if (link.isSymbolicLink())
    throw new LabSensorsHandoffError('symlink', `descriptor ${path} is a symlink.`)
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile())
      throw new LabSensorsHandoffError(
        'not_regular_file',
        `descriptor ${path} is not a regular file.`,
      )
    if ((stat.mode & 0o077) !== 0)
      throw new LabSensorsHandoffError(
        'mode_too_open',
        `descriptor ${path} must be mode 0600 or stricter (got ${(stat.mode & 0o777).toString(8)}).`,
      )
    if (typeof process.getuid === 'function' && stat.uid !== process.getuid())
      throw new LabSensorsHandoffError(
        'foreign_owner',
        `descriptor ${path} is not owned by the scanning user.`,
      )
    if (stat.size > LAB_BOOT_SPEC_MAX_BYTES)
      throw new LabSensorsHandoffError(
        'oversized',
        `descriptor ${path} exceeds ${LAB_BOOT_SPEC_MAX_BYTES} bytes.`,
      )
    const bytes = Buffer.alloc(stat.size)
    let offset = 0
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset)
      if (count === 0) break
      offset += count
    }
    return bytes.subarray(0, offset)
  } finally {
    closeSync(fd)
  }
}

/** Read and validate a regular, owner-only (0600 or stricter) descriptor; any refusal throws a typed error. */
export function readLabSensorsDescriptor(path: string): LabSensorsDescriptor {
  const bytes = readOwnerOnlyFile(path)
  let raw: unknown
  try {
    raw = JSON.parse(bytes.toString('utf8'))
  } catch (err) {
    throw new LabSensorsHandoffError(
      'malformed_json',
      `descriptor ${path}: ${(err as Error).message}`,
    )
  }
  const parsed = descriptorSchema.safeParse(raw)
  if (!parsed.success)
    throw new LabSensorsHandoffError(
      'invalid_schema',
      `descriptor ${path}: ${z.prettifyError(parsed.error)}`,
    )
  if (normalizeOrigin(parsed.data.origin) === undefined)
    throw new LabSensorsHandoffError(
      'invalid_schema',
      `descriptor ${path}: origin must be http(s).`,
    )
  return parsed.data
}

/** The descriptor's ext host: a started, run-bindable host, or none (a bridge-peers-only descriptor). */
export type LabSensorsExtHost =
  | {
      readonly kind: 'bound'
      /** Hand to `LabRunner.bindExternalServices(runId, binding, scope)`; the runner closes it on stop / stopAll. */
      readonly binding: LabRunExtServicesBinding
    }
  | { readonly kind: 'none' }

/** The scan's external-stack hand-off: absent (`unset`, nothing changes) or opened (ext host and/or bridge peers). */
export type LabSensorsHandoff =
  | { readonly kind: 'unset' }
  | {
      readonly kind: 'opened'
      readonly origin: string
      readonly extHost: LabSensorsExtHost
      /** Host-attested external sidecar ids (`LabRunner.attestAttachBridgePeers`); empty when none are named. */
      readonly bridgePeers: ReadonlySet<string>
      /** Idempotent teardown (listeners, private state copy); shared with the binding's own `close`. */
      close(): Promise<void>
    }

/** Consume `env[KOVO_LAB_SENSORS_FILE]` (no sandbox or grandchild inherits it): the descriptor path, or null. */
export function takeLabSensorsFile(env: NodeJS.ProcessEnv): string | null {
  const path = env[LAB_SENSORS_FILE_ENV]?.trim()
  delete env[LAB_SENSORS_FILE_ENV]
  return path ? path : null
}

/** The validated descriptor at `path`, pinned to the primary origin `expected` (`origin_mismatch` otherwise). */
function readPinnedDescriptor(path: string, expected: string | undefined) {
  const descriptor = readLabSensorsDescriptor(path)
  const origin = normalizeOrigin(descriptor.origin) ?? ''
  if ((expected ? normalizeOrigin(expected) : undefined) !== origin)
    throw new LabSensorsHandoffError(
      'origin_mismatch',
      `descriptor origin ${origin} is not the scan origin.`,
    )
  const bridgePeers: ReadonlySet<string> = new Set(descriptor.bridgePeers ?? [])
  return { origin, extHost: descriptor.extHost, bridgePeers }
}

/** The bridge sidecars the descriptor at `path` attests for `origin` (none without one); binds no listener. */
export function attestedBridgePeersOf(path: string | null, origin: string): ReadonlySet<string> {
  return path === null ? new Set() : readPinnedDescriptor(path, origin).bridgePeers
}

/**
 * Consume `env[KOVO_LAB_SENSORS_FILE]`; when set, validate the descriptor against the scan's primary origin
 * (`origins[0]`), rehydrate the ext host from a private copy of its state under `workBaseDir`, and start its listeners
 * in the descriptor's socket dir. Unset leaves the run untouched (`unset`).
 */
export async function openLabSensorsHandoff(input: {
  origins: readonly string[]
  env: NodeJS.ProcessEnv
  workBaseDir: string
  signal: AbortSignal
}): Promise<LabSensorsHandoff> {
  const path = takeLabSensorsFile(input.env)
  if (path === null) return { kind: 'unset' }
  const { origin, extHost, bridgePeers } = readPinnedDescriptor(path, input.origins[0])
  if (extHost === undefined)
    return { kind: 'opened', origin, extHost: { kind: 'none' }, bridgePeers, close: async () => {} }
  const workDir = mkdtempSync(join(input.workBaseDir, 'kovo-lab-sensors-'))
  const statePath = join(workDir, 'ext-host-state.json')
  let host: LabExternalServicesHost | null = null
  let closing: Promise<void> | null = null
  const close = (): Promise<void> =>
    (closing ??= (async () => {
      try {
        await host?.close()
      } finally {
        rmSync(workDir, { recursive: true, force: true })
      }
    })())
  try {
    copyFileSync(extHost.statePath, statePath, constants.COPYFILE_EXCL)
    chmodSync(statePath, 0o600)
    host = await LabExternalServicesHost.load({
      statePath,
      socketDir: extHost.socketDir,
      loopback: 'enabled',
      nowMs: () => Date.now(),
    })
    const opened = host
    const endpoints = await opened.start()
    const binding: LabRunExtServicesBinding = {
      endpoints,
      canonical: [{ service: 'oidc', origin: opened.oidc.issuer }],
      planeCaptures: {
        smtp: opened.smtp,
        http: opened.http,
        sensors: opened.sensors,
        oidc: idpIssuanceLedgerPlane(opened.oidc),
      },
      attachSensors: ({ containers, docker, attachDbWireJournal }) => {
        attachDbWireJournal(opened.sensors)
        return opened.attachEbpfSensors({
          containers,
          docker,
          socketPath: KOVO_SENSOR_BPF_SOCKET_PATH,
          signal: input.signal,
        })
      },
      close,
    }
    return { kind: 'opened', origin, extHost: { kind: 'bound', binding }, bridgePeers, close }
  } catch (err) {
    await close()
    throw err
  }
}
