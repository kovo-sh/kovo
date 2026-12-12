/**
 * Closed `.kovo/lab-boot.json` contract (c58 M5).
 *
 * Two modes, discriminated on `mode`:
 * - `managed`: kovo builds the repo's own image and boots it on the isolated lab network. The schema has NO field
 *   that could widen the sandbox: no privileged/capability flags, host binds, host ports, socket mounts, devices,
 *   networks, env or secrets (every object is `.strict()`, so such keys are rejected, never ignored). The only
 *   knobs are the build context, the in-network app port, an optional non-root `user`, and `buildEgress`, which
 *   defaults to `'none'` and can only be widened to the audited `'egress_proxy'`.
 * - `attached`: kovo targets an already-running origin it does not manage.
 *
 * Today only `kovo doctor` reads the spec (to validate it). No boot path consumes it, and no resolved-boot lock is
 * minted. Add a lock schema together with the boot path that produces it, never ahead of that path.
 */
import { z } from 'zod'

export const LAB_BOOT_SPEC_PATH = '.kovo/lab-boot.json'
export const LAB_BOOT_SPEC_VERSION = 'kovo.lab-boot/v1'

/** Repo-relative POSIX path that cannot escape the repo: not absolute, no `..` / empty segments, no backslashes. */
function isRepoRelativePath(value: string): boolean {
  if (value.startsWith('/') || value.includes('\\') || value.includes('\0')) return false
  return value.split('/').every(segment => segment !== '' && segment !== '..')
}

function isBareOrigin(value: string): boolean {
  return URL.canParse(value) && new URL(value).origin === value
}

const repoRelativePath = z
  .string()
  .min(1)
  .refine(isRepoRelativePath, 'must be a repo-relative path without ..')
const httpPath = z.string().regex(/^\/(?!\/)\S*$/, 'must be an absolute HTTP path')
const tcpPort = z.int().min(1).max(65535)
/** `uid_t` / `gid_t` range excluding root (`0`) and the `(uid_t)-1` sentinel. */
const nonRootId = z.int().min(1).max(4294967294)

const labUserSchema = z.strictObject({ uid: nonRootId, gid: nonRootId })
export const labBuildEgressSchema = z.enum(['none', 'egress_proxy'])
const readinessSchema = z.strictObject({ path: httpPath })

const managedSpecSchema = z.strictObject({
  schemaVersion: z.literal(LAB_BOOT_SPEC_VERSION),
  mode: z.literal('managed'),
  build: z.strictObject({
    context: repoRelativePath,
    dockerfile: repoRelativePath.default('Dockerfile'),
  }),
  buildEgress: labBuildEgressSchema.default('none'),
  /** Container port the app listens on inside the lab network; never published on the host. */
  appPort: tcpPort,
  ready: readinessSchema,
  user: labUserSchema.optional(),
})

const attachedSpecSchema = z.strictObject({
  schemaVersion: z.literal(LAB_BOOT_SPEC_VERSION),
  mode: z.literal('attached'),
  origin: z.url({ protocol: /^https?$/ }).refine(isBareOrigin, 'must be a bare http(s) origin'),
  ready: readinessSchema,
})

export const labBootSpecSchema = z.discriminatedUnion('mode', [
  managedSpecSchema,
  attachedSpecSchema,
])

export type LabBootSpec = z.output<typeof labBootSpecSchema>
export type LabBootSpecInput = z.input<typeof labBootSpecSchema>
export type LabBootMode = LabBootSpec['mode']
export type LabBuildEgress = z.output<typeof labBuildEgressSchema>
export type LabUser = z.output<typeof labUserSchema>
