/**
 * Closed `.kovo/lab-boot.json` contract (c58 M5) and its resolved `LabBootLock`.
 *
 * Two modes, discriminated on `mode`:
 * - `managed`: kovo builds the repo's own image and boots it on the isolated lab network. The schema has NO field
 *   that could widen the sandbox: no privileged/capability flags, host binds, host ports, socket mounts, devices,
 *   networks, env or secrets (every object is `.strict()`, so such keys are rejected, never ignored). The only
 *   knobs are the build context, the in-network app port, an optional non-root `user`, and `buildEgress`, which
 *   defaults to `'none'` and can only be widened to the audited `'egress_proxy'`.
 * - `attached`: kovo targets an already-running origin it does not manage.
 *
 * The lock pins what a boot actually resolved (spec digest, image digest, effective non-root user), so a run can be
 * replayed against the same lab and a spec edit is detected.
 */
import { z } from 'zod'

export const LAB_BOOT_SPEC_PATH = '.kovo/lab-boot.json'
export const LAB_BOOT_SPEC_VERSION = 'kovo.lab-boot/v1'
export const LAB_BOOT_LOCK_VERSION = 'kovo.lab-boot-lock/v1'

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
const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/, 'must be a lowercase sha256 hex digest')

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

const managedLockSchema = z.strictObject({
  schemaVersion: z.literal(LAB_BOOT_LOCK_VERSION),
  mode: z.literal('managed'),
  specSha256: sha256Hex,
  imageDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/, 'must be a sha256 image digest'),
  buildEgress: labBuildEgressSchema,
  appPort: tcpPort,
  /** Effective runtime user (spec `user`, else the image's own non-root `USER`); a root lab is unrepresentable. */
  user: labUserSchema,
})

const attachedLockSchema = z.strictObject({
  schemaVersion: z.literal(LAB_BOOT_LOCK_VERSION),
  mode: z.literal('attached'),
  specSha256: sha256Hex,
  origin: attachedSpecSchema.shape.origin,
})

export const labBootLockSchema = z.discriminatedUnion('mode', [
  managedLockSchema,
  attachedLockSchema,
])

export type LabBootSpec = z.output<typeof labBootSpecSchema>
export type LabBootSpecInput = z.input<typeof labBootSpecSchema>
export type LabBootLock = z.output<typeof labBootLockSchema>
export type LabBootMode = LabBootSpec['mode']
export type LabBuildEgress = z.output<typeof labBuildEgressSchema>
export type LabUser = z.output<typeof labUserSchema>
