/**
 * The immutable files of one run's VM template (`template.ram`, `template.disk`, `vmstate`, all `0600`) and the identity
 * they were sealed under. Every restore checks it: a clone comes from exactly the captured bytes, for the same `S_0`, on
 * the same devices, or from no template at all (cold Docker).
 *
 * The RAM file is sealed by content once and by inode afterwards (`dev`, `ino`, size, `ctime`, which no write leaves
 * alone), because every clone would otherwise read it whole. The small `vmstate` is hashed again for every clone.
 */
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { chmod, open, readFile, stat, statfs, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { z } from 'zod'
import { hashFrozenStateDigest, sha256HexDigest } from '../lab-s0-universe.ts'
import type { FrozenStateDigest } from '../lab-s0-universe.ts'
import type { VmGuestContract } from './vm-guest-engine.ts'
import { errorText, runHostTool } from './vm-guest-engine.ts'

/** Linux `statfs(2)` `f_type` of btrfs (`BTRFS_SUPER_MAGIC`, linux/magic.h). */
const BTRFS_FS_TYPE = 0x9123683e
const MIB = 1024 ** 2

const digest = z.hash('sha256')
const identitySchema = z.strictObject({
  templateId: z.string().min(1),
  /** The `vmgenid` the capture ran under: no clone may wake with it. */
  templateGenId: z.guid(),
  s0Epoch: z.string().min(1),
  /** `hashFrozenStateDigest` of the `S_0` the captured stack was started from. */
  s0StateDigest: sha256HexDigest,
  templateRamSha256: digest,
  templateDiskSha256: digest,
  vmstateSha256: digest,
  topologyDigest: digest,
})
export type TemplateIdentity = Readonly<z.infer<typeof identitySchema>>
const IDENTITY_FIELDS = Object.keys(identitySchema.shape) as (keyof TemplateIdentity)[]

/** The `S_0` a template is captured from and a clone is asked for, as its freeze minted it: never read back from a template. */
export interface TemplateBinding {
  readonly s0Epoch: string
  readonly s0State: FrozenStateDigest
}

/** `bound`, with its `S_0` as an identity names it. */
const identityOf = <T extends TemplateBinding>({ s0State, ...bound }: T) => ({
  ...bound,
  s0StateDigest: hashFrozenStateDigest(s0State),
})

interface TemplateFiles {
  readonly ram: string
  readonly disk: string
  readonly vmstate: string
  readonly identity: string
}

export const templateFiles = (dir: string): TemplateFiles => ({
  ram: join(dir, 'template.ram'),
  disk: join(dir, 'template.disk'),
  vmstate: join(dir, 'vmstate'),
  identity: join(dir, 'identity.json'),
})

export interface VmTemplate {
  readonly dir: string
  readonly identity: TemplateIdentity
  readonly guest: VmGuestContract
  readonly ramBytes: number
  /** The inode seals of the RAM file and the disk. */
  readonly seals: { readonly ram: string; readonly disk: string }
}

/** How the template directory stores its files; a refused btrfs property costs speed, never correctness. */
export type TemplateStorage =
  | { readonly kind: 'as_mounted' }
  | { readonly kind: 'btrfs_uncompressed' }
  | { readonly kind: 'btrfs_compression_unchanged'; readonly detail: string }

/**
 * Where a guest's RAM is while it is captured. The mapping is shared, so on a disk every page the guest dirties is
 * written back and faulted in again, over and over: a capture took minutes there, and seconds in memory.
 */
export const VM_RAM_STAGE = '/dev/shm'

/** Create the empty RAM file of a capture in `dir`; throws unless its file system holds the whole of it now. */
export async function createCaptureRam(dir: string, memoryMiB: number): Promise<string> {
  const { bavail, bsize } = await statfs(dir)
  const bytes = memoryMiB * MIB
  if (bavail * bsize < bytes)
    throw new Error(`${dir} has ${bavail * bsize} bytes left, the guest's RAM needs ${bytes}`)
  const { ram: path } = templateFiles(dir)
  const ram = await open(path, 'wx', 0o600)
  try {
    await ram.truncate(bytes)
  } finally {
    await ram.close()
  }
  return path
}

/** Copy the RAM an exited capture left at `from` into the template, which clones map from the disk. */
export const keepCapturedRam = (
  from: string,
  dir: string,
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<void> =>
  runHostTool(
    ['cp', '--sparse=always', '--', from, templateFiles(dir).ram],
    { PATH: env.PATH },
    signal,
  )

/** Ready `dir` for a template: compression off on btrfs (its files inherit it). */
export async function prepareTemplateDir(
  dir: string,
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<TemplateStorage> {
  let storage: TemplateStorage = { kind: 'as_mounted' }
  if ((await statfs(dir)).type === BTRFS_FS_TYPE) {
    try {
      const argv = ['btrfs', 'property', 'set', dir, 'compression', 'none']
      await runHostTool(argv, { PATH: env.PATH }, signal)
      storage = { kind: 'btrfs_uncompressed' }
    } catch (err) {
      signal.throwIfAborted()
      storage = { kind: 'btrfs_compression_unchanged', detail: errorText(err) }
    }
  }
  return storage
}

export async function sha256OfFile(path: string, signal: AbortSignal): Promise<string> {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(path, { signal })) hash.update(chunk as Buffer)
  return hash.digest('hex')
}

/** What the inode of a sealed file answers until something writes to it, or puts another file in its place. */
export async function inodeSeal(path: string): Promise<string> {
  const { dev, ino, size, ctimeNs } = await stat(path, { bigint: true })
  return [dev, ino, size, ctimeNs].join(':')
}

/** Seal the files a finished capture left in `dir`; its VM must have exited. */
export async function sealTemplate(
  dir: string,
  facts: TemplateBinding &
    Pick<TemplateIdentity, 'templateId' | 'templateGenId' | 'topologyDigest'>,
  guest: VmGuestContract,
  signal: AbortSignal,
): Promise<VmTemplate> {
  const files = templateFiles(dir)
  for (const file of [files.ram, files.disk, files.vmstate]) await chmod(file, 0o600)
  const seals = { ram: await inodeSeal(files.ram), disk: await inodeSeal(files.disk) }
  const [templateRamSha256, templateDiskSha256, vmstateSha256] = await Promise.all(
    [files.ram, files.disk, files.vmstate].map(file => sha256OfFile(file, signal)),
  )
  const identity = identitySchema.parse({
    ...identityOf(facts),
    ...{ templateRamSha256, templateDiskSha256, vmstateSha256 },
  })
  await writeFile(files.identity, JSON.stringify(identity), { mode: 0o600, flag: 'wx' })
  const { size } = await stat(files.ram)
  const template: VmTemplate = { dir, identity, guest, ramBytes: size, seals }
  const changed = await sealBreach(template)
  if (changed !== null) throw new Error(`${changed} changed while the template was sealed`)
  return template
}

async function sealBreach({ dir, seals }: VmTemplate): Promise<keyof TemplateIdentity | null> {
  const files = templateFiles(dir)
  if ((await inodeSeal(files.ram)) !== seals.ram) return 'templateRamSha256'
  return (await inodeSeal(files.disk)) === seals.disk ? null : 'templateDiskSha256'
}

export type TemplateCheck =
  | { readonly kind: 'match'; readonly vmstateSha256: string }
  | { readonly kind: 'mismatch'; readonly field: keyof TemplateIdentity }

/**
 * Whether `template` still is what was sealed, and what this restore is bound to. `topologyDigest` is the running
 * builder's. Rejects when a file is unreadable.
 */
export async function checkTemplate(
  template: VmTemplate,
  want: TemplateBinding & Pick<TemplateIdentity, 'topologyDigest'>,
  signal: AbortSignal,
): Promise<TemplateCheck> {
  const files = templateFiles(template.dir)
  const stored = identitySchema.parse(JSON.parse(await readFile(files.identity, 'utf8')))
  const vmstateSha256 = await sha256OfFile(files.vmstate, signal)
  const expected: TemplateIdentity = { ...template.identity, ...identityOf(want) }
  const actual: TemplateIdentity = { ...stored, vmstateSha256 }
  const field =
    IDENTITY_FIELDS.find(
      name => stored[name] !== expected[name] || actual[name] !== stored[name],
    ) ?? (await sealBreach(template))
  return field === null ? { kind: 'match', vmstateSha256 } : { kind: 'mismatch', field }
}
