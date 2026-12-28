// Colima keeps Docker's data (Kovo's database, runs and labs) on a disk of its own, and notes in a small file that the disk
// is formatted. When that file is missing, `colima start` (v0.10.3, `environment/vm/lima/disk.sh`) runs `mkfs.ext4` on the
// disk unless Lima already mounted it. So before a start Kovo looks at the disk itself and puts the lost note back.
import { dirname } from 'node:path'

/** Lima gives the VM a raw disk whose one partition starts at 1 MiB; ext4 has its magic number 1024 + 56 bytes into it. */
const PARTITION_OFFSET = 1024 * 1024
const EXT4_MAGIC_OFFSET = 1024 + 56
const EXT4_MAGIC = 0xef53
const HEAD_BYTES = 4096

/** @param {string} file @returns {Promise<Record<string, unknown>>} Colima's record; empty when it is missing or not whole */
async function readRecord(ctx, file) {
  try {
    return { ...JSON.parse(await ctx.fs.readFile(file, 'utf8')) }
  } catch (error) {
    if (error instanceof SyntaxError || error?.code === 'ENOENT') return {}
    throw error
  }
}

/** @returns {Promise<'none' | 'empty' | 'formatted' | 'unknown'>} what is on the data disk */
async function lookAtDisk(ctx, file) {
  let disk
  try {
    await ctx.fs.access(file)
    disk = await ctx.fs.open(file, 'r')
  } catch (error) {
    return error?.code === 'ENOENT' ? 'none' : 'unknown'
  }
  try {
    const { bytesRead, buffer } = await disk.read(Buffer.alloc(HEAD_BYTES), 0, HEAD_BYTES, PARTITION_OFFSET)
    if (bytesRead < HEAD_BYTES) return 'unknown'
    if (buffer.readUInt16LE(EXT4_MAGIC_OFFSET) === EXT4_MAGIC) return 'formatted'
    return buffer.every(byte => byte === 0) ? 'empty' : 'unknown'
  } finally {
    await disk.close()
  }
}

/**
 * Call before every `colima start`. `ok`: Colima will not format a disk that has data. `unknown`: it might, so do not start.
 * @param {import('./macos-host.mjs').RuntimeCtx} ctx @param {import('./macos-host.mjs').MacPaths} paths
 * @returns {Promise<{ kind: 'ok' } | { kind: 'unknown', reason: string }>}
 */
export async function protectDataDisk(ctx, { dataDisk, colimaRecord }) {
  const found = await lookAtDisk(ctx, dataDisk)
  if (found === 'none' || found === 'empty') return { kind: 'ok' }
  const record = await readRecord(ctx, colimaRecord)
  if (record.disk_formatted === true) return { kind: 'ok' }
  if (found === 'unknown') {
    const reason = `The data disk of Kovo's VM is still at ${dataDisk}, but Kovo cannot tell what is on it, and starting the VM ` +
      'could erase it. Kovo left it as it is and started nothing. To start with a new, empty disk, move the folder ' +
      `${dirname(dataDisk)} somewhere else, then run setup again.`
    return { kind: 'unknown', reason }
  }
  ctx.log(`[runtime/macos] ${colimaRecord} does not say that the data disk is formatted, but it is: noting it again`)
  await ctx.fs.mkdir(dirname(colimaRecord), { recursive: true })
  const tmp = `${colimaRecord}.kovo-new`
  await ctx.fs.writeFile(tmp, JSON.stringify({ disk_runtime: 'docker', ...record, disk_formatted: true }))
  await ctx.fs.rename(tmp, colimaRecord)
  return { kind: 'ok' }
}
