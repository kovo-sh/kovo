import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import { dirname, join } from 'node:path'

/** Publish a complete JSON document with a same-directory rename (`space`: `JSON.stringify` indent, 0 = compact). */
export function atomicWriteJsonSync(filePath: string, value: unknown, space = 2): void {
  const json = JSON.stringify(value, null, space)
  if (json === undefined) throw new TypeError('Checkpoint value must serialize to JSON')
  const tempPath = join(dirname(filePath), `.kovo-arena-${randomUUID()}.tmp`)
  const fd = fs.openSync(tempPath, 'wx')
  try {
    try {
      fs.writeFileSync(fd, `${json}\n`)
    } finally {
      fs.closeSync(fd)
    }
    fs.renameSync(tempPath, filePath)
  } catch (error) {
    fs.rmSync(tempPath, { force: true })
    throw error
  }
}
