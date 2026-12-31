/**
 * The path of a folder this process holds open. A path below it always means that very folder, even after the folder
 * was renamed and a symlink was put in its place. It is valid only while the descriptor stays open.
 */
import { fstatSync } from 'node:fs'
import { unixSocketPathOverflow } from '../core/config/unix-socket-path.ts'

/**
 * Linux: `/proc/self/fd/<fd>`, the descriptor itself. macOS has no `/proc`, and `/dev/fd/<fd>` has no children there;
 * it names a folder by its numbers instead, `/.vol/<device>/<inode>`. A file system gives an inode number to another
 * file only after the inode is freed, and an inode is freed only when its last name AND its last open descriptor are
 * gone (a volume with an open descriptor is not unmounted either). So while `fd` is open the number means this folder
 * or, once the folder is deleted, nothing; the caller must not close `fd` before its last use of the path.
 */
export function pinnedDirPath(fd: number, platform: NodeJS.Platform = process.platform): string {
  switch (platform) {
    case 'linux':
      return `/proc/self/fd/${fd}`
    case 'darwin': {
      // bigint: an inode number can be larger than a double holds exactly.
      const { dev, ino } = fstatSync(fd, { bigint: true })
      return `/.vol/${dev}/${ino}`
    }
    default:
      throw new Error(
        `unsupported_system_${platform}: the path of an open folder is known on linux and darwin`,
      )
  }
}

/** The path of socket `name` in the open folder `dirFd`; one the system would refuse or cut short throws. */
export function pinnedSocketPath(dirFd: number, name: string): string {
  const path = `${pinnedDirPath(dirFd)}/${name}`
  const over = unixSocketPathOverflow(path)
  if (over)
    throw new Error(`socket path ${path} has ${over.bytes} bytes, the limit is ${over.maxBytes}`)
  return path
}
