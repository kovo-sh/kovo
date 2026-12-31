/**
 * For a test that runs Kovo as on Linux with the real files of this computer. On Linux it does nothing. Another system gets what
 * Kovo reads there of a computer that systemd runs, with nothing else going on: in /proc the first process and this one, whose
 * command line can be read, and no open socket, so no Docker of the whole computer runs.
 */
import fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'

const { pid } = process
const FILES = {
  [`/proc/${pid}/cmdline`]: `${[process.execPath, ...process.argv.slice(1)].join('\0')}\0`,
  '/proc/net/unix': 'Num RefCount Protocol Flags Type St Inode Path\n',
}
const THERE = ['/run/systemd/system', '/dev/net/tun', ...Object.keys(FILES)]

if (process.platform !== 'linux') {
  const { access, readFile, readdir } = fsp
  Object.assign(fsp, {
    access: async (path, ...rest) => (THERE.includes(path) ? undefined : access(path, ...rest)),
    readFile: async (path, ...rest) => FILES[path] ?? readFile(path, ...rest),
    readdir: async (path, ...rest) =>
      path === '/proc' ? ['1', String(pid)] : readdir(path, ...rest),
  })
  syncBuiltinESMExports()
}
