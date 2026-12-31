/**
 * Whether the system still holds a process with this pid, on Linux and macOS alike: signal 0 sends nothing, it only
 * asks. ESRCH is a pid nobody holds; EPERM is a live process of another user. A finished child that its parent has
 * not collected yet still counts, as it does for a look at its Linux process folder.
 *
 * Throws on anything but a positive whole number: signal 0 to pid 0 or a negative pid asks about a process group.
 */
export function processAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error(`not a pid: ${pid}`)
  try {
    process.kill(pid, 0)
    return true
  } catch (e) {
    const { code } = e as NodeJS.ErrnoException
    if (code === 'ESRCH') return false
    if (code === 'EPERM') return true
    throw e
  }
}
