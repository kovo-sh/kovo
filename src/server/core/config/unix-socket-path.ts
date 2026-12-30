/**
 * The longest AF_UNIX socket path the operating system of THIS process accepts. Only for paths this host binds or
 * connects to; a path used inside a Linux container has the Linux limit whatever the host is.
 */

// kovo-cap: physical: `sockaddr_un.sun_path` minus its trailing NUL (108 bytes on Linux, 104 on macOS).
const LINUX_SUN_PATH_MAX_BYTES = 107
// kovo-cap: physical: `sockaddr_un.sun_path` minus its trailing NUL (108 bytes on Linux, 104 on macOS).
const MACOS_SUN_PATH_MAX_BYTES = 103

/** `null` when `path` fits `sun_path` on `platform`, else its size and the limit it breaks (both in bytes). */
export function unixSocketPathOverflow(
  path: string,
  platform: NodeJS.Platform = process.platform,
): { readonly bytes: number; readonly maxBytes: number } | null {
  const bytes = Buffer.byteLength(path)
  const maxBytes = platform === 'darwin' ? MACOS_SUN_PATH_MAX_BYTES : LINUX_SUN_PATH_MAX_BYTES
  return bytes > maxBytes ? { bytes, maxBytes } : null
}
