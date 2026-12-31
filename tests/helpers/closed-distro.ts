// What the WSL distro of Kovo answers when the CLI looks at what it sees of Windows (`runtime/windows-folders.mjs`): nothing.
const LOOK = '/proc/mounts'

/** Whether a `wsl` command is that look. */
export const looksAtDrives = (args: readonly string[]): boolean =>
  String(args.at(-1)).includes(LOOK)

export const NO_DRIVES = Object.freeze({
  ...{ code: 0, stderr: '' },
  stdout: '/dev/sdc / ext4 rw 0 0\nKOVO_INTEROP=\nKOVO_CLOSED=1\n',
})
