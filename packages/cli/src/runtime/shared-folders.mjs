// What the machine that Kovo's Docker runs in sees of this computer: one answer for Colima's VM (`macos-folders.mjs`) and for the WSL
// distro (`windows-folders.mjs`), both read from the list of their own Linux.

/**
 * @typedef {{ kind: 'none' } | { kind: 'shared', folders: string[], programs: boolean }
 *   | { kind: 'shares_next' } | { kind: 'unknown', reason: string }} SharedFolders
 *   `folders`: where the machine sees them; `programs`: whether what runs in it can start programs of this computer;
 *   `shares_next`: it sees nothing now, and is set to see the drives of Windows again from its next start (`kovo upgrade --back`)
 */

/**
 * The entries of `/proc/mounts` (proc_pid_mounts(5)); a blank in a path is written `\040` there.
 * @param {string} listed @returns {{ source: string, target: string, type: string }[]}
 */
export const mountsIn = listed =>
  listed.split('\n').map(line => line.split(' ')).filter(words => words.length >= 3).map(([source, target, type]) => ({
    source, type,
    target: target.replace(/\\([0-7]{3})/g, (_, octal) => String.fromCharCode(Number.parseInt(octal, 8))),
  }))
