/**
 * What one user may open of a volume (`layer: runtime`): the program a root reader runs to stream that part alone
 * (`userSliceReaderArgv` in `lab-volume-tar-stream.ts`), for a guest copy that no other user mounts.
 *
 *   - The kernel's own rule for a process without capabilities or supplementary groups decides: the owner's bits if the
 *     uid is the entry's, else the group's if the gid is, else the others'. A directory is entered with `x` alone, as an
 *     open by path is; one that is not entered is there, and empty. A file needs `r`. A symlink is kept as it is.
 *   - What is left out is named on the error output, one line each.
 *   - A subpath is where its mount starts: the engine asks no permission of the directories above it. Where another mount
 *     of the same user is stopped at one of those, one copy would let it through: the read fails, as it does for a subpath
 *     that leads through a symlink, or that the volume does not hold.
 */

/** The argument of {@link SLICE_READER_JS}. */
export interface SlicePlan {
  /** Where the stream's names start: the parent of the mounted volume. */
  readonly dir: string
  /** The volume's own name in `dir`. */
  readonly entry: string
  readonly uid: number
  readonly gid: number
  /** Where the mounts start in the volume (the empty string: at its root). */
  readonly roots: readonly string[]
}

/** The plan for a numeric `uid:gid`; any other `user` throws. */
export function slicePlanOf(input: {
  readonly dir: string
  readonly entry: string
  readonly user: string
  readonly roots: ReadonlySet<string | null>
}): SlicePlan {
  const { dir, entry, user } = input
  const [uid = Number.NaN, gid = Number.NaN, ...rest] = user.split(':').map(Number)
  if (!Number.isInteger(uid) || !Number.isInteger(gid) || rest.length > 0)
    throw new Error(`a volume slice is read for a numeric uid:gid, not ${user}`)
  return { dir, entry, uid, gid, roots: [...input.roots].map(root => root ?? '') }
}

/** Names travel as `latin1`, one character a byte: a file name need not be UTF-8. */
export const SLICE_READER_JS = `
const { lstatSync, readdirSync } = require('node:fs')
const { spawn } = require('node:child_process')
const { dir, entry, uid, gid, roots } = JSON.parse(process.argv[1])
const at = name => Buffer.concat([Buffer.from(dir + '/'), Buffer.from(name, 'latin1')])
const show = name => JSON.stringify(Buffer.from(name, 'latin1').toString())
const may = (stat, bit) =>
  ((stat.uid === uid ? stat.mode >> 6 : stat.gid === gid ? stat.mode >> 3 : stat.mode) & bit) !== 0
const kept = new Set()
const closed = new Set()
const leaveOut = (name, why) => console.error('left out ' + show(name) + ': ' + why)
const starts = roots.map(root => {
  const parts = root.split('/').filter(part => part !== '' && part !== '.')
  if (parts.includes('..')) throw new Error('subpath ' + root + ' leaves its volume')
  const above = [entry]
  for (const part of parts) above.push(above.at(-1) + '/' + Buffer.from(part).toString('latin1'))
  for (const name of above)
    if (lstatSync(at(name)).isSymbolicLink()) throw new Error('subpath through the symlink ' + show(name))
  return { name: above.pop(), above }
})
// Depth first, each directory whole before the next: an unpacking tar closes one for good as it leaves it.
for (const pending of starts.map(({ name }) => [name]).sort(([a], [b]) => a.length - b.length))
  while (pending.length > 0) {
    const name = pending.pop()
    if (kept.has(name)) continue
    const stat = lstatSync(at(name))
    if (stat.isDirectory()) {
      kept.add(name)
      if (may(stat, 1))
        for (const child of readdirSync(at(name), { encoding: 'latin1' })) pending.push(name + '/' + child)
      else {
        closed.add(name)
        leaveOut(name + '/', 'not entered')
      }
    } else if (stat.isSymbolicLink() || (stat.isFile() && may(stat, 4))) kept.add(name)
    else leaveOut(name, stat.isFile() ? 'not readable' : 'no regular file')
  }
for (const { name, above } of starts)
  for (const over of above)
    if (closed.has(over)) throw new Error('a mount at ' + show(name) + ' opens what one above it may not')
const tar = spawn(
  'tar',
  ['-C', dir, '--no-recursion', '--null', '-T', '-', '-cf', '-'],
  { stdio: ['pipe', 'inherit', 'inherit'] },
)
tar.once('error', err => { throw err })
tar.once('close', code => { process.exitCode = code ?? 1 })
tar.stdin.end(Buffer.from([...kept].map(name => name + '\\0').join(''), 'latin1'))
`
