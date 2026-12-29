/**
 * Read-only SQLite ELF `uprobe` target resolver: which executable mappings of a lab container's processes define
 * `sqlite3_prepare_v2` / `sqlite3_prepare_v3`, and at which FILE offset, so the host `kovo-sensor-bpf` daemon can attach
 * its read-only `ksb_sqlite_prepare` uprobe there (`uprobe_add`). A mapping is judged by its symbol tables, never by its
 * name: a shared `libsqlite3.so`, a `.node` / `.so` addon and a runtime binary with SQLite linked in all count, whether
 * the symbol is exported (`.dynsym`) or local (`.symtab`).
 *
 * A stripped binary, a pure-Go driver, a mapping the host cannot read (`/proc/<pid>/root` needs ptrace-read access) or a
 * non-ELF64-LE file resolves nothing and is reported as `absent`: absence is never read as "no SQL ran".
 *
 * Only headers, section tables, symbol tables and their string tables are read (positional reads; no file is mapped
 * or executed). Paths come from `/proc/<pid>/maps` of the pids in the container's cgroup-v2 `cgroup.procs`.
 */
import { open, readFile, stat, type FileHandle } from 'node:fs/promises'
import { posix } from 'node:path'

/** The SQLite C API entry points whose 2nd argument is the statement text (`zSql`). */
type SqliteUprobeSymbol = 'sqlite3_prepare_v2' | 'sqlite3_prepare_v3'
// @syntactic-regex: wire-grammar SQLite C API entry points (ELF symbol names) — never a semantic classification
const SQLITE_PREPARE_SYMBOLS: readonly SqliteUprobeSymbol[] = [
  'sqlite3_prepare_v2',
  'sqlite3_prepare_v3',
]

export interface SqliteUprobeTarget {
  /** `dev:inode` of the mapped file, as `seen` holds it. */
  readonly fileId: string
  /** Host-visible path of the mapped ELF file (`/proc/<pid>/root/<mapped path>`). */
  readonly hostPath: string
  readonly symbol: SqliteUprobeSymbol
  /** Offset of the symbol's entry within the FILE (what a path + offset uprobe attaches at). */
  readonly fileOffset: bigint
}

export type SqliteUprobeResolution =
  | { readonly kind: 'resolved'; readonly targets: readonly SqliteUprobeTarget[] }
  | {
      readonly kind: 'absent'
      readonly reason: 'sqlite_uprobe_symbol_absent'
      readonly detail: string
    }

const PROC_ROOT = '/proc'
const CGROUP2_ROOT = '/sys/fs/cgroup'
const SHT_SYMTAB = 2
const SHT_DYNSYM = 11
const PT_LOAD = 1
const STT_FUNC = 2
const SHN_UNDEF = 0
const ELF64_EHDR_BYTES = 64
const ELF64_SHDR_BYTES = 64
const ELF64_PHDR_BYTES = 56
const ELF64_SYM_BYTES = 24

/** `skip` judges the file's bytes; `unread` judges nothing (its process may have exited), so a later scan must retry. */
type ElfRead =
  | { readonly kind: 'ok'; readonly targets: SqliteUprobeTarget[] }
  | { readonly kind: 'skip'; readonly why: string }
  | { readonly kind: 'unread'; readonly why: string }

/** One mapped file: its `dev:inode` and its host-visible path through each process that maps it. */
interface MappedFile {
  readonly id: string
  readonly hostPaths: readonly string[]
}

const errCode = (err: unknown): string => (err as NodeJS.ErrnoException).code ?? String(err)

async function readAt(
  fh: FileHandle,
  size: number,
  position: bigint,
  length: bigint,
): Promise<Buffer | null> {
  if (position < 0n || length < 0n || position + length > BigInt(size)) return null
  const buf = Buffer.alloc(Number(length))
  const { bytesRead } = await fh.read(buf, 0, buf.length, Number(position))
  return bytesRead === buf.length ? buf : null
}

/** The file offset of virtual address `vaddr` through the PT_LOAD segment containing it. */
function fileOffsetOf(phdrs: Buffer, count: number, vaddr: bigint): bigint | null {
  for (let i = 0; i < count; i++) {
    const at = i * ELF64_PHDR_BYTES
    if (phdrs.readUInt32LE(at) !== PT_LOAD) continue
    const offset = phdrs.readBigUInt64LE(at + 8)
    const segVaddr = phdrs.readBigUInt64LE(at + 16)
    const filesz = phdrs.readBigUInt64LE(at + 32)
    if (vaddr >= segVaddr && vaddr < segVaddr + filesz) return vaddr - segVaddr + offset
  }
  return null
}

/** Every string table index at which one of the prepare symbols' names starts (a table may share suffixes). */
function symbolNamesIn(strs: Buffer): Map<number, SqliteUprobeSymbol> {
  const names = new Map<number, SqliteUprobeSymbol>()
  for (const symbol of SQLITE_PREPARE_SYMBOLS) {
    const needle = Buffer.from(`${symbol}\0`, 'latin1')
    for (let at = strs.indexOf(needle); at >= 0; at = strs.indexOf(needle, at + 1))
      names.set(at, symbol)
  }
  return names
}

async function elfTargets(fileId: string, hostPath: string): Promise<ElfRead> {
  let fh: FileHandle
  try {
    fh = await open(hostPath, 'r')
  } catch (err) {
    return { kind: 'unread', why: errCode(err) }
  }
  try {
    const size = (await fh.stat()).size
    const ehdr = await readAt(fh, size, 0n, BigInt(ELF64_EHDR_BYTES))
    const isElf64Le =
      ehdr !== null &&
      ehdr.readUInt32BE(0) === 0x7f454c46 &&
      ehdr[4] === 2 &&
      ehdr[5] === 1 &&
      ehdr.readUInt16LE(0x36) === ELF64_PHDR_BYTES &&
      ehdr.readUInt16LE(0x3a) === ELF64_SHDR_BYTES
    if (!isElf64Le) return { kind: 'skip', why: 'not_elf64_le' }
    const phnum = ehdr.readUInt16LE(0x38)
    const shnum = ehdr.readUInt16LE(0x3c)
    const phdrs = await readAt(
      fh,
      size,
      ehdr.readBigUInt64LE(0x20),
      BigInt(phnum * ELF64_PHDR_BYTES),
    )
    const shdrs = await readAt(
      fh,
      size,
      ehdr.readBigUInt64LE(0x28),
      BigInt(shnum * ELF64_SHDR_BYTES),
    )
    if (phdrs === null || shdrs === null) return { kind: 'skip', why: 'elf_tables_out_of_file' }
    const found = new Map<bigint, SqliteUprobeSymbol>()
    for (let s = 0; s < shnum; s++) {
      const sh = s * ELF64_SHDR_BYTES
      const type = shdrs.readUInt32LE(sh + 4)
      const strSh = shdrs.readUInt32LE(sh + 40) * ELF64_SHDR_BYTES
      if ((type !== SHT_SYMTAB && type !== SHT_DYNSYM) || strSh >= shdrs.length) continue
      const section = (at: number): Promise<Buffer | null> =>
        readAt(fh, size, shdrs.readBigUInt64LE(at + 24), shdrs.readBigUInt64LE(at + 32))
      const strs = await section(strSh)
      const names = strs === null ? new Map<number, SqliteUprobeSymbol>() : symbolNamesIn(strs)
      const syms = names.size === 0 ? null : await section(sh)
      if (syms === null) continue
      for (let at = 0; at + ELF64_SYM_BYTES <= syms.length; at += ELF64_SYM_BYTES) {
        const symbol = names.get(syms.readUInt32LE(at))
        if (symbol === undefined) continue
        if ((syms[at + 4]! & 0xf) !== STT_FUNC || syms.readUInt16LE(at + 6) === SHN_UNDEF) continue
        const offset = fileOffsetOf(phdrs, phnum, syms.readBigUInt64LE(at + 8))
        // `.dynsym` and `.symtab` name one entry twice: one uprobe per entry.
        if (offset !== null && !found.has(offset)) found.set(offset, symbol)
      }
    }
    return {
      kind: 'ok',
      targets: [...found].map(([fileOffset, symbol]) => ({
        fileId,
        hostPath,
        symbol,
        fileOffset,
      })),
    }
  } catch (err) {
    return { kind: 'unread', why: errCode(err) }
  } finally {
    await fh.close()
  }
}

/**
 * Targets defined in any of `files`, else `sqlite_uprobe_symbol_absent`. A file is read through the first of its paths
 * that still opens, and joins `seen` only once its bytes were judged.
 */
export async function sqliteUprobeTargetsIn(
  files: readonly MappedFile[],
  seen: Set<string>,
): Promise<SqliteUprobeResolution> {
  const targets: SqliteUprobeTarget[] = []
  const skipped: string[] = []
  for (const { id, hostPaths } of files) {
    for (const hostPath of hostPaths) {
      const read = await elfTargets(id, hostPath)
      if (read.kind === 'ok') targets.push(...read.targets)
      else skipped.push(`${hostPath}: ${read.why}`)
      if (read.kind === 'unread') continue
      seen.add(id)
      break
    }
  }
  if (targets.length > 0) return { kind: 'resolved', targets }
  return {
    kind: 'absent',
    reason: 'sqlite_uprobe_symbol_absent',
    detail:
      `none of ${files.length} mapped executable file(s) defines ${SQLITE_PREPARE_SYMBOLS.join(' / ')}` +
      (skipped.length > 0 ? `; unreadable or not ELF64-LE: ${skipped.join(', ')}` : ''),
  }
}

/** Fields of one `/proc/<pid>/maps` line: `addr perms offset dev inode [path]` (the path may contain spaces). */
function mapsFields(
  line: string,
): { perms: string; dev: string; inode: string; path: string } | null {
  const fields: string[] = []
  let at = 0
  while (fields.length < 5) {
    while (line[at] === ' ') at++
    const end = line.indexOf(' ', at)
    if (end < 0) return null
    fields.push(line.slice(at, end))
    at = end
  }
  while (line[at] === ' ') at++
  return { perms: fields[1]!, dev: fields[3]!, inode: fields[4]!, path: line.slice(at) }
}

const DELETED_SUFFIX = ' (deleted)'

async function readOrNull(path: string): Promise<string | null> {
  try {
    return await readFile(path, 'utf8')
  } catch {
    return null // a process that exited (or a /proc entry the host may not read) maps nothing
  }
}

/** Every file the processes in cgroup-v2 `cgroupPath` map executable and that is not `seen` yet. */
async function mappedExecutables(
  cgroupPath: string,
  seen: ReadonlySet<string>,
): Promise<MappedFile[] | { readonly unreadable: string }> {
  const procs = await readOrNull(posix.join(CGROUP2_ROOT, cgroupPath, 'cgroup.procs'))
  if (procs === null) return { unreadable: `${cgroupPath}/cgroup.procs is unreadable` }
  const files = new Map<string, Set<string>>()
  for (const pid of procs.split('\n').filter(p => p.length > 0)) {
    const maps = await readOrNull(posix.join(PROC_ROOT, pid, 'maps'))
    for (const line of maps?.split('\n') ?? []) {
      const f = mapsFields(line)
      if (f === null || f.perms[2] !== 'x' || f.inode === '0' || !f.path.startsWith('/')) continue
      const id = `${f.dev}:${f.inode}`
      if (f.path.endsWith(DELETED_SUFFIX) || seen.has(id)) continue
      const hostPaths = files.get(id) ?? new Set<string>()
      files.set(id, hostPaths.add(posix.join(PROC_ROOT, pid, 'root', f.path)))
    }
  }
  return [...files].map(([id, hostPaths]) => ({ id, hostPaths: [...hostPaths] }))
}

/**
 * Whether the process `target` was read through has exited since: its path then leads nowhere, whoever else maps the
 * file. A live process always has a root, so a refused attach or a file unlinked under it never reads as an exit.
 */
export async function sqliteUprobeProcessExited(target: SqliteUprobeTarget): Promise<boolean> {
  const [pid] = posix.relative(PROC_ROOT, target.hostPath).split('/')
  try {
    await stat(posix.join(PROC_ROOT, pid!, 'root'))
    return false
  } catch (err) {
    const code = errCode(err)
    return code === 'ENOENT' || code === 'ESRCH'
  }
}

/**
 * Resolve uprobe targets for the processes of one lab container's cgroup-v2 path (`lab-cgroup-resolver.ts`). `seen` holds
 * the `dev:inode` of every file already judged, so a later rescan reads only what was mapped since or could not be read.
 * A caller whose attach came after the process exited takes the file out of `seen` again.
 */
export async function resolveSqliteUprobeTargets(
  cgroupPath: string,
  seen: Set<string>,
): Promise<SqliteUprobeResolution> {
  const mapped = await mappedExecutables(cgroupPath, seen)
  if (!Array.isArray(mapped))
    return { kind: 'absent', reason: 'sqlite_uprobe_symbol_absent', detail: mapped.unreadable }
  return sqliteUprobeTargetsIn(mapped, seen)
}
