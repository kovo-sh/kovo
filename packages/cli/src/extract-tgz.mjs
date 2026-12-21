// Unpack a .tar.gz for the CLI: the system `tar` when one is on PATH (macOS, Windows 10+ and most Linux ship it),
// else a built-in reader, so a minimal Linux without tar (e.g. Fedora minimal) still installs. The built-in reader
// streams node:zlib gunzip output through a ustar / pax / GNU long-name parser and writes regular files, directories
// and symlinks strictly inside `dest`: it refuses absolute paths, `..`, links that leave `dest`, entries reached
// through a symlink, devices, FIFOs and any entry type it does not know. Exec bits are kept (group/other write and
// setuid/setgid/sticky are dropped).
import { accessSync, constants, createReadStream, statSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { basename, delimiter, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { pipeline } from 'node:stream/promises'
import { createGunzip } from 'node:zlib'

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} TarExecResult
 * @typedef {(cmd: string, args: string[], opts: { timeoutMs?: number }) => Promise<TarExecResult>} TarExec
 * @typedef {{ exec: TarExec, env: Record<string, string | undefined> }} ExtractHost
 *   `exec` runs the system tar; `env.PATH` is where it is looked up.
 * @typedef {{ stripComponents?: number, only?: string[], timeoutMs?: number }} ExtractOptions
 *   `only`: archive member paths (before stripping) to extract, like tar's trailing member operands; each one must
 *   exist. `timeoutMs` bounds the system tar only.
 * @typedef {{ kind: 'extracted', via: 'tar' | 'builtin' }
 *   | { kind: 'failed', via: 'tar' | 'builtin', reason: string }} ExtractResult
 */

const BLOCK = 512
const WIN = process.platform === 'win32'

/**
 * Extract `file` (gzip-compressed tar) into the existing directory `dest`.
 * @param {ExtractHost} host @param {string} file @param {string} dest @param {ExtractOptions} [options]
 * @returns {Promise<ExtractResult>}
 */
export async function extractTarGz(host, file, dest, { stripComponents = 0, only = [], timeoutMs } = {}) {
  if (tarOnPath(host.env)) {
    const args = ['-xzf', file, '-C', dest]
    if (stripComponents > 0) args.push(`--strip-components=${stripComponents}`)
    args.push(...only)
    const res = await host.exec('tar', args, { timeoutMs })
    if (res.code === 0) return { kind: 'extracted', via: 'tar' }
    const detail = String(res.stderr).trim().split('\n').at(-1) || `tar exit ${res.code}`
    return { kind: 'failed', via: 'tar', reason: detail }
  }
  try {
    await extractBuiltin(file, dest, stripComponents, only)
    return { kind: 'extracted', via: 'builtin' }
  } catch (error) {
    return { kind: 'failed', via: 'builtin', reason: error instanceof Error ? error.message : String(error) }
  }
}

/**
 * Extract `file` (an uncompressed tar, e.g. `docker save` output) into the existing directory `dest` with the built-in
 * reader only (same refusals as above), so no host tool is needed.
 * @param {string} file @param {string} dest @returns {Promise<void>}
 */
export async function extractPlainTar(file, dest) {
  await extractBuiltin(file, dest, 0, [], false)
}

/** POSIX `command -v tar` over `env.PATH` (Windows: `Path` + PATHEXT), without spawning anything. */
function tarOnPath(env) {
  const key = WIN ? Object.keys(env).find(k => k.toUpperCase() === 'PATH') : 'PATH'
  const dirs = ((key && env[key]) || '').split(delimiter).filter(Boolean)
  const exts = WIN ? (env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean) : ['']
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = join(dir, `tar${ext.toLowerCase()}`)
      try {
        if (!statSync(candidate).isFile()) continue
        if (!WIN) accessSync(candidate, constants.X_OK)
        return true
      } catch (error) {
        if (!['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'].includes(/** @type {any} */ (error)?.code)) throw error
      }
    }
  }
  return false
}

/** @param {string} file @param {string} dest @param {number} strip @param {string[]} only @param {boolean} [gzip] */
async function extractBuiltin(file, dest, strip, only, gzip = true) {
  const root = resolve(dest)
  const archive = basename(file)
  const refuse = (/** @type {string} */ name, /** @type {string} */ why) =>
    new Error(`refusing ${archive}: member ${JSON.stringify(name)} ${why}`)
  const wanted = only.map(path => memberParts(path, refuse).join('/'))
  const matched = new Set()
  const parse = async source => {
    const reader = byteReader(source)
    /** @type {{ path?: string, linkpath?: string, size?: number }} */
    let next = {}
    for (;;) {
      const block = await reader.read(BLOCK)
      if (block.length === 0) break
      if (block.length < BLOCK) throw new Error(`${archive} is truncated (partial tar header)`)
      const header = parseHeader(block, archive)
      if (header === null) break
      if (header.type === 'x' || header.type === 'g' || header.type === 'L' || header.type === 'K') {
        const data = await reader.read(header.size)
        if (data.length < header.size) throw new Error(`${archive} is truncated (inside a ${header.type} header)`)
        await reader.skip(padding(header.size))
        if (header.type === 'x') next = { ...next, ...paxRecords(data, archive) }
        if (header.type === 'L') next.path = cString(data)
        if (header.type === 'K') next.linkpath = cString(data)
        continue
      }
      const name = next.path ?? header.name
      const linkname = next.linkpath ?? header.linkname
      const size = next.size ?? header.size
      next = {}
      const parts = memberParts(name, refuse)
      const key = parts.join('/')
      const hit = wanted.length === 0 ? '' : wanted.find(w => key === w || key.startsWith(`${w}/`))
      if (hit !== undefined && hit !== '') matched.add(hit)
      const out = parts.slice(strip)
      const kind = entryKind(header.type)
      if (kind === 'special') throw refuse(name, 'is a device, FIFO or other special file')
      if (kind === 'unknown') throw refuse(name, `has an unsupported tar entry type ${JSON.stringify(header.type)}`)
      if (kind === 'hardlink' || kind === 'symlink') memberParts(linkname, refuse, kind === 'symlink')
      if (hit === undefined || out.length === 0) {
        await reader.skip(size + padding(size))
        continue
      }
      const target = join(root, ...out)
      await assertNoSymlinkAncestors(root, out, name, refuse)
      await fsp.mkdir(dirname(target), { recursive: true })
      if (kind === 'dir') {
        await fsp.mkdir(target, { recursive: true })
        await reader.skip(size + padding(size))
        continue
      }
      await clearTarget(target, name, refuse)
      if (kind === 'file') {
        await writeFile(reader, target, size, header.mode & 0o755, archive)
        await reader.skip(padding(size))
        continue
      }
      await reader.skip(size + padding(size))
      if (kind === 'symlink') {
        if (!inside(root, resolve(dirname(target), linkname))) throw refuse(name, 'is a symlink pointing outside the target')
        await fsp.symlink(linkname, target)
        continue
      }
      const linkOut = memberParts(linkname, refuse).slice(strip)
      if (linkOut.length === 0) throw refuse(name, 'is a hard link outside the target')
      await assertNoSymlinkAncestors(root, linkOut, name, refuse)
      const linkTarget = join(root, ...linkOut)
      const stat = await fsp.lstat(linkTarget).catch(error => {
        if (error?.code === 'ENOENT') return null
        throw error
      })
      if (stat === null || !stat.isFile()) throw refuse(name, 'is a hard link to a missing or non-file member')
      await fsp.link(linkTarget, target)
    }
    await reader.drain()
  }
  await (gzip ? pipeline(createReadStream(file), createGunzip(), parse) : pipeline(createReadStream(file), parse))
  const missing = wanted.filter(w => !matched.has(w))
  if (missing.length > 0) throw new Error(`${archive} has no ${missing.join(', ')}`)
}

/**
 * A member path's segments, refusing absolute paths and `..` (`.` and empty segments are dropped, like tar does).
 * Windows also refuses drive letters and backslashes, which Node's path functions would treat as separators.
 * @param {string} name @param {(name: string, why: string) => Error} refuse @param {boolean} [relativeOk]
 *   symlink targets may climb with `..` (their resolved target is checked separately)
 */
function memberParts(name, refuse, relativeOk = false) {
  if (name.startsWith('/') || (WIN && (/^[A-Za-z]:/.test(name) || name.includes('\\')))) {
    throw refuse(name, 'has an absolute path')
  }
  const parts = name.split('/').filter(p => p !== '' && p !== '.')
  if (!relativeOk && parts.includes('..')) throw refuse(name, "contains '..'")
  return parts
}

/** @param {string} type @returns {'file' | 'dir' | 'symlink' | 'hardlink' | 'special' | 'unknown'} */
function entryKind(type) {
  switch (type) {
    case '0':
    case '7':
      return 'file'
    case '5':
      return 'dir'
    case '2':
      return 'symlink'
    case '1':
      return 'hardlink'
    case '3':
    case '4':
    case '6':
      return 'special'
    default:
      return 'unknown'
  }
}

/** @param {string} root @param {string} path */
function inside(root, path) {
  const rel = relative(root, path)
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
}

/** Refuse writing through a symlink below `root` (a lexical check is only sound when no ancestor is a link). */
async function assertNoSymlinkAncestors(root, out, name, refuse) {
  for (let i = 1; i < out.length; i++) {
    const stat = await fsp.lstat(join(root, ...out.slice(0, i))).catch(error => {
      if (error?.code === 'ENOENT') return null
      throw error
    })
    if (stat === null) return
    if (stat.isSymbolicLink()) throw refuse(name, 'sits under a symlink')
  }
}

/** Replace an earlier file or link at `target` (never follow it); a directory there is a conflict. */
async function clearTarget(target, name, refuse) {
  const stat = await fsp.lstat(target).catch(error => {
    if (error?.code === 'ENOENT') return null
    throw error
  })
  if (stat === null) return
  if (stat.isDirectory()) throw refuse(name, 'would replace a directory')
  await fsp.unlink(target)
}

/** Stream `size` bytes into a new file (`wx`: never through an existing link), then set its mode. */
async function writeFile(reader, target, size, mode, archive) {
  const handle = await fsp.open(target, 'wx', 0o600)
  try {
    for (let left = size; left > 0; ) {
      const chunk = await reader.chunk(left)
      if (chunk.length === 0) throw new Error(`${archive} is truncated (inside ${basename(target)})`)
      await handle.write(chunk)
      left -= chunk.length
    }
  } finally {
    await handle.close()
  }
  await fsp.chmod(target, mode)
}

/**
 * One 512-byte header, or null for the end-of-archive zero block.
 * @param {Buffer} block @param {string} archive
 */
function parseHeader(block, archive) {
  if (block.every(b => b === 0)) return null
  const stored = octal(block, 148, 8, archive)
  let unsigned = 0
  let signed = 0
  for (let i = 0; i < BLOCK; i++) {
    const byte = i >= 148 && i < 156 ? 0x20 : block[i]
    unsigned += byte
    signed += byte > 127 ? byte - 256 : byte
  }
  if (stored !== unsigned && stored !== signed) throw new Error(`${archive} has a corrupt tar header (bad checksum)`)
  const name = cString(block.subarray(0, 100))
  const ustar = block.toString('latin1', 257, 263) === 'ustar\0'
  const prefix = ustar ? cString(block.subarray(345, 500)) : ''
  return {
    name: prefix ? `${prefix}/${name}` : name,
    mode: octal(block, 100, 8, archive),
    size: numeric(block, 124, 12, archive),
    type: block[156] === 0 ? '0' : String.fromCharCode(block[156]),
    linkname: cString(block.subarray(157, 257)),
  }
}

/** @param {Buffer} buf */
function cString(buf) {
  const end = buf.indexOf(0)
  return buf.toString('utf8', 0, end === -1 ? buf.length : end)
}

/** @param {Buffer} block @param {number} at @param {number} len @param {string} archive */
function octal(block, at, len, archive) {
  const text = block.toString('latin1', at, at + len).replace(/[\0 ]+$/, '').trim()
  if (text === '') return 0
  if (!/^[0-7]+$/.test(text)) throw new Error(`${archive} has a corrupt tar header (bad number ${JSON.stringify(text)})`)
  return Number.parseInt(text, 8)
}

/** Octal, or GNU base-256 (high bit set) for sizes past 8 GiB. */
function numeric(block, at, len, archive) {
  if ((block[at] & 0x80) === 0) return octal(block, at, len, archive)
  let value = block[at] & 0x7f
  for (let i = at + 1; i < at + len; i++) value = value * 256 + block[i]
  if (!Number.isSafeInteger(value)) throw new Error(`${archive} has a tar entry too large to read`)
  return value
}

/** pax extended header records `<len> <key>=<value>\n`: path, linkpath and size override the next header. */
function paxRecords(data, archive) {
  /** @type {{ path?: string, linkpath?: string, size?: number }} */
  const out = {}
  let at = 0
  while (at < data.length) {
    const space = data.indexOf(0x20, at)
    const len = Number.parseInt(data.toString('latin1', at, space), 10)
    if (space === -1 || !Number.isInteger(len) || len <= 0 || at + len > data.length) {
      throw new Error(`${archive} has a corrupt pax header`)
    }
    const record = data.toString('utf8', space + 1, at + len - 1)
    const eq = record.indexOf('=')
    const key = record.slice(0, eq)
    const value = record.slice(eq + 1)
    if (key === 'path') out.path = value
    if (key === 'linkpath') out.linkpath = value
    if (key === 'size') {
      if (!/^\d+$/.test(value)) throw new Error(`${archive} has a corrupt pax size`)
      out.size = Number(value)
    }
    at += len
  }
  return out
}

const padding = (/** @type {number} */ size) => (BLOCK - (size % BLOCK)) % BLOCK

/** Pull-based reads over an async chunk stream. @param {AsyncIterable<Buffer>} source */
function byteReader(source) {
  const it = source[Symbol.asyncIterator]()
  let buf = Buffer.alloc(0)
  let done = false
  const fill = async () => {
    if (done) return false
    const step = await it.next()
    if (step.done) {
      done = true
      return false
    }
    buf = buf.length === 0 ? step.value : Buffer.concat([buf, step.value])
    return true
  }
  return {
    /** Exactly `n` bytes, or fewer at end of stream. @param {number} n */
    async read(n) {
      while (buf.length < n && (await fill()));
      const out = buf.subarray(0, n)
      buf = buf.subarray(out.length)
      return out
    },
    /** Up to `max` bytes (whatever is buffered, else the next chunk); empty at end of stream. @param {number} max */
    async chunk(max) {
      if (buf.length === 0) await fill()
      const out = buf.subarray(0, max)
      buf = buf.subarray(out.length)
      return out
    },
    /** @param {number} n */
    async skip(n) {
      for (let left = n; left > 0; ) {
        const got = await this.chunk(left)
        if (got.length === 0) throw new Error('archive is truncated')
        left -= got.length
      }
    },
    async drain() {
      buf = Buffer.alloc(0)
      while (await fill()) buf = Buffer.alloc(0)
    },
  }
}
