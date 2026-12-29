/** A minimal runnable SQLite-defining ELF, for tests that need a real process mapping a library of their own. */
import assert from 'node:assert/strict'

/** `for (;;) read(0, sp, 1)`: the process stays mapped, idle, until it is killed. */
const IDLE_LOOP: Partial<Record<string, { machine: number; code: string }>> = {
  x64: { machine: 62, code: '31c031ff4889e6ba010000000f05ebf0' },
  arm64: { machine: 183, code: 'e80780d2000080d2e1030091220080d2010000d4fbffff17' },
}
const LOAD_VADDR = 0x400000n

/** A static ELF64-LE executable defining `sqlite3_prepare_v2` (its entry point) and `sqlite3_prepare_v3`. */
export function sqliteElf(): Buffer {
  const arch = IDLE_LOOP[process.arch]
  assert.ok(arch !== undefined, `no idle loop for ${process.arch}`)
  const [codeAt, namesAt, symsAt, shdrsAt] = [128, 192, 256, 320]
  const names = Buffer.from('\0sqlite3_prepare_v2\0sqlite3_prepare_v3\0', 'latin1')
  const buf = Buffer.alloc(shdrsAt + 3 * 64)
  Buffer.from('7f454c46020101', 'hex').copy(buf)
  buf.writeUInt16LE(2, 0x10) // ET_EXEC
  buf.writeUInt16LE(arch.machine, 0x12)
  buf.writeUInt32LE(1, 0x14)
  buf.writeBigUInt64LE(LOAD_VADDR + BigInt(codeAt), 0x18)
  buf.writeBigUInt64LE(64n, 0x20)
  buf.writeBigUInt64LE(BigInt(shdrsAt), 0x28)
  buf.writeUInt16LE(64, 0x34)
  buf.writeUInt16LE(56, 0x36)
  buf.writeUInt16LE(1, 0x38)
  buf.writeUInt16LE(64, 0x3a)
  buf.writeUInt16LE(3, 0x3c)
  buf.writeUInt32LE(1, 64) // PT_LOAD, r-x
  buf.writeUInt32LE(5, 64 + 4)
  buf.writeBigUInt64LE(LOAD_VADDR, 64 + 16)
  buf.writeBigUInt64LE(LOAD_VADDR, 64 + 24)
  buf.writeBigUInt64LE(BigInt(buf.length), 64 + 32)
  buf.writeBigUInt64LE(BigInt(buf.length), 64 + 40)
  buf.writeBigUInt64LE(0x10000n, 64 + 48)
  Buffer.from(arch.code, 'hex').copy(buf, codeAt)
  names.copy(buf, namesAt)
  for (const [i, nameAt] of [1, 1 + 'sqlite3_prepare_v2\0'.length].entries()) {
    const at = symsAt + i * 24
    buf.writeUInt32LE(nameAt, at)
    buf[at + 4] = 0x12 // STB_GLOBAL | STT_FUNC
    buf.writeUInt16LE(1, at + 6)
    buf.writeBigUInt64LE(LOAD_VADDR + BigInt(codeAt + i * 32), at + 8)
  }
  const [syms, strs] = [shdrsAt + 64, shdrsAt + 128]
  buf.writeUInt32LE(2, syms + 4) // SHT_SYMTAB
  buf.writeBigUInt64LE(BigInt(symsAt), syms + 24)
  buf.writeBigUInt64LE(48n, syms + 32)
  buf.writeUInt32LE(2, syms + 40)
  buf.writeUInt32LE(3, strs + 4)
  buf.writeBigUInt64LE(BigInt(namesAt), strs + 24)
  buf.writeBigUInt64LE(BigInt(names.length), strs + 32)
  return buf
}
