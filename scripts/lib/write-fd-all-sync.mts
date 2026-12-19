import { writeSync } from 'node:fs'

const pause = new Int32Array(new SharedArrayBuffer(4))

/**
 * Write all of `text` to `fd` synchronously. A stdio fd shared with a non-blocking reader (ssh to a pool node, a
 * libuv pipe handle) answers a full pipe with EAGAIN or a short write, which `writeFileSync(fd, …)` turns into a
 * crash: the full-sweep GATE_FILE_PLAN line (~every test file) died that way on every pool run. Wait for the reader
 * and keep writing; any other error still throws.
 */
export function writeFdAllSync(fd: number, text: string): void {
  const buf = Buffer.from(text, 'utf8')
  let off = 0
  while (off < buf.length) {
    try {
      off += writeSync(fd, buf, off, buf.length - off)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EAGAIN') throw err
      Atomics.wait(pause, 0, 0, 5)
    }
  }
}
