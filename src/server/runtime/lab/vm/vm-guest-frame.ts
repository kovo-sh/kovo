/**
 * Frames of the guest control protocol (`layer: runtime`): a big-endian `u32` length, then that many bytes. A length is
 * checked before anything is read for it, and a peer that sends nothing for `idleTimeoutMs` ends the connection.
 */
import type { Socket } from 'node:net'

const LENGTH_BYTES = 4

export function encodeVmGuestFrame(...parts: readonly Buffer[]): Buffer {
  const length = Buffer.alloc(LENGTH_BYTES)
  length.writeUInt32BE(parts.reduce((bytes, part) => bytes + part.length, 0))
  return Buffer.concat([length, ...parts])
}

/** Reads the frames of `socket` one by one and hands the untouched rest back. */
export class VmGuestFrameReader {
  readonly #socket: Socket
  readonly #maxFrameBytes: number
  #chunks: Buffer[] = []
  #held = 0

  constructor(
    socket: Socket,
    limits: { readonly maxFrameBytes: number; readonly idleTimeoutMs: number },
  ) {
    this.#socket = socket
    this.#maxFrameBytes = limits.maxFrameBytes
    const { idleTimeoutMs } = limits
    socket.setTimeout(idleTimeoutMs, () =>
      socket.destroy(new Error(`vm guest agent: nothing arrived for ${idleTimeoutMs} ms`)),
    )
  }

  async next(): Promise<Buffer> {
    const size = (await this.#take(LENGTH_BYTES)).readUInt32BE()
    if (size > this.#maxFrameBytes)
      throw new Error(`vm guest agent: a frame of ${size} bytes, over ${this.#maxFrameBytes}`)
    return this.#take(size)
  }

  /** What arrived after the last frame. The socket is the caller's from here on, and may stay silent. */
  release(): Buffer {
    this.#socket.setTimeout(0)
    return Buffer.concat(this.#chunks)
  }

  async #take(size: number): Promise<Buffer> {
    while (this.#held < size) {
      const chunk = await this.#chunk()
      this.#chunks.push(chunk)
      this.#held += chunk.length
    }
    const all = Buffer.concat(this.#chunks)
    this.#chunks = [all.subarray(size)]
    this.#held -= size
    return all.subarray(0, size)
  }

  #chunk(): Promise<Buffer> {
    const socket = this.#socket
    return new Promise((resolve, reject) => {
      const settle = (act: () => void): void => {
        socket.pause()
        socket.off('data', onData).off('error', onError).off('end', onClose).off('close', onClose)
        act()
      }
      const onData = (chunk: Buffer): void => settle(() => resolve(chunk))
      const onError = (err: Error): void => settle(() => reject(err))
      const onClose = (): void =>
        settle(() => reject(new Error('vm guest agent: connection closed before its reply')))
      if (socket.destroyed || socket.readableEnded) return onClose()
      socket.on('data', onData).on('error', onError).on('end', onClose).on('close', onClose)
      socket.resume()
    })
  }
}
