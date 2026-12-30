/** The wire between pool-op.mts (the asking host) and pool-op-main.mts (the pool node). No other imports. */
import { createHash } from 'node:crypto'
import { gunzipSync, gzipSync } from 'node:zlib'

/** The one stdout line of an operation's CLI. */
export const POOL_OP_ANSWER = 'KOVO_POOL_OP_ANSWER '

/** What a pool node is told: the input, and the commit whose checkout is the operation's working tree (null: any). */
export interface PoolOpRequest {
  readonly tree: string | null
  readonly input: unknown
}

/** What it answers: the value, and which question it belongs to, in the node's own words. pool-op.mts compares them. */
export interface PoolOpReply {
  /** The module that ran, relative to the node's checkout. */
  readonly script: string
  /** The commit of that checkout: the code that answered. */
  readonly code: string
  /** The commit checked out as the working tree (null: none was asked for). */
  readonly tree: string | null
  /** `questionId` of the packed request it read: its input, with every commit named there. */
  readonly question: string
  readonly value: unknown
}
export const questionId = (packed: string): string =>
  createHash('sha256').update(packed).digest('hex')

export const packJson = (v: unknown): string => gzipSync(JSON.stringify(v)).toString('base64')
export const unpackJson = (b64: string): unknown =>
  JSON.parse(gunzipSync(Buffer.from(b64, 'base64')).toString('utf8'))
