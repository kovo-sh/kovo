/** The wire between pool-op.mts (the asking host) and pool-op-main.mts (the pool node). No other imports. */
import { gunzipSync, gzipSync } from 'node:zlib'

/** The one stdout line of an operation's CLI. */
export const POOL_OP_ANSWER = 'KOVO_POOL_OP_ANSWER '

/** What a pool node is told: the input, and the commit whose checkout is the operation's working tree (null: any). */
export interface PoolOpRequest {
  readonly tree: string | null
  readonly input: unknown
}

export const packJson = (v: unknown): string => gzipSync(JSON.stringify(v)).toString('base64')
export const unpackJson = (b64: string): unknown =>
  JSON.parse(gunzipSync(Buffer.from(b64, 'base64')).toString('utf8'))
