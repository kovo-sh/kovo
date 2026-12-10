/**
 * Programmatic Tool Calling (PTC) container contract: the `/kovo-ptc` mount point, the exec
 * request/result schemas, and the bundled client SDK source that
 * `worker-backend.ts` stages into the `--network none` worker container. The host dir backing the mount is allocated
 * and permission-normalized by `allocatePtcHostDir` (`../sandbox/mount-manifest.ts`).
 *
 * The host-side Exploiter RPC server was retired with the v5–v8 Exploiter loop
 * (KILL-DEAD-ENGINE Tier A).
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { z } from 'zod'
import { resolveAppAsset } from '../app-paths.ts'

export const PTC_CONTAINER_DIR = '/kovo-ptc'

export const ptcExecRequestSchema = z.object({
  code: z.string().min(1).max(256 * 1024),
  timeoutMs: z.number().int().min(1_000).max(120_000).optional(),
  maxOutputBytes: z.number().int().min(1_024).max(256 * 1024).optional(),
})

export const ptcExecResultSchema = z.object({
  ok: z.boolean(),
  result: z.unknown(),
  stdout: z.string().max(256 * 1024),
  stderr: z.string().max(256 * 1024),
  exitCode: z.number().int(),
  durationMs: z.number().int().min(0),
  timedOut: z.boolean().optional(),
  error: z.string().optional(),
})

export type PtcExecRequest = z.input<typeof ptcExecRequestSchema>
export type PtcExecResult = z.output<typeof ptcExecResultSchema>

/** Read `worker/ptc_client.ts` from disk so SDK updates require no container image rebuild. */
export function readPtcClientSource(clientPath?: string): string {
  const resolved = clientPath
    ?? process.env.KOVO_PTC_CLIENT_PATH
    ?? resolveAppAsset('worker/ptc_client.ts', import.meta.url)
  if (!existsSync(resolved)) throw new Error('PTC client SDK file is unavailable on this host.')
  if (statSync(resolved).size > 256 * 1024) throw new Error('PTC client SDK file exceeds 256 KiB limit.')
  return readFileSync(resolved, 'utf8')
}
