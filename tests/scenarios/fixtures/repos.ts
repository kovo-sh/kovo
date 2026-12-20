/**
 * Finding-Ledger repository fixtures (file maps materialized into fresh temp dirs per scenario run).
 *
 * Kept as in-memory maps (not committed source trees) so fixture `.ts` / `.py` / `.rb` files are never picked up by
 * `tsc`, linters, or the unwired-export scan. Benign config code only — no probe strings.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

export type FileMap = Readonly<Record<string, string>>

/** Materialize `files` under `<tmp>/repo` (plus optional siblings of `repo/` under `<tmp>`), run `fn`, always clean up. */
export async function withTempRepo<T>(files: FileMap, fn: (repoRoot: string, scratchRoot: string) => Promise<T> | T, outside: FileMap = {}): Promise<T> {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-ledger-'))
  const repoRoot = join(scratch, 'repo')
  try {
    for (const [rel, text] of Object.entries(files)) { mkdirSync(dirname(join(repoRoot, rel)), { recursive: true }); writeFileSync(join(repoRoot, rel), text) }
    for (const [rel, text] of Object.entries(outside)) { mkdirSync(dirname(join(scratch, rel)), { recursive: true }); writeFileSync(join(scratch, rel), text) }
    return await fn(repoRoot, scratch)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

const pkg = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`
const lines = (...l: string[]): string => `${l.join('\n')}\n`

// ---- 2. monorepo `../packages/*` closure ----------------------------------------------------------------------

export const MONOREPO: FileMap = {
  'package.json': pkg({ name: 'acme', private: true, workspaces: ['apps/*', 'packages/*'] }),
  'apps/web/package.json': pkg({ name: '@acme/web', dependencies: { next: '15.0.0', '@acme/trpc': 'workspace:*' } }),
  'apps/web/src/server.ts': lines("import { appRouter } from '../../../packages/trpc/src/root'", 'export const handler = appRouter'),
  'apps/admin/package.json': pkg({ name: '@acme/admin', dependencies: { express: '4.0.0' } }),
  'apps/admin/src/admin.ts': lines("import express from 'express'", 'export const admin = express()'),
  'packages/trpc/package.json': pkg({ name: '@acme/trpc', dependencies: { '@trpc/server': '11.0.0' } }),
  'packages/trpc/src/root.ts': lines("import { initTRPC } from '@trpc/server'", 'const t = initTRPC.create()', 'export const appRouter = t.router({})'),
  '.env': lines('LEDGER_PLACEHOLDER=not-a-real-value'),
}
/** File placed beside (outside) the materialized repo root: must never be readable through the jail. */
export const MONOREPO_OUTSIDE: FileMap = { 'outside-ledger-note.txt': lines('outside the repository root') }
