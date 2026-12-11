/**
 * A throwaway white-box source checkout holding one signed-URL mint handler, so the prove host can AST-attest
 * `kovo.args.handler` = `{ handlerFile, handlerSymbol }` over the mounted repo (`createSeamScanRuntime({ repoDir })`).
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

export const SIGNED_URL_HANDLER_REF = {
  handlerFile: 'src/routes/uploads.ts',
  handlerSymbol: 'createUploadUrl',
} as const

/** Writes the mint handler (literal `bucket`) and returns `{ repoDir, dispose }`. */
export function createSignedUrlHandlerRepo(bucket: string): {
  readonly repoDir: string
  readonly dispose: () => void
} {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-signed-url-repo-'))
  mkdirSync(join(repoDir, 'src', 'routes'), { recursive: true })
  writeFileSync(
    join(repoDir, SIGNED_URL_HANDLER_REF.handlerFile),
    [
      `const UPLOAD_BUCKET = '${bucket}'`,
      'export async function createUploadUrl(req, storage) {',
      '  return storage.presign({ Bucket: UPLOAD_BUCKET, Key: req.body.filename, method: "PUT" })',
      '}',
      '',
    ].join('\n'),
  )
  return { repoDir, dispose: () => rmSync(repoDir, { recursive: true, force: true }) }
}
