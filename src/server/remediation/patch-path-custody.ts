/**
 * Which repo files the patch workflow must not read, search, patch or stage. Every secret name comes from the canonical
 * classifier (`core/fs/secret-workspace-path.ts`); this module lists no secret of its own. It only re-admits two kinds
 * of first-party text a patch must be able to edit and discovery has no use for: templates, queries, schemas, styles
 * and docs in a `credentials/` feature directory, and `.env.<suffix>` templates, which never hold live values.
 */
import { extname, posix } from 'node:path'
import { workspacePathCustodyOf } from '../core/fs/secret-workspace-path.ts'
import { tableHas } from '../core/fs/source-code-extensions.ts'

/** Text formats admitted under a `credentials/` directory; data and config formats stay withheld there. */
const PATCHABLE_TEXT_EXTENSIONS: Readonly<Record<string, true>> = {
  '.html': true,
  '.sql': true,
  '.graphql': true,
  '.gql': true,
  '.css': true,
  '.scss': true,
  '.md': true,
}
const CANONICAL_ENV_TEMPLATE = '.env.example'
/** Other spellings of {@link CANONICAL_ENV_TEMPLATE}: each gets the custody that name would have in its directory. */
const ENV_TEMPLATE_ALIASES: Readonly<Record<string, true>> = {
  '.env.sample': true,
  '.env.template': true,
  '.env.dist': true,
  '.env.schema': true,
}

/** True when the patch workflow must refuse a repo-relative FILE path; a path naming no file is refused too. */
export function isPatchWithheldPath(filePath: string): boolean {
  const path = filePath.replaceAll('\\', '/').toLowerCase()
  const base = posix.basename(path)
  if (base === '') return true
  const custody = workspacePathCustodyOf(path)
  if (custody.kind === 'admitted') return false
  if (custody.cause === 'secret_data_in_credentials_dir')
    return !tableHas(PATCHABLE_TEXT_EXTENSIONS, extname(base))
  if (custody.cause === 'secret_filename' && tableHas(ENV_TEMPLATE_ALIASES, base))
    return (
      workspacePathCustodyOf(posix.join(posix.dirname(path), CANONICAL_ENV_TEMPLATE)).kind ===
      'withheld'
    )
  return true
}
