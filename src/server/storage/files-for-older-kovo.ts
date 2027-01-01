/**
 * The one owner of what an older Kovo can read of the files beside the database. A version refuses a whole session file for one field
 * that it does not know (`boundary/custody/session-snapshot-codec.ts`), so the way back from an update ({@link readableForOlder}) brings
 * each file to the form that the first version with such files wrote, v0.0.7-rc.1.
 *
 * Every version since reads that form, whichever one the user goes back to: it is what an update finds on the disk. So that form never
 * changes, and a field that a later version adds goes without a word here. It is an observation that the next sign-in makes again, and
 * no secret: those are in the fields that stay and in `<credential>.retired`, which is left as it is. To keep a copy of the files from
 * before the update instead would lose the secrets since then, and there is none when an update leaves the database in its form.
 *
 * The other files there have had one form since that version. `tests/older-kovo-reads-files-after-way-back.test.ts` gives each of them,
 * with every field that this version knows, to the readers of the published versions.
 */
import { readdirSync, readFileSync, statfsSync } from 'node:fs'
import { join } from 'node:path'
import { kovoCredentialsDir } from '../core/config/kovo-paths.ts'
import { rewriteFilesDurable } from '../core/fs/durable-file.ts'
import { PERSONA_SIDECARS } from '../core/ports/persona-sidecars.ts'

/** `as_is`: whatever is there; `each`: every entry of a list, or of a map whose names are data; `only`: no more than these fields. */
type Form = 'as_is' | { readonly each: Form } | { readonly only: Readonly<Record<string, Form>> }

const only = (names: readonly string[], more: Record<string, Form> = {}): Form => ({
  only: { ...Object.fromEntries(names.map(name => [name, 'as_is' as const])), ...more },
})
const TUPLES = { each: only(['origin', 'method', 'path']) }
const CUSTODY_MANIFEST = only(['v', 'capturedAt', 'truncated'], {
  refreshTuples: TUPLES,
  expRefresh: only(['issuedAtMs', 'expiresAtMs', 'refreshAtMs']),
  loginEntryRoutes: TUPLES,
  sessionEndRoutes: TUPLES,
})
const HEADER_CUSTODY = only(['minted', 'companions', 'retired'])
const SNAPSHOT = {
  cookies: {
    each: only(['name', 'value', 'path', 'secure', 'httpOnly'], {
      scope: only(['kind', 'host', 'domain']),
      sameSite: only(['kind', 'issued', 'value']),
      partition: only(['kind', 'topLevelSite']),
      lifetime: only(['kind', 'at']),
    }),
  },
  origins: { each: only(['localStorage', 'sessionStorage', 'indexedDB']) },
  custodyManifest: CUSTODY_MANIFEST,
  headerCustody: HEADER_CUSTODY,
}
const SESSION_FILE: Form = only(['v', 'revision', 'updatedAt', 'scrubTokens'], {
  session: only(['v', 'scope', 'capturedAt', 'adapterUsed', 'expiresAt', 'headers'], {
    ...SNAPSHOT,
    primary: only(['kind', 'name', 'value']),
    attachments: { each: only(['origin', 'cookies', 'headers', 'storage']) },
  }),
  capture: only(
    ['v', 'scope', 'capturedAt', 'targetOrigin', 'observedHeaders', 'observedHeadersByOrigin'],
    {
      ...SNAPSHOT,
      livenessCalibration: only([
        ...['url', 'bodySource', 'expectedStatus', 'anonymousStatus'],
        ...['authenticatedBodyFp', 'loginShellFp', 'spaCatchallFp'],
      ]),
    },
  ),
})
/** The credential of an account that was captured in a browser. */
const CAPTURED_ACCOUNT: Form = only(
  [
    ...['v', 'kind', 'targetOrigin', 'capturedAt', 'storageState', 'livenessCalibration'],
    ...['observedHeaders', 'observedHeadersByOrigin'],
  ],
  { custodyManifest: CUSTODY_MANIFEST, headerCustody: HEADER_CUSTODY },
)

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** Take out of `value` what `form` has not. True when there was something. */
function leaveOut(value: unknown, form: Form): boolean {
  if (form === 'as_is' || typeof value !== 'object' || value === null) return false
  let isNewer = false
  for (const [name, inner] of Object.entries(value)) {
    const known =
      'each' in form ? form.each : Object.hasOwn(form.only, name) ? form.only[name] : undefined
    if (known === undefined) Reflect.deleteProperty(value, name)
    if (known === undefined || leaveOut(inner, known)) isNewer = true
  }
  return isNewer
}

/** The form of a credentials file that has more than one; null for every other one, such as a password or a key. */
function formOf(name: string, parsed: Record<string, unknown>): Form | null {
  if (name.endsWith(PERSONA_SIDECARS.session_v3.suffix)) return parsed.v === 3 ? SESSION_FILE : null
  const isAccount = name.startsWith('persona-') && !name.includes('.')
  return isAccount && parsed.kind === 'browser_session' ? CAPTURED_ACCOUNT : null
}

/** What is wrong with a file itself is for the server to say, and each version says it: no JSON, no right to read it, or just gone. */
function parsedFile(path: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'))
    return isObject(parsed) ? parsed : null
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException
    if (error instanceof SyntaxError || code === 'ENOENT' || code === 'EACCES') return null
    throw error
  }
}

/** The files that an older Kovo refuses, each with what it would read. */
function* newerFiles(directory: string): Generator<{ path: string; body: string }> {
  const credentials = kovoCredentialsDir(directory)
  let entries
  try {
    entries = readdirSync(credentials, { withFileTypes: true })
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return
    throw error
  }
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.startsWith('persona-')) continue
    const path = join(credentials, entry.name)
    const parsed = parsedFile(path)
    const form = parsed === null ? null : formOf(entry.name, parsed)
    if (form !== null && leaveOut(parsed, form)) yield { path, body: JSON.stringify(parsed) }
  }
}

/** The disk has no room for the files that have to be written. Each file is as it was. */
export class NoRoomForFilesError extends Error {
  override readonly name = 'NoRoomForFilesError'
  /** What all of them take on the disk. */
  readonly bytes: number

  constructor(bytes: number, options: ErrorOptions) {
    super('The files beside the database do not fit on the disk.', options)
    this.bytes = bytes
  }
}

/**
 * Leave out of each file what an older Kovo does not know, of all of them or of none. With the server stopped; once more does nothing.
 */
export function readableForOlder(directory: string): void {
  const files = [...newerFiles(directory)]
  try {
    // Of a credential and its two kinds of session files, the one that was written last counts: each keeps its time.
    rewriteFilesDurable(files)
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException
    if (code !== 'ENOSPC' && code !== 'EDQUOT') throw error
    const { bsize } = statfsSync(directory)
    const blocks = files.map(({ body }) => Math.ceil(Buffer.byteLength(body) / bsize))
    throw new NoRoomForFilesError(blocks.reduce((sum, some) => sum + some, 0) * bsize, {
      cause: error,
    })
  }
}
