/**
 * The marks a test file carries in its header comment; what each does is stated in `fast-test-batches.mjs`. No imports:
 * `runtime-profile.ts` loads this, and its import closure keys every cached test result (`gate-unit-cache-tree.mts`).
 */

/** `// @isolated` or `// @isolated: <reason>` (also `/* ... *\/` / JSDoc lines) in a file's header. */
const ISOLATED_HEADER_RE =
  /^[ \t]*(?:\/\/+|\/\*+|\*+)[ \t]*@isolated\b[ \t]*:?[ \t]*([^\n]*?)[ \t]*(?:\*\/)?[ \t]*$/m
/** `// @watches-folder: <reason>`, in the same places. */
const WATCHES_FOLDER_HEADER_RE =
  /^[ \t]*(?:\/\/+|\/\*+|\*+)[ \t]*@watches-folder\b[ \t]*:?[ \t]*([^\n]*?)[ \t]*(?:\*\/)?[ \t]*$/m
/** Only the header counts: the first lines of the file, before test bodies. */
const HEADER_SCAN_CHARS = 4096

interface HeaderMark {
  readonly reason: string
}

function parseHeaderMark(re: RegExp, source: string | null | undefined): HeaderMark | null {
  const m = re.exec(String(source ?? '').slice(0, HEADER_SCAN_CHARS))
  return m ? { reason: (m[1] || '').trim() } : null
}

/** Explicit `@isolated` header: `{ reason }` (possibly empty) when present, else null. */
export function parseIsolatedHeader(source: string | null | undefined): HeaderMark | null {
  return parseHeaderMark(ISOLATED_HEADER_RE, source)
}

/** Explicit `@watches-folder` header of `file`: `{ reason }` when present, else null. A mark without a reason throws. */
export function parseWatchesFolderHeader(source: string, file: string): HeaderMark | null {
  const mark = parseHeaderMark(WATCHES_FOLDER_HEADER_RE, source)
  if (mark?.reason === '')
    throw new Error(`${file}: @watches-folder needs a reason (\`// @watches-folder: <reason>\`)`)
  return mark
}

/** The comments before the first line of code. */
const LEADING_COMMENTS_RE = /^(?:#![^\n]*\n)?(?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*/
/** The line `docker-suite-pick.mts` finds a container suite by. */
const LANDING_IMAGES_RE = /^ \* @landing-docker-images \S/m

/**
 * Whether the file is a container suite: its header has the ` * @landing-docker-images <refs>` line. A test that holds
 * the line as text of a fixture is none.
 */
export function isContainerSuite(source: string): boolean {
  return LANDING_IMAGES_RE.test(LEADING_COMMENTS_RE.exec(source)?.[0] ?? '')
}
