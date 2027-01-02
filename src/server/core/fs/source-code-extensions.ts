/**
 * What a file is, by its extension alone:
 *   - `code`              program source, or a template format that only ever embeds a language (`.erb`, `.jsp`);
 *   - `template`          markup a template engine may execute (`.html`, `.twig`). The same extension also names plain
 *                         exports and dumps, so it is listed as source but never lifts credentials-directory custody;
 *   - `non_source_asset`  data, configuration, style, schema and prose (`.json`, `.yaml`, `.sql`, `.css`, `.svg`, `.md`).
 */
export type SourceFileKind = 'code' | 'template' | 'non_source_asset'

/** The `code` extensions: the only ones the credentials-directory custody rules (`secret-workspace-path.ts`) admit. */
const SOURCE_CODE_EXTENSIONS: Readonly<Record<string, true>> = {
  // ECMAScript family and its single-file components
  '.ts': true,
  '.tsx': true,
  '.mts': true,
  '.cts': true,
  '.js': true,
  '.jsx': true,
  '.mjs': true,
  '.cjs': true,
  '.vue': true,
  '.svelte': true,
  '.astro': true,
  // JVM
  '.java': true,
  '.kt': true,
  '.kts': true,
  '.scala': true,
  '.groovy': true,
  '.clj': true,
  '.cljs': true,
  '.cljc': true,
  // .NET
  '.cs': true,
  '.fs': true,
  '.vb': true,
  '.cshtml': true,
  '.razor': true,
  // scripting languages and their templates
  '.py': true,
  '.rb': true,
  '.erb': true,
  '.haml': true,
  '.slim': true,
  '.php': true,
  '.phtml': true,
  '.pl': true,
  '.pm': true,
  '.lua': true,
  '.ejs': true,
  '.jsp': true,
  // BEAM
  '.ex': true,
  '.exs': true,
  '.eex': true,
  '.heex': true,
  '.leex': true,
  '.erl': true,
  '.hrl': true,
  '.gleam': true,
  // compiled languages
  '.go': true,
  '.rs': true,
  '.c': true,
  '.h': true,
  '.cc': true,
  '.cpp': true,
  '.cxx': true,
  '.hpp': true,
  '.swift': true,
  '.dart': true,
  '.zig': true,
  '.nim': true,
  '.cr': true,
  '.hs': true,
  '.ml': true,
  '.mli': true,
}

/** The `template` extensions. */
const TEMPLATE_EXTENSIONS: Readonly<Record<string, true>> = {
  '.blade.php': true,
  '.html': true,
  '.htm': true,
  '.twig': true,
  '.hbs': true,
  '.handlebars': true,
  '.mustache': true,
  '.njk': true,
  '.jinja': true,
  '.jinja2': true,
  '.j2': true,
  '.liquid': true,
  '.ftl': true,
  '.pug': true,
  '.vm': true,
}

/** Exact-key lookup over a literal table (`Object.hasOwn`, so prototype names like `constructor` never match). */
export const tableHas = (table: Readonly<Record<string, true>>, key: string): boolean =>
  Object.hasOwn(table, key)

/** Two-part extensions whose last part alone names another kind (`.blade.php` is markup, not a PHP program). */
const COMPOUND_EXTENSIONS: readonly string[] = Object.keys(TEMPLATE_EXTENSIONS).filter(
  ext => ext.lastIndexOf('.') > 0,
)

/** A file name's lowercased extension, a known two-part one whole (`''`: none, or a bare dotfile). */
export function sourceExtensionOf(name: string): string {
  const lower = name.toLowerCase()
  const compound = COMPOUND_EXTENSIONS.find(ext => lower.endsWith(ext) && lower.length > ext.length)
  if (compound !== undefined) return compound
  const dot = lower.lastIndexOf('.')
  return dot > 0 ? lower.slice(dot) : ''
}

/** The kind `ext` (with its dot, any case) names. */
export function sourceFileKindOf(ext: string): SourceFileKind {
  const key = ext.toLowerCase()
  if (tableHas(SOURCE_CODE_EXTENSIONS, key)) return 'code'
  return tableHas(TEMPLATE_EXTENSIONS, key) ? 'template' : 'non_source_asset'
}

/** Whether `ext` (with its dot, any case) names `code`; a `template` does not. */
export const isSourceCodeExtension = (ext: string): boolean => sourceFileKindOf(ext) === 'code'
