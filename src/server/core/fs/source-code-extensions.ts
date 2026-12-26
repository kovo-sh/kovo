/**
 * File extensions that name program source: code in a language, or a template that embeds one. Data, configuration,
 * markup, style and schema formats (`.json`, `.yaml`, `.toml`, `.lock`, `.sql`, `.graphql`, `.css`, `.svg`, `.xml`,
 * `.html`, `.md`) are deliberately absent: they may hold values, never first-party logic. One table, read by the
 * credentials-directory custody rules (`secret-workspace-path.ts`, `safety-primitives.ts`) and by the repo walk's
 * `sourceFileEligibilityOf`.
 */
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

/** Exact-key lookup over a literal table (`Object.hasOwn`, so prototype names like `constructor` never match). */
export const tableHas = (table: Readonly<Record<string, true>>, key: string): boolean =>
  Object.hasOwn(table, key)

/** Whether `ext` (with its dot, any case) names program source. */
export const isSourceCodeExtension = (ext: string): boolean =>
  tableHas(SOURCE_CODE_EXTENSIONS, ext.toLowerCase())
