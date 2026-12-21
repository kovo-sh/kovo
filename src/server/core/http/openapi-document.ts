/**
 * Structural OpenAPI / Swagger document test shared by discovery (declared-spec routes, world graph) and the
 * remediation repo-sync walk: a document is an API spec because of its parsed shape, never its file name.
 */

/**
 * Structural OpenAPI / Swagger document test: an `openapi` / `swagger` version plus a `paths` object. The version is a
 * string or a finite number: a YAML 1.2 parser reads an unquoted `swagger: 2.0` / `openapi: 3.0` as the number `2` /
 * `3`, and refusing that shape would silently drop every operation the document declares.
 */
export function isOpenApiDocument(doc: unknown): doc is Record<string, unknown> {
  if (!isPlainRecord(doc)) return false
  return (isSpecVersion(doc.openapi) || isSpecVersion(doc.swagger)) && isPlainRecord(doc.paths)
}

/**
 * Every operation field an OpenAPI / Swagger Path Item Object declares (lower-case, as the document spells it), incl.
 * `trace` and the OpenAPI 3.2 `query` method. The ONE table both the declared-spec reader and the source-module
 * frontier read, so neither silently drops an operation whose method a hand-typed copy forgot.
 */
const HTTP_OPERATION_METHOD_TABLE: Readonly<Record<string, true>> = Object.freeze({
  get: true,
  put: true,
  post: true,
  delete: true,
  options: true,
  head: true,
  patch: true,
  trace: true,
  query: true,
})

/** A lower-case HTTP operation method token (`get`, `trace`, `query`, ...); case-sensitive by design. */
export function isHttpOperationMethodKey(key: string): boolean {
  return Object.hasOwn(HTTP_OPERATION_METHOD_TABLE, key)
}

function isSpecVersion(value: unknown): boolean {
  return typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value))
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}
