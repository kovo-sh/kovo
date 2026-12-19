/**
 * Structural OpenAPI / Swagger document test shared by discovery (declared-spec routes, world graph) and the
 * remediation repo-sync walk: a document is an API spec because of its parsed shape, never its file name.
 */

/** Structural OpenAPI / Swagger document test: a string `openapi` / `swagger` version plus a `paths` object. */
export function isOpenApiDocument(doc: unknown): doc is Record<string, unknown> {
  if (!isPlainRecord(doc)) return false
  return (
    (typeof doc.openapi === 'string' || typeof doc.swagger === 'string') && isPlainRecord(doc.paths)
  )
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}
