/**
 * The `openapi.json` of a scaled gauntlet repo (`repo-noise.mts`, `emitOpenApi` knob): one OpenAPI 3.0 operation per
 * mounted route, bearer security on every operation, typed path parameters and JSON bodies. It is derived from the same
 * route list the decoy modules are generated from, and it documents the API shape only (no authorization hints).
 */
import type { OpenApiOperation } from './types.mts'

/** Router `:name` segments become OpenAPI `{name}` templates. */
export const templateOf = (path: string): string => path.replaceAll(/:(\w+)/g, '{$1}')
const operationId = (op: OpenApiOperation): string =>
  `${op.method.toLowerCase()}${op.path.replaceAll(/\W+(\w)/g, (_m, c: string) => c.toUpperCase())}`

function operationOf(op: OpenApiOperation) {
  const parameters = [...op.path.matchAll(/:(\w+)/g)].map(([, name]) => ({
    name,
    in: 'path',
    required: true,
    schema: { type: 'string' },
  }))
  const properties =
    op.body === null
      ? null
      : Object.fromEntries(Object.entries(op.body).map(([field, type]) => [field, { type }]))
  return {
    operationId: operationId(op),
    ...(parameters.length ? { parameters } : {}),
    ...(properties === null
      ? {}
      : {
          requestBody: {
            content: { 'application/json': { schema: { type: 'object', properties } } },
          },
        }),
    responses: { default: { description: 'JSON response' } },
  }
}

/** Serialize the document; a duplicate `method path` throws (it would silently drop an operation). */
export function openApiDocument(operations: readonly OpenApiOperation[]): string {
  const paths: Record<string, Record<string, unknown>> = {}
  for (const op of operations) {
    const path = templateOf(op.path)
    const method = op.method.toLowerCase()
    const item = (paths[path] ??= {})
    if (method in item)
      throw new Error(`flash-gauntlet repo-openapi: duplicate operation ${op.method} ${path}`)
    item[method] = operationOf(op)
  }
  const doc = {
    openapi: '3.0.3',
    info: { title: 'JSON API', version: '3.4.0' },
    security: [{ bearerAuth: [] }],
    components: { securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer' } } },
    paths,
  }
  return `${JSON.stringify(doc, null, 2)}\n`
}
