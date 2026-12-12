/**
 * Bounded YAML / JSON document parsers (OpenAPI / route-map references) shared by the route IR and the
 * discovery untrusted-compute worker entry (`untrusted-task-worker-entry.ts`).
 */
import { JSON_SCHEMA, load, YAMLException } from 'js-yaml'

import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../../core/budgets/run-safety-budgets-repo-topology.ts'

/**
 * YAML document parser (OpenAPI, route maps) backed by the YAML 1.2 engine (`js-yaml`, JSON schema: no custom tags,
 * no code-executing types). Returns `null` for an empty, over-ceiling, multi-document, or malformed document; callers
 * count the `null` as a parse failure (never a partially parsed prefix). The byte ceiling is the ONE registered
 * declared-document ceiling (`DECLARED_SPEC_MAX_FILE_BYTES`, the route-IR `declared_spec` walk's `maxFileBytes`), so a
 * document the walker admits is never rejected here; the walker records larger files as `maxFileBytes` truncation.
 */
function parseYamlDocument(text: string): unknown {
  if (Buffer.byteLength(text, 'utf8') > DECLARED_SPEC_MAX_FILE_BYTES) return null
  try {
    return load(text, { schema: JSON_SCHEMA }) ?? null
  } catch (error) {
    if (error instanceof YAMLException) return null
    throw error
  }
}

/** Parse a JSON or YAML document body into an object (null when neither parses). */
export function parseJsonOrYaml(rawBody: string): unknown {
  const text = rawBody.replace(/^\uFEFF/, '').trim()
  if (!text) return null
  if (text.startsWith('{') || text.startsWith('[')) {
    try {
      return JSON.parse(text) as unknown
    } catch {
      /* fall through to YAML */
    }
  }
  const parsed = parseYamlDocument(text)
  if (parsed !== null && typeof parsed === 'object') return parsed
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}
