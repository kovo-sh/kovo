/// <reference path="../../../types/js-yaml.d.ts" />
/**
 * Compose YAML loader: the YAML 1.2 engine (`js-yaml`, core schema + `<<` merge keys) followed by a bounded
 * post-walk. js-yaml shares alias targets by reference, so the walk materializes a fresh plain tree and charges
 * every visited node (aliases included) against `MAX_EXPANDED_NODES`; that turns billion-laughs DAGs and alias
 * depth chains into a clean `ComposeParseError` instead of exponential downstream work.
 */
import { CORE_SCHEMA, load, types, YAMLException } from 'js-yaml'
import {
  MAX_COLLECTION_ITEMS,
  MAX_COMPOSE_LINES,
  MAX_EXPANDED_NODES,
  MAX_YAML_DEPTH,
} from './compose-parse-limits.ts'
import { ComposeParseError } from './compose-parse-types.ts'

const COMPOSE_YAML_SCHEMA = CORE_SCHEMA.extend({ implicit: [types.merge] })

export function isPlainMapping(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function parseYamlEngine(text: string): unknown {
  try {
    return load(text, {
      schema: COMPOSE_YAML_SCHEMA,
      // js-yaml counts scalar leaves as a level; MAX_YAML_DEPTH bounds collections.
      maxDepth: MAX_YAML_DEPTH + 1,
      maxTotalMergeKeys: MAX_EXPANDED_NODES,
    })
  } catch (error) {
    if (error instanceof YAMLException) {
      throw new ComposeParseError(error.reason, error.mark ? error.mark.line + 1 : undefined)
    }
    throw error
  }
}

interface WalkState {
  nodes: number
  readonly mapString: (text: string) => string
}

function walk(value: unknown, depth: number, state: WalkState): unknown {
  state.nodes += 1
  if (state.nodes > MAX_EXPANDED_NODES) {
    throw new ComposeParseError(
      `YAML alias/node expansion exceeds maximum budget of ${MAX_EXPANDED_NODES} nodes`,
    )
  }
  if (typeof value === 'string') return state.mapString(value)
  if (value === null || typeof value === 'number' || typeof value === 'boolean') return value
  if (typeof value !== 'object') throw new ComposeParseError(`unsupported YAML value type`)
  if (depth >= MAX_YAML_DEPTH) {
    throw new ComposeParseError(`nesting depth exceeds ${MAX_YAML_DEPTH} levels`)
  }
  if (Array.isArray(value)) {
    if (value.length > MAX_COLLECTION_ITEMS) {
      throw new ComposeParseError(`sequence exceeds ${MAX_COLLECTION_ITEMS} items`)
    }
    return value.map(entry => walk(entry, depth + 1, state))
  }
  if (Object.getPrototypeOf(value) !== Object.prototype) {
    throw new ComposeParseError('unsupported YAML value type')
  }
  const out: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(value)) {
    Object.defineProperty(out, key, {
      value: walk(entry, depth + 1, state),
      enumerable: true,
      writable: true,
      configurable: true,
    })
  }
  return out
}

/**
 * Load one Compose YAML document into fresh plain JS values, applying `mapString` (interpolation) to every string
 * value. Fails closed with `ComposeParseError` on size/line/depth/expansion limits and on any YAML syntax error.
 */
export function loadComposeYaml(
  yamlText: string,
  maxBytes: number,
  mapString: (text: string) => string,
): unknown {
  if (typeof yamlText !== 'string' || yamlText.trim() === '') {
    throw new ComposeParseError('document is empty')
  }
  if (Buffer.byteLength(yamlText, 'utf8') > maxBytes) {
    throw new ComposeParseError(`document exceeds ${maxBytes} bytes`)
  }
  if (yamlText.split('\n').length > MAX_COMPOSE_LINES) {
    throw new ComposeParseError(`document exceeds ${MAX_COMPOSE_LINES} lines`)
  }
  const parsed = parseYamlEngine(yamlText.replace(/^\uFEFF/, ''))
  if (parsed === undefined || parsed === null) throw new ComposeParseError('document is empty')
  return walk(parsed, 0, { nodes: 0, mapString })
}
