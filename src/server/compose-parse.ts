/**
 * Docker Compose document parser (v6 Phase 4, LabRunner cleanup).
 *
 * YAML structure (anchors, aliases, merge keys, flow collections, block scalars, quoting) is delegated to the
 * YAML 1.2 engine via `core/compose/compose-parse-yaml.ts`, which bounds size, depth and alias expansion and fails
 * closed with `ComposeParseError`. This module owns `${VAR}` interpolation (explicit env maps only, never host
 * `process.env`) and the top-level Compose shape. Security decisions (privileged, host ports, bind mounts,
 * non-root user, env keys) stay in `lab-runner.ts`; this module is purely structural and never emits container argv.
 *
 * Defensive QA note: this parser is used to sanitize *local-lab* fixture stacks only. It is intentionally strict
 * so an unsupported construct fails closed rather than launching a mis-modelled stack.
 */

import { createHash } from 'node:crypto'
import type { ComposeParseOptions, ParsedComposeDocument } from './core/compose/compose-parse-types.ts'
import { ComposeParseError } from './core/compose/compose-parse-types.ts'
import {
  MAX_COLLECTION_ITEMS,
  MAX_COMPOSE_LINES,
  MAX_EXPANDED_NODES,
  MAX_SCALAR_LENGTH,
  MAX_SERVICE_COUNT,
  MAX_YAML_DEPTH,
} from './core/compose/compose-parse-limits.ts'
import { isPlainMapping, loadComposeYaml } from './core/compose/compose-parse-yaml.ts'
import { ensureStringScalar, normalizeService, TOP_LEVEL_KEYS } from './core/compose/compose-parse-normalize.ts'

export { ComposeParseError } from './core/compose/compose-parse-types.ts'
export type { ComposeServiceKey } from './core/compose/compose-parse-normalize.ts'
export { validateOciImageReference } from './core/compose/compose-parse-oci.ts'
export type { OciImageValidationResult } from './core/compose/compose-parse-oci.ts'
export type {
  ComposeBuildSpec,
  ComposeHealthcheckSpec,
  ComposeParseOptions,
  ComposeServiceSource,
  ComposeVolumeSpec,
  NormalizedComposeService,
  ParsedComposeDocument,
} from './core/compose/compose-parse-types.ts'

const MAX_COMPOSE_BYTES = 262_144
const MAX_INTERPOLATION_DEPTH = 16

// ---------------------------------------------------------------------------
// `${VAR}` interpolation
// ---------------------------------------------------------------------------

export function interpolateComposeString(
  text: string,
  env: Record<string, string | undefined>,
  lineNumber?: number,
  depth = 0,
): string {
  if (depth > MAX_INTERPOLATION_DEPTH) {
    throw new ComposeParseError(`interpolation nesting exceeds ${MAX_INTERPOLATION_DEPTH} levels`, lineNumber)
  }
  // Never resolve against host `process.env`; only explicit env maps (e.g. from compose `.env`).
  const safeEnv: Record<string, string | undefined> = env === process.env ? {} : env
  let out = ''
  let i = 0
  while (i < text.length) {
    const ch = text[i]
    if (ch !== '$') { out += ch; i += 1; continue }
    const next = text[i + 1]
    if (next === '$') { out += '$'; i += 2; continue }
    if (next === '{') {
      const close = text.indexOf('}', i + 2)
      if (close < 0) throw new ComposeParseError('unterminated "${...}" interpolation', lineNumber)
      const expression = text.slice(i + 2, close)
      if (expression.length > MAX_SCALAR_LENGTH) {
        throw new ComposeParseError(`interpolation expression exceeds ${MAX_SCALAR_LENGTH} characters`, lineNumber)
      }
      const match = /^([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-|:\?|\?)([\s\S]*))?$/.exec(expression)
      if (!match) throw new ComposeParseError('invalid interpolation expression', lineNumber)
      const name = match[1]
      if (name === undefined) throw new ComposeParseError('invalid interpolation expression', lineNumber)
      const operator = match[2]
      const argument = match[3] ?? ''
      const raw = Object.prototype.hasOwnProperty.call(safeEnv, name) ? safeEnv[name] : undefined
      const present = raw !== undefined && raw !== ''
      if (!operator) {
        if (raw === undefined) {
          throw new ComposeParseError(`required environment variable "${name}" is not set`, lineNumber)
        }
        out += raw
      } else if (operator === ':-') {
        out += present ? raw : interpolateComposeString(argument, safeEnv, lineNumber, depth + 1)
      } else if (operator === '-') {
        out += raw !== undefined ? raw : interpolateComposeString(argument, safeEnv, lineNumber, depth + 1)
      } else {
        if (operator === ':?' ? !present : raw === undefined) {
          throw new ComposeParseError(
            `required environment variable "${name}" is missing${argument ? `: ${argument}` : ''}`,
            lineNumber,
          )
        }
        out += raw
      }
      i = close + 1
      continue
    }
    if (next && /[A-Za-z_]/.test(next)) {
      let j = i + 1
      while (j < text.length && /[A-Za-z0-9_]/.test(text.charAt(j))) j += 1
      const name = text.slice(i + 1, j)
      const raw = Object.prototype.hasOwnProperty.call(safeEnv, name) ? safeEnv[name] : undefined
      if (raw === undefined) {
        throw new ComposeParseError(`required environment variable "${name}" is not set`)
      }
      out += raw
      i = j
      continue
    }
    out += '$'
    i += 1
  }
  if (out.length > MAX_SCALAR_LENGTH) {
    throw new ComposeParseError(`interpolated scalar exceeds ${MAX_SCALAR_LENGTH} characters`, lineNumber)
  }
  return out
}

/** Parse a compose `.env` file body into an explicit key/value map without touching `process.env`. */
export function parseComposeEnvFile(content: string): Record<string, string> {
  const out = new Map<string, string>()
  for (const rawLine of content.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const line = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed
    const eq = line.indexOf('=')
    if (eq <= 0) continue
    const key = line.slice(0, eq).trim()
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(key)) continue
    let val = line.slice(eq + 1).trim()
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1)
    }
    out.set(key, val)
  }
  return Object.fromEntries(out)
}

/**
 * Variables a Compose document REQUIRES (`${VAR}`, `${VAR:?err}`, `${VAR?err}`, bare `$VAR`): references with a
 * `:-` / `-` default never fail interpolation, so they are not required. Mirrors `interpolateComposeString` lexing.
 */
function collectRequiredComposeEnvKeys(yamlText: string): string[] {
  const keys = new Set<string>()
  const text = yamlText.length > MAX_COMPOSE_BYTES ? '' : yamlText
  let i = 0
  while (i < text.length) {
    const at = text.indexOf('$', i)
    if (at < 0) break
    const next = text[at + 1]
    if (next === '$') { i = at + 2; continue }
    if (next === '{') {
      const close = text.indexOf('}', at + 2)
      if (close < 0) break
      const match = /^([A-Za-z_][A-Za-z0-9_]*)(:-|-|:\?|\?)?/.exec(text.slice(at + 2, close))
      if (match?.[1] !== undefined && (match[2] === undefined || match[2].endsWith('?'))) keys.add(match[1])
      i = close + 1
      continue
    }
    const bare = /^[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(at + 1, at + 1 + MAX_SCALAR_LENGTH))
    if (bare) keys.add(bare[0])
    i = at + 1 + (bare ? bare[0].length : 0)
  }
  return [...keys].sort()
}

export interface ComposeEnvSynthesis {
  /** Explicit interpolation env: caller env + `.env.example` values + synthesized secrets for still-missing keys. */
  readonly env: Record<string, string>
  /** Required keys filled from a non-empty `.env.example` value. */
  readonly fromExample: readonly string[]
  /** Required keys with no usable value anywhere, filled with a seed-derived 256-bit hex secret. */
  readonly synthesized: readonly string[]
}

/**
 * Deterministic `.env.example` secret/env synthesis so a fresh upstream Compose stack boots without manual secret
 * editing. Only REQUIRED references that would otherwise fail interpolation are filled (defaults are never
 * overridden); a non-empty example value wins, else `sha256(seed, key)` hex. The same seed yields the same env.
 */
export function synthesizeComposeEnv(input: {
  composeYaml: string
  env?: Record<string, string | undefined>
  envExample?: string
  seed: string
}): ComposeEnvSynthesis {
  const env = new Map<string, string>()
  for (const [key, value] of Object.entries(input.env ?? {})) if (value !== undefined) env.set(key, value)
  const example = new Map(Object.entries(parseComposeEnvFile(input.envExample ?? '')))
  const fromExample: string[] = []
  const synthesized: string[] = []
  for (const key of collectRequiredComposeEnvKeys(input.composeYaml)) {
    if (env.get(key)) continue
    const exampleValue = example.get(key)
    if (exampleValue) {
      env.set(key, exampleValue)
      fromExample.push(key)
      continue
    }
    env.set(key, createHash('sha256').update(`${input.seed}\0${key}`).digest('hex'))
    synthesized.push(key)
  }
  return { env: Object.fromEntries(env), fromExample, synthesized }
}

/** Load one Compose YAML document into plain JS values with `${VAR}` interpolation applied to string values. */
export function parseYamlSubset(yamlText: string, options: { env?: Record<string, string | undefined>; maxBytes?: number } = {}): unknown {
  const explicitEnv: Record<string, string | undefined> =
    options.env && options.env !== process.env ? options.env : {}
  return loadComposeYaml(yamlText, options.maxBytes ?? MAX_COMPOSE_BYTES, text => interpolateComposeString(text, explicitEnv))
}

/**
 * Parse and normalize a Docker Compose document. Structural only: security whitelisting happens
 * in `lab-runner.ts` so the policy stays in one place.
 */
export function parseComposeDocument(yamlText: string, options: ComposeParseOptions = {}): ParsedComposeDocument {
  const maxServices = options.maxServices ?? MAX_SERVICE_COUNT
  const root = parseYamlSubset(yamlText, {
    ...(options.env !== undefined ? { env: options.env } : {}),
    ...(options.maxBytes !== undefined ? { maxBytes: options.maxBytes } : {}),
  })
  if (!isPlainMapping(root)) throw new ComposeParseError('compose document root must be a mapping')

  for (const key of Object.keys(root)) {
    if (key.startsWith('x-')) continue
    if (!TOP_LEVEL_KEYS.has(key)) {
      throw new ComposeParseError(`unsupported top-level compose key "${key}"`)
    }
  }

  const servicesRaw = root.services
  if (!isPlainMapping(servicesRaw)) throw new ComposeParseError('compose document must define a "services" mapping')
  const serviceNames = Object.keys(servicesRaw)
  if (serviceNames.length === 0) throw new ComposeParseError('compose document contains no services')
  if (serviceNames.length > maxServices) {
    throw new ComposeParseError(
      `services declares ${serviceNames.length} services; the limit is ${maxServices}`,
    )
  }

  const document: ParsedComposeDocument = { services: [] }
  if (root.version !== undefined && root.version !== null) {
    document.version = ensureStringScalar(root.version, 'version')
  }
  if (root.name !== undefined && root.name !== null) {
    document.name = ensureStringScalar(root.name, 'name')
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(document.name)) {
      throw new ComposeParseError(`invalid compose project name "${document.name}"`)
    }
  }

  const declaredNetworks = root.networks
  if (declaredNetworks !== undefined && declaredNetworks !== null && !isPlainMapping(declaredNetworks)) {
    throw new ComposeParseError('top-level "networks" must be a mapping')
  }
  const declaredVolumes = root.volumes
  if (declaredVolumes !== undefined && declaredVolumes !== null && !isPlainMapping(declaredVolumes)) {
    throw new ComposeParseError('top-level "volumes" must be a mapping')
  }

  for (const name of serviceNames) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) {
      throw new ComposeParseError(`invalid service name "${name}"`)
    }
    document.services.push(normalizeService(name, servicesRaw[name]))
  }
  // `depends_on` must name a declared service (as `docker compose config` enforces) so boot ordering never dangles.
  for (const service of document.services) {
    for (const dependency of service.normalized.dependsOn) {
      if (!Object.prototype.hasOwnProperty.call(servicesRaw, dependency)) {
        throw new ComposeParseError(
          `services.${service.name}.depends_on references undeclared service "${dependency}"`,
        )
      }
    }
  }
  return document
}

export const COMPOSE_PARSER_LIMITS = {
  maxBytes: MAX_COMPOSE_BYTES,
  maxLines: MAX_COMPOSE_LINES,
  maxDepth: MAX_YAML_DEPTH,
  maxCollectionItems: MAX_COLLECTION_ITEMS,
  maxScalarLength: MAX_SCALAR_LENGTH,
  maxExpandedNodes: MAX_EXPANDED_NODES,
} as const
