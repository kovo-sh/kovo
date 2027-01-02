/** `$ref(…)` slot resolution + interpolation for the seed-recipe executor (split from `seed-apply.ts`). */
import {
  readRecipeRefs,
  seedDrift,
  type SeedRecipeDriftStage,
  type SeedRef,
} from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { mapResult, ok, type Result } from '../../core/fx/result.ts'
import type { SeedApplyState } from './seed-apply.ts'
import { type SeedDrift, everyOk } from './seed-apply-drift.ts'

// ------------------------------------------------------------------------------------------------ $ref resolution

const REF_SLOT_RE = /\$ref\([a-z_]+:[A-Za-z0-9_.:-]+\)/g

/**
 * Session jar a persona-less `$ref(cookie:<name>)` slot reads: the jar of the persona (or anonymous `null`) session the
 * slot's request / action rides, or none (bare probes, container exec) — only `$ref(cookie:<persona>:<name>)` resolves.
 */
export type SeedRefJar =
  | { readonly kind: 'persona'; readonly handle: string | null }
  | { readonly kind: 'none'; readonly reason: string }

type RefResolution = { ok: true; value: string } | { ok: false; detail: string }
const UNRESOLVED: RefResolution = {
  ok: false,
  detail: 'a $ref slot has no live value at this point',
}
const found = (value: string | undefined): RefResolution =>
  value === undefined ? UNRESOLVED : { ok: true, value }

/** Live named jar cookie; when absent, the diagnostic names the jar and the cookie NAMES it holds (never values). */
function resolveCookieRef(
  state: SeedApplyState,
  ref: Extract<SeedRef, { kind: 'cookie' }>,
  jar: SeedRefJar,
): RefResolution {
  if (ref.persona === null && jar.kind === 'none')
    return { ok: false, detail: `${ref.raw} names no persona and ${jar.reason} has no session jar` }
  const handle = ref.persona ?? (jar.kind === 'persona' ? jar.handle : null)
  const label = handle === null ? 'the anonymous session' : `persona ${handle}`
  const cookies = state.jars.get(handle)
  const value = cookies?.get(ref.name)
  if (value !== undefined) return { ok: true, value }
  const held = [...(cookies?.keys() ?? [])].sort().join(', ') || 'no cookies'
  return {
    ok: false,
    detail: `cookie ${ref.name} is absent from ${label}'s jar (holds: ${held}); a prior step must Set-Cookie it`,
  }
}

/** Live value of one `$ref(…)` slot, or the reason it has none (yet). */
function resolveRef(
  state: SeedApplyState,
  raw: string,
  path: string,
  jar: SeedRefJar,
): RefResolution {
  // A header an app issued may hold what only looks like a slot, so nobody checked `raw` before.
  const refs = readRecipeRefs(raw, path)
  if (!refs.ok) return { ok: false, detail: refs.error.detail }
  const [entry] = refs.value
  if (!entry) return UNRESOLVED
  const { ref } = entry
  switch (ref.kind) {
    case 'mint':
      return found(state.minted.get(ref.raw))
    case 'capture':
      return found(state.captures.get(ref.path))
    case 'ext':
      return found(state.extCaptures.get(ref.path))
    case 'smtp_link':
      return found(state.smtpLinks.get(ref.path))
    case 'origin':
      return found(state.origins.get(ref.path))
    case 'cookie':
      return resolveCookieRef(state, ref, jar)
    default:
      return assertNever(ref, 'Unhandled seed ref kind')
  }
}

/** Single-pass interpolation (resolved values are never re-scanned); the first unresolved slot's reason otherwise. */
function interpolateSlots(
  state: SeedApplyState,
  value: string,
  path: string,
  jar: SeedRefJar,
): RefResolution {
  let failure: RefResolution | null = null
  const out = value.replace(REF_SLOT_RE, raw => {
    const resolved = resolveRef(state, raw, path, jar)
    if (resolved.ok) return resolved.value
    failure ??= resolved
    return ''
  })
  return failure ?? { ok: true, value: out }
}

/** Interpolated `value`, or `null` when any slot is unresolved. */
export function tryInterpolate(
  state: SeedApplyState,
  value: string,
  path: string,
  jar: SeedRefJar,
): string | null {
  const out = interpolateSlots(state, value, path, jar)
  return out.ok ? out.value : null
}

export function interpolate(
  state: SeedApplyState,
  value: string,
  path: string,
  stage: SeedRecipeDriftStage,
  jar: SeedRefJar,
): Result<string, SeedDrift> {
  const out = interpolateSlots(state, value, path, jar)
  return out.ok ? ok(out.value) : seedDrift(stage, 'REF_UNRESOLVED', path, out.detail)
}

export function interpolateJson(
  state: SeedApplyState,
  node: unknown,
  path: string,
  stage: SeedRecipeDriftStage,
  jar: SeedRefJar,
): Result<unknown, SeedDrift> {
  if (typeof node === 'string') return interpolate(state, node, path, stage, jar)
  if (Array.isArray(node))
    return everyOk(node, (item, i) => interpolateJson(state, item, `${path}[${i}]`, stage, jar))
  if (node === null || typeof node !== 'object') return ok(node)
  const entries = everyOk(Object.entries(node), ([k, v]) =>
    mapResult(interpolateJson(state, v, `${path}.${k}`, stage, jar), value => [k, value] as const),
  )
  return mapResult(entries, pairs => Object.fromEntries(pairs))
}

export function resolveSeedUrl(
  state: SeedApplyState,
  target: string,
  path: string,
  stage: SeedRecipeDriftStage,
): Result<URL, SeedDrift> {
  let url: URL
  try {
    url = new URL(target, state.baseOrigin)
  } catch {
    return seedDrift(stage, 'ORIGIN_NOT_ALLOWED', path, 'request target is not a valid URL')
  }
  if (!state.allowedOrigins.has(url.origin))
    return seedDrift(
      stage,
      'ORIGIN_NOT_ALLOWED',
      path,
      `${url.origin} is not a declared lab origin`,
    )
  return ok(url)
}
