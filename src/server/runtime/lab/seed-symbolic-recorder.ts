/**
 * c57 M4 symbolic recorder for the clean-room recipe synthesizer (`seed-synthesizer.ts`).
 *
 * Every exploratory step the model issues is already symbolic (`$ref(mint|capture|ext|smtp_link|origin:…)` slots);
 * the dirty-stack executor resolves them and returns raw host facts. Before ANY observation text reaches the model the
 * recorder registers BOTH the host-minted values (`$ref(mint:…)`) AND every app-issued value it saw (JSON-pointer /
 * ext / smtp-link captures, persona cookies, `Set-Cookie`, credential-carrier headers — never framing or security
 * policy response headers) as exact secret needles through the shared provenance-tiered builder
 * (`vault-secret-needles.ts`), then scrubs the observation with those needles plus
 * the canonical heuristic redactor (JWTs, bearer tokens, credential-named fields). Needles only ever accumulate, so a
 * token captured in one step stays scrubbed when a later response echoes it.
 *
 * `compileSeedRecipe` assembles the secret-free `SeedRecipe` IR from the operator pin, the model draft, and the
 * recorded steps it selects, and rejects any compiled text that still carries a registered needle.
 * `declare_need` evidence is verified against the target source tree (`file:line` must exist under the root) before
 * a need is recorded; `renderSeedingNeeds` returns `null` when no verified need exists.
 */
import { createReadStream } from 'node:fs'
import { realpath, stat } from 'node:fs/promises'
import { isAbsolute, relative, resolve } from 'node:path'
import {
  collectRecipeRefs,
  parseSeedRecipe,
  type SeedRecipe,
  type SeedRecipeDriftStage,
  type SeedRef,
  type SeedRecipeStep,
  SeedRecipeDriftError,
} from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { createSecretNeedleBuilder } from '../../boundary/custody/vault-secret-needles.ts'
import { SEED_NEED_EXCERPT_MAX_BYTES } from '../../core/budgets/run-safety-budgets-lab.ts'
import { isRedactionCandidateHeader } from '../../core/http/credential-headers.ts'
import { type NamedSecret, redact, redactExactValues } from '../../redact.ts'
import { SeedApplyDriftError, type SeedCookie } from './seed-apply.ts'

// ------------------------------------------------------------------------------------------------ drift sites

/** Typed drift site fed back to the model as a raw host fact (path + reason, never a secret or body). */
export interface SeedDriftSite {
  readonly stage: SeedRecipeDriftStage
  readonly reason: string
  readonly path: string
  readonly detail: string
}

/** Drift site of a typed recipe / apply / verify drift; `null` for any other error (callers rethrow those). */
export function driftSiteOf(err: unknown): SeedDriftSite | null {
  if (err instanceof SeedApplyDriftError || err instanceof SeedRecipeDriftError)
    return { stage: err.stage, reason: err.reason, path: err.path, detail: err.message }
  return null
}

// ------------------------------------------------------------------------------------------------ observations

/** One resolved symbolic slot: `ref` is the full `$ref(<kind>:<args>)` text, `value` the live value. */
export interface SeedRefValue {
  readonly ref: string
  readonly value: string
}

/** Raw secret material the dirty-stack executor resolved or observed while running one step. */
export interface SeedExploreSecrets {
  /** Host-minted values for every `$ref(mint:…)` slot the step resolved. */
  readonly minted: readonly SeedRefValue[]
  /** App-issued values: `$ref(capture:…)`, `$ref(ext:…)`, `$ref(smtp_link:…)` captures the step recorded. */
  readonly captured: readonly SeedRefValue[]
  /** The acting persona's cookie jar after the step (app-issued session material). */
  readonly cookies: readonly SeedCookie[]
}

/** Raw host facts for one exploratory step; the ONLY structure that carries raw secret values. */
export type SeedExploreObservation =
  | (SeedExploreSecrets & {
      readonly kind: 'completed'
      readonly status: number | null
      readonly exitCode: number | null
      readonly headers: Readonly<Record<string, string>>
      readonly body: string
    })
  | (SeedExploreSecrets & {
      readonly kind: 'drift'
      readonly site: SeedDriftSite
      readonly body: string
    })

// ------------------------------------------------------------------------------------------------ needs

export const seedingNeedCategories = [
  'license_key',
  'external_account',
  'paid_service',
  'hardware_device',
  'human_approval',
] as const
export type SeedingNeedCategory = (typeof seedingNeedCategories)[number]

export interface SeedingNeedInput {
  readonly reason: string
  readonly fileLine: string
  readonly category: SeedingNeedCategory
  readonly unblockAction: string
}

/** Truncation telemetry for a clipped excerpt: the cited line's full byte length vs the bytes shown. */
export interface SeedNeedExcerptTruncation {
  readonly lineBytes: number
  readonly shownBytes: number
  readonly budget: 'SEED_NEED_EXCERPT_MAX_BYTES'
}

/** A declared need whose `file:line` evidence was read from the target source tree. */
export interface SeedingNeed extends SeedingNeedInput {
  readonly excerpt: string
  readonly excerptTruncation: SeedNeedExcerptTruncation | null
}

export type SeedNeedEvidence =
  | {
      readonly kind: 'verified'
      readonly excerpt: string
      readonly truncation: SeedNeedExcerptTruncation | null
    }
  | { readonly kind: 'unverified'; readonly detail: string }

const FILE_LINE_RE = /^(.+):([1-9][0-9]*)$/
const LF = 0x0a
const CR = 0x0d

function errnoCode(err: unknown): string | null {
  const code = err instanceof Error ? (err as NodeJS.ErrnoException).code : undefined
  return typeof code === 'string' ? code : null
}

/**
 * Reads line `n` of `file` when it resolves inside `sourceRoot`. The model chooses the path, so every filesystem
 * error on it (ENOENT, ENOTDIR, ELOOP, EACCES, EISDIR, ...) is an `unverified` result, never a throw. Only an
 * unreadable operator `sourceRoot` throws.
 */
export async function verifyNeedEvidence(
  sourceRoot: string,
  fileLine: string,
): Promise<SeedNeedEvidence> {
  const match = FILE_LINE_RE.exec(fileLine)
  if (!match) return { kind: 'unverified', detail: 'fileLine must be <relative path>:<line>' }
  const [, file = '', lineText = ''] = match
  const root = await realpath(sourceRoot)
  if (isAbsolute(file))
    return { kind: 'unverified', detail: 'path must be relative to the source root' }
  try {
    const target = await realpath(resolve(root, file))
    const rel = relative(root, target)
    if (rel.startsWith('..') || isAbsolute(rel))
      return { kind: 'unverified', detail: 'path escapes the source root' }
    if (!(await stat(target)).isFile()) return { kind: 'unverified', detail: 'path is not a file' }
    return await readLineExcerpt(target, Number(lineText))
  } catch (err) {
    const code = errnoCode(err)
    if (code === null) throw err
    if (code === 'ENOENT')
      return { kind: 'unverified', detail: 'file does not exist under the source root' }
    return { kind: 'unverified', detail: `path cannot be read (${code})` }
  }
}

/**
 * Streams `target` once and keeps at most `SEED_NEED_EXCERPT_MAX_BYTES` of line `wanted` (LF / CRLF endings), so a
 * huge single-line file never sits in memory. The full line length is still counted for the truncation telemetry.
 */
async function readLineExcerpt(target: string, wanted: number): Promise<SeedNeedEvidence> {
  let line = 1
  let lineBytes = 0
  let lastByte = -1
  let openLine = false
  const kept: Buffer[] = []
  let keptBytes = 0
  const finish = (): SeedNeedEvidence => {
    const bytes = lastByte === CR ? lineBytes - 1 : lineBytes
    const shown = Buffer.concat(kept).subarray(0, Math.min(keptBytes, bytes))
    const truncation =
      bytes > shown.length
        ? {
            lineBytes: bytes,
            shownBytes: shown.length,
            budget: 'SEED_NEED_EXCERPT_MAX_BYTES' as const,
          }
        : null
    return { kind: 'verified', excerpt: shown.toString('utf8').trim(), truncation }
  }
  const stream = createReadStream(target)
  try {
    for await (const chunk of stream as AsyncIterable<Buffer>) {
      let start = 0
      while (start < chunk.length) {
        const newline = chunk.indexOf(LF, start)
        const end = newline === -1 ? chunk.length : newline
        if (end > start) {
          openLine = true
          if (line === wanted) {
            lineBytes += end - start
            lastByte = chunk[end - 1] ?? -1
            const room = SEED_NEED_EXCERPT_MAX_BYTES - keptBytes
            if (room > 0) {
              const piece = chunk.subarray(start, start + Math.min(room, end - start))
              kept.push(Buffer.from(piece))
              keptBytes += piece.length
            }
          }
        }
        if (newline === -1) break
        if (line === wanted) return finish()
        line += 1
        openLine = false
        start = newline + 1
      }
    }
  } finally {
    stream.destroy()
  }
  if (line === wanted && openLine) return finish()
  const total = openLine ? line : line - 1
  return { kind: 'unverified', detail: `file has ${total} line(s); line ${wanted} does not exist` }
}

// ------------------------------------------------------------------------------------------------ recorder

export interface SeedRecipeDraft {
  readonly boot: SeedRecipe['boot']
  readonly personas: SeedRecipe['personas']
  readonly objects: SeedRecipe['objects']
}

export interface CompiledSeedRecipe {
  readonly recipe: SeedRecipe
  /** Canonical `seed-recipe.json` bytes (the exact text the clean-room replay hashes and the host persists). */
  readonly recipeText: string
}

export interface SeedSymbolicRecorder {
  /** Registers every secret in `raw` as a needle, records a completed step, and returns the redacted observation. */
  observe(step: SeedRecipeStep, raw: SeedExploreObservation): string
  /** Scrubs `text` with every needle registered so far plus the canonical heuristic redactor. */
  redact(text: string): string
  /** Exact-needle scrub only, for model-authored text whose `$ref(…)` slots the heuristic pass would mangle. */
  redactExact(text: string): string
  hasStep(id: string): boolean
  /** Recorded (completed) step ids in recording order. */
  stepIds(): readonly string[]
  recordNeed(need: SeedingNeed): void
  needs(): readonly SeedingNeed[]
  /** Compiles the secret-free recipe from the operator pin, the draft, and the selected recorded step ids. */
  compile(
    pin: SeedRecipe['pin'],
    draft: SeedRecipeDraft,
    stepIds: readonly string[],
  ): CompiledSeedRecipe
  needleCount(): number
}

/** Opaque, heuristic-inert token the exact pass emits; restored to the symbolic label after the heuristic pass. */
const opaqueToken = (index: number): string => `[sn:${index}]`
const OPAQUE_TOKEN_RE = /\[sn:([0-9]+)\]/g

type SeedRefOrigin = 'minted' | 'captured'

/** The observation bucket a recipe ref kind may register under; `origin` / `cookie` refs carry no seed value. */
function originOfRefKind(kind: SeedRef['kind']): SeedRefOrigin | null {
  switch (kind) {
    case 'mint':
      return 'minted'
    case 'capture':
    case 'ext':
    case 'smtp_link':
      return 'captured'
    case 'origin':
    case 'cookie':
      return null
    default:
      return assertNever(kind)
  }
}

function assertRefKind(entry: SeedRefValue, origin: SeedRefOrigin): void {
  const refs = collectRecipeRefs(entry.ref, `$observation.${origin}`)
  const [only] = refs
  if (
    refs.length !== 1 ||
    !only ||
    only.ref.raw !== entry.ref ||
    originOfRefKind(only.ref.kind) !== origin
  )
    throw new Error(`seed explore port returned a malformed ${origin} ref (expected one $ref slot)`)
}

function stepKindLabel(step: SeedRecipeStep): string {
  switch (step.kind) {
    case 'ext_mock':
    case 'http':
    case 'container_exec':
    case 'browser':
    case 'assert':
      return step.kind
    default:
      return assertNever(step, 'Unhandled seed step kind')
  }
}

/** JSON path of the first string under `node` the predicate flags (keys and leaf values). */
function firstStringPath(node: unknown, path: string, hit: (s: string) => boolean): string | null {
  if (typeof node === 'string') return hit(node) ? path : null
  if (Array.isArray(node)) {
    for (const [i, item] of node.entries()) {
      const found = firstStringPath(item, `${path}[${i}]`, hit)
      if (found !== null) return found
    }
    return null
  }
  if (node === null || typeof node !== 'object') return null
  for (const [key, value] of Object.entries(node)) {
    if (hit(key)) return `${path}.${key}`
    const found = firstStringPath(value, `${path}.${key}`, hit)
    if (found !== null) return found
  }
  return null
}

export function createSeedSymbolicRecorder(): SeedSymbolicRecorder {
  const builder = createSecretNeedleBuilder()
  /** Symbolic label per opaque token index (`$ref(capture:x)`, `[cookie:sid]`, `[header:authorization]`). */
  const labels: string[] = []
  const labelIndex = new Map<string, number>()
  const steps = new Map<string, SeedRecipeStep>()
  const declaredNeeds: SeedingNeed[] = []
  let needles: NamedSecret[] = []

  const tokenFor = (label: string): string => {
    let index = labelIndex.get(label)
    if (index === undefined) {
      index = labels.length
      labels.push(label)
      labelIndex.set(label, index)
    }
    return opaqueToken(index)
  }

  const register = (raw: SeedExploreSecrets, headers: Readonly<Record<string, string>>): void => {
    for (const entry of raw.minted) {
      assertRefKind(entry, 'minted')
      builder.addRaw(tokenFor(entry.ref), entry.value, 'primary_credential')
    }
    // App-issued captures are registered at the primary floor: the model only ever needs the symbolic slot.
    for (const entry of raw.captured) {
      assertRefKind(entry, 'captured')
      builder.addRaw(tokenFor(entry.ref), entry.value, 'primary_credential')
    }
    for (const cookie of raw.cookies)
      builder.addCookiePair(
        tokenFor(`[cookie:${cookie.name}]`),
        cookie.name,
        cookie.value,
        'primary_credential',
      )
    for (const [name, value] of Object.entries(headers)) {
      // Only credential-carrier response headers are app-issued secrets. Framing / security policy headers
      // (`x-permitted-cross-domain-policies: none`, `x-frame-options: DENY`, `content-type`) are public protocol
      // facts: as primary needles they would scrub every `none` / `DENY` / media type out of observations and drift
      // text (forging carrier labels) and fail the compile leak scan on ordinary recipe headers.
      if (!isRedactionCandidateHeader(name)) continue
      const token = tokenFor(`[header:${name.toLowerCase()}]`)
      if (name.toLowerCase() === 'set-cookie')
        builder.addCookieHeader(token, value, 'primary_credential', { isSetCookie: true })
      else builder.addHeader(token, name, value, 'primary_credential')
    }
    needles = builder.build()
  }

  const restore = (text: string): string =>
    text.replace(OPAQUE_TOKEN_RE, (token: string, index: string) => labels[Number(index)] ?? token)
  const exactOnly = (text: string): string => redactExactValues(text, needles, { minLength: 4 })
  const scrub = (text: string): string => restore(redact(exactOnly(text)))

  const leaks = (text: string): boolean => exactOnly(text) !== text

  return {
    observe(step, raw) {
      register(raw, raw.kind === 'completed' ? raw.headers : {})
      if (raw.kind === 'completed') steps.set(step.id, step)
      const view =
        raw.kind === 'completed'
          ? {
              stepId: step.id,
              kind: stepKindLabel(step),
              outcome: 'completed',
              status: raw.status,
              exitCode: raw.exitCode,
              headers: raw.headers,
              body: raw.body,
              recorded: true,
            }
          : {
              stepId: step.id,
              kind: stepKindLabel(step),
              outcome: 'drift',
              drift: raw.site,
              body: raw.body,
              recorded: false,
            }
      return scrub(JSON.stringify(view))
    },
    redact: scrub,
    redactExact: text => restore(exactOnly(text)),
    hasStep: id => steps.has(id),
    stepIds: () => [...steps.keys()],
    recordNeed(need) {
      declaredNeeds.push(need)
    },
    needs: () => declaredNeeds,
    compile(pin, draft, stepIds) {
      const selected = stepIds.map((id, i) => {
        const step = steps.get(id)
        if (!step)
          throw new SeedRecipeDriftError(
            'step',
            'RECIPE_SCHEMA_INVALID',
            `$.stepIds[${i}]`,
            'unknown recorded step id',
          )
        return step
      })
      const recipe = parseSeedRecipe({ version: 1, pin, ...draft, steps: selected })
      const recipeText = `${JSON.stringify(recipe, null, 2)}\n`
      const leakPath = firstStringPath(recipe, '$', leaks)
      if (leakPath !== null)
        throw new SeedRecipeDriftError(
          'secret_leak',
          'RECIPE_PLAINTEXT_SECRET_FORBIDDEN',
          leakPath,
          'a host-minted or app-issued value appears literally; use its $ref slot',
        )
      return { recipe, recipeText }
    },
    needleCount: () => needles.length,
  }
}

// ------------------------------------------------------------------------------------------------ SEEDING_NEEDS.md

function truncationNote(truncation: SeedNeedExcerptTruncation | null): string {
  if (truncation === null) return ''
  return ` … (truncated: first ${truncation.shownBytes} of ${truncation.lineBytes} bytes, ${truncation.budget})`
}

/** Renders `SEEDING_NEEDS.md` from verified needs; `null` when none were declared. Text is scrubbed by `scrub`. */
export function renderSeedingNeeds(
  needs: readonly SeedingNeed[],
  scrub: (text: string) => string,
): string | null {
  if (needs.length === 0) return null
  const sections = needs.map((need, i) =>
    [
      `## ${i + 1}. ${need.category}`,
      '',
      `- Evidence: \`${scrub(need.fileLine)}\``,
      `  > ${scrub(need.excerpt)}${truncationNote(need.excerptTruncation)}`,
      `- Reason: ${scrub(need.reason)}`,
      `- Unblock: ${scrub(need.unblockAction)}`,
    ].join('\n'),
  )
  return [
    '# SEEDING_NEEDS',
    '',
    'The synthesizer could not automate these prerequisites for seeding the local lab.',
    'Every entry is backed by `file:line` evidence read from the target source tree.',
    '',
    sections.join('\n\n'),
    '',
  ].join('\n')
}
