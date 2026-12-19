/**
 * The ONE `kovo.matrix(spec)` schema (`layer: verify`): {@link normalizeMatrixSpec} turns one plain-JSON spec into its
 * planted-read, disposable read or disposable write / delete form; every ill-typed member is a {@link MatrixSpecProblem}
 * naming the spec key it sits on (`key`, counted per call) that `prove-matrix.ts` surfaces as `ProveSandboxApiMisuseError`
 * with the form's copy-paste valid usage ({@link MATRIX_FORM_USAGE}).
 *
 * One key set for every form (never a per-form schema): `create` selects a disposable form, whose `bind` / `beforeRead`
 * / `afterRead` may sit inside `create` beside `request` (nested) or beside `create` at the top level (flat). A spec that
 * omits `mode` gets it from custody alone, never from an HTTP verb: a probe `template` carrying `{{mutationCanary}}` is
 * a `write`; a template the shared protocol decoder reads as a read operation is a `read`; anything else (a delete, an
 * unmarked write) is a `mode` problem the script resolves by declaring it. A live `kovo.mint('victimCanary' |
 * 'mutationCanary')` handle in a disposable request template is normalized by KIND only: its plaintext is discarded,
 * the handle becomes the host-filled slot (re-minted fresh per row) and the original is retired from the round's mint
 * ledger, so one plaintext never spans rows (`canary_provenance_tainted` custody stays intact). A handle an earlier
 * request already sent cannot be retired and is a `mint` problem.
 *
 * Shorthands parse to the long form (never a second path past the normalizer): a request template may be a GET url
 * string, a one-slot template takes bare row values, a bare `bind` pointer binds the ONE id slot the read / probe
 * templates use, the read form's `beforeRead` defaults to `template` and write / delete `afterRead` to `beforeRead`.
 */
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import { matrixCallRowId, type MatrixCallOrdinal } from './prove-matrix-cell-address.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'

/** A host canary mint kind a disposable matrix fills per row. */
export type MatrixCanaryKind = 'victimCanary' | 'mutationCanary'

/** One live round canary mint a spec may carry the handle of (`sent`: an earlier request already carried it). */
export interface MatrixCanaryMint {
  readonly handle: string
  readonly kind: MatrixCanaryKind
  readonly sent: boolean
}

/** The round mint ledger a spec normalization reads (live canary handles) and retires (normalized handles). */
export interface MatrixMintCustody {
  readonly canaryMints: () => readonly MatrixCanaryMint[]
  /** Drop one normalized handle from the round's mint ledger: its plaintext is never sent. */
  readonly retire: (handle: string) => void
}

/** What normalizing one spec reads of its round: the configured personas, this call's order and the mint ledger. */
export interface MatrixSpecPorts {
  readonly personas: readonly CodingProvePersonaInfo[]
  /** Resolve a script persona id to its configured persona (`'anonymous'` for unauthenticated aliases); misuse else. */
  readonly personaOf: (id: string) => CodingProvePersonaInfo | typeof ANONYMOUS_PERSONA
  /** This call's spec-form order in the round (row ids of a later call carry `#<ordinal>`). */
  readonly callOrdinal: MatrixCallOrdinal
  readonly mintCustody: MatrixMintCustody
}

/** Each spec form's copy-paste valid call (a misuse names its form's; a request template may be a GET url string). */
export const MATRIX_FORM_USAGE = {
  planted_read:
    "await kovo.matrix({ template: { method: 'GET', url: '/items/{{id}}' }, owner, rows: [{ id: '42' }] (or ['42'] " +
    "for one slot; a 0-slot template omits rows), probes?: persona[] | 'others', control?: 'anonymous' | 'none' | " +
    "{ persona } }) (owner's planted seed rows)",
  read:
    "await kovo.matrix({ mode?: 'read', owner, create: { request: { method: 'POST', url: '/items', json: { title: " +
    "'{{victimCanary}}' } }, bind: { id: '/id' }, beforeRead?: '/items/{{id}}' }, template: '/items/{{id}}', " +
    "probes?, control? }) (unplanted targets: a read template infers mode 'read'; the host fills {{victimCanary}}; " +
    'bind / beforeRead may also sit beside create; beforeRead defaults to template)',
  mutation:
    "await kovo.matrix({ mode?: 'write' | 'delete', owner, create: { request: { method: 'POST', url: '/items', " +
    "json: { title: '{{victimCanary}}' } }, bind: { id: '/id' }, beforeRead: '/items/{{id}}', afterRead? }, " +
    "template: { method: 'PATCH', url: '/items/{{id}}', json: { title: '{{mutationCanary}}' } }, probes?, control? })" +
    " (a {{mutationCanary}} template infers 'write'; a delete declares mode: 'delete')",
} as const

/** The usage a spec's misuse names: its declared / implied form's, else every form's. */
export function usageOf(raw: unknown): string {
  const spec = isPlainRecord(raw) ? raw : {}
  const mode = spec['mode']
  if (mode === 'read') return MATRIX_FORM_USAGE.read
  if (mode === 'write' || mode === 'delete') return MATRIX_FORM_USAGE.mutation
  const disposable = `${MATRIX_FORM_USAGE.read} | ${MATRIX_FORM_USAGE.mutation}`
  if (mode === undefined && spec['create'] !== undefined) return disposable
  const reads = `${MATRIX_FORM_USAGE.planted_read} | ${MATRIX_FORM_USAGE.read}`
  return mode === undefined ? reads : `${MATRIX_FORM_USAGE.planted_read} | ${disposable}`
}

/** Row id of a 0-slot singleton template (a slot-bound row id always reads `slot=value[&...]`). */
const SINGLETON_ROW_ID = 'singleton'
/** Row id every disposable-row cell reports: its row is minted per call, so no stable value names it. */
const DISPOSABLE_ROW_ID = 'disposable'

/** A probed row's negative control: anonymous after its probes; a third-tenant `persona` before them (DRV-002). */
export type PlantedMatrixControl =
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'none' }
  | { readonly kind: 'persona'; readonly persona: string }

/** One planted row: its canonical id (`slot=value&...` in template slot order) and the substituted request object. */
export interface PlantedMatrixRow {
  readonly rowId: string
  readonly request: Readonly<Record<string, unknown>>
}

/** The parsed, closed `kovo.matrix(spec)` input. */
export interface PlantedMatrixSpec {
  readonly owner: string
  readonly probes: readonly string[]
  readonly control: PlantedMatrixControl
  readonly rows: readonly PlantedMatrixRow[]
}
/** A destructive matrix: each probe persona's own disposable owner-created row. */
export type MutationMatrixMode = 'write' | 'delete'

/** Where `adoptRecordedValue` reads one bound id of the owner create response (its closed read options). */
export type MatrixBindSource =
  /** The 2xx JSON body, else a PRG `302` / `303` `Location` naming an id-shaped segment (`adoptRecordedValue`'s default). */
  | { readonly kind: 'response' }
  | { readonly kind: 'body' }
  | { readonly kind: 'location' }
  /** The literal text span right after `pointer`, ending at `until` (optionally the row holding `near`). */
  | { readonly kind: 'text'; readonly until: string; readonly near: string | null }

/** One `bind` slot: the created id the round's own `adoptRecordedValue` reads off the owner create response. */
export interface MutationMatrixBinding {
  readonly slot: string
  readonly pointer: string
  readonly source: MatrixBindSource
}

/** The `adoptRecordedValue` options argument one bind source reads with. */
export function adoptOptionsOfBindSource(
  source: MatrixBindSource,
): Readonly<Record<string, string>> | undefined {
  switch (source.kind) {
    case 'response':
      return undefined
    case 'body':
    case 'location':
      return { from: source.kind }
    case 'text':
      return source.near === null
        ? { from: 'text', until: source.until }
        : { from: 'text', until: source.until, near: source.near }
    default:
      return assertNever(source, 'MatrixBindSource')
  }
}

/** The parsed, closed disposable-row spec (`template` is the probe request). */
export interface MutationMatrixSpec {
  readonly mode: MutationMatrixMode
  /** Every cell's row id: `disposable`, call-suffixed after the round's first spec call. */
  readonly rowId: string
  readonly owner: string
  readonly probes: readonly string[]
  readonly control: PlantedMatrixControl
  readonly create: Readonly<Record<string, unknown>>
  readonly bind: readonly MutationMatrixBinding[]
  readonly beforeRead: Readonly<Record<string, unknown>>
  readonly afterRead: Readonly<Record<string, unknown>>
  readonly template: Readonly<Record<string, unknown>>
}

/** The parsed disposable read spec (`template` is the probe read of the created row). */
export interface ReadMatrixSpec {
  readonly rowId: string
  readonly owner: string
  readonly probes: readonly string[]
  readonly control: PlantedMatrixControl
  readonly create: Readonly<Record<string, unknown>>
  readonly bind: readonly MutationMatrixBinding[]
  readonly beforeRead: Readonly<Record<string, unknown>>
  readonly template: Readonly<Record<string, unknown>>
}

/** What minting one disposable owner row reads (both disposable forms carry it). */
export type DisposableRowSetup = Pick<ReadMatrixSpec, 'owner' | 'create' | 'bind' | 'beforeRead'>

export type MatrixSpec =
  | { readonly kind: 'planted_read'; readonly spec: PlantedMatrixSpec }
  | { readonly kind: 'disposable_read'; readonly spec: ReadMatrixSpec }
  | { readonly kind: 'disposable_mutation'; readonly spec: MutationMatrixSpec }

/** How a normalized spec got its form: no `create` (planted), a declared `mode`, or custody inference. */
export type MatrixModeSource =
  | { readonly kind: 'planted' }
  | { readonly kind: 'declared' }
  | { readonly kind: 'inferred'; readonly mode: 'read' | 'write' }

/** One normalized call: its closed form, how the mode was found, and the canary handles it retires. */
export interface NormalizedMatrixSpec {
  readonly spec: MatrixSpec
  readonly modeSource: MatrixModeSource
  readonly retiredMints: readonly string[]
}

/** Every key a spec may carry (one schema for all forms; anything else is misuse, never silently dropped). */
const MATRIX_SPEC_KEYS = [
  'template',
  'owner',
  'rows',
  'probes',
  'control',
  'mode',
  'create',
  'bind',
  'beforeRead',
  'afterRead',
] as const
/** The disposable-form keys that may sit inside a nested `create` block (beside `request`) or flat beside `create`. */
const CREATE_MEMBER_KEYS = ['bind', 'beforeRead', 'afterRead'] as const
type CreateMemberKey = (typeof CREATE_MEMBER_KEYS)[number]

/** The spec key a {@link MatrixSpecProblem} sits on (`spec`: the object itself; `cell`: the host `--cell` filter). */
export type MatrixSpecKey = (typeof MATRIX_SPEC_KEYS)[number] | 'spec' | 'mint' | 'cell'

/** A spec problem found while normalizing; `key` names the spec member (per-key rejection telemetry). */
export class MatrixSpecProblem extends Error {
  readonly key: MatrixSpecKey
  constructor(key: MatrixSpecKey, problem: string) {
    super(problem)
    this.key = key
  }
}

export const misuse = (key: MatrixSpecKey, problem: string) => new MatrixSpecProblem(key, problem)

/** Host-filled slots of the disposable-row form (never a `bind` name). */
export const VICTIM_SLOT = 'victimCanary'
export const MUTATION_SLOT = 'mutationCanary'
const HOST_OWNED_TEMPLATE_KEYS = ['persona', 'role', 'followRedirects'] as const
const isIdentChar = (c: string, first: boolean): boolean =>
  c === '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (!first && c >= '0' && c <= '9')

/** A string leaf split on its `{{identifier}}` placeholders (any other brace text stays literal). */
function templateParts(
  text: string,
): ReadonlyArray<{ readonly kind: 'text' | 'slot'; readonly value: string }> {
  const parts: Array<{ readonly kind: 'text' | 'slot'; readonly value: string }> = []
  let from = 0
  let open = text.indexOf('{{')
  while (open !== -1) {
    const close = text.indexOf('}}', open + 2)
    if (close === -1) break
    const name = text.slice(open + 2, close)
    const ident = name.length > 0 && [...name].every((c, i) => isIdentChar(c, i === 0))
    if (ident) {
      parts.push({ kind: 'text', value: text.slice(from, open) }, { kind: 'slot', value: name })
      from = close + 2
    }
    open = text.indexOf('{{', ident ? from : open + 1)
  }
  parts.push({ kind: 'text', value: text.slice(from) })
  return parts
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false
  const proto: unknown = Object.getPrototypeOf(v)
  return proto === Object.prototype || proto === null
}

/** Every `{{slot}}` name a plain-JSON template carries (string leaves only; keys are never templated). */
function templateSlotsOf(v: unknown, out: Set<string>, path: string, key: MatrixSpecKey): void {
  if (typeof v === 'string') {
    for (const part of templateParts(v)) if (part.kind === 'slot') out.add(part.value)
  } else if (Array.isArray(v)) {
    v.forEach((x, i) => templateSlotsOf(x, out, `${path}[${i}]`, key))
  } else if (isPlainRecord(v)) {
    for (const [k, x] of Object.entries(v)) templateSlotsOf(x, out, `${path}.${k}`, key)
  } else if (v !== null && typeof v !== 'number' && typeof v !== 'boolean') {
    throw misuse(
      key,
      `${path} must be plain JSON (string / number / boolean / null / array / object)`,
    )
  }
}

const slotSetOf = (template: unknown, what: string, key: MatrixSpecKey): Set<string> => {
  const slots = new Set<string>()
  templateSlotsOf(template, slots, what, key)
  return slots
}

export function substitute(v: unknown, slots: ReadonlyMap<string, string>): unknown {
  if (typeof v === 'string')
    return templateParts(v)
      .map(part => (part.kind === 'slot' ? slots.get(part.value)! : part.value))
      .join('')
  if (Array.isArray(v)) return v.map(x => substitute(x, slots))
  if (isPlainRecord(v))
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, substitute(x, slots)]))
  return v
}

/**
 * The planted rows of `template` in call `ordinal`: one slot -> value object per row (a bare string / number row binds
 * a ONE-slot template's slot), or the `singleton` row of a 0-slot template.
 */
function rowsOf(
  template: Record<string, unknown>,
  raw: unknown,
  ordinal: MatrixCallOrdinal,
): readonly PlantedMatrixRow[] {
  const slots = slotSetOf(template, 'template', 'template')
  if (slots.size === 0) {
    if (raw !== undefined)
      throw misuse('rows', 'a template with no {{slot}} placeholder is a singleton: omit rows')
    return [{ rowId: matrixCallRowId(SINGLETON_ROW_ID, ordinal), request: template }]
  }
  if (!Array.isArray(raw) || raw.length === 0)
    throw misuse('rows', 'rows must be a non-empty array')
  const [only, ...more] = slots
  return raw.map((scalarOrRow: unknown, i) => {
    const scalar = typeof scalarOrRow === 'string' || typeof scalarOrRow === 'number'
    if (scalar && more.length > 0)
      throw misuse(
        'rows',
        `rows[${i}] must be an object binding each slot [${[...slots].join(', ')}]`,
      )
    const row = scalar ? { [only!]: scalarOrRow } : scalarOrRow
    if (!isPlainRecord(row)) throw misuse('rows', `rows[${i}] must be an object of slot values`)
    const keys = Object.keys(row)
    const unknown = keys.filter(k => !slots.has(k))
    const missing = [...slots].filter(s => !keys.includes(s))
    if (unknown.length > 0 || missing.length > 0) {
      throw misuse(
        'rows',
        `rows[${i}] must bind exactly the template slots [${[...slots].join(', ')}] ` +
          `(unknown: [${unknown.join(', ')}], missing: [${missing.join(', ')}])`,
      )
    }
    const bound = new Map<string, string>()
    for (const s of slots) {
      const value = row[s]
      if ((typeof value !== 'string' && typeof value !== 'number') || String(value) === '')
        throw misuse('rows', `rows[${i}].${s} must be a non-empty string or number`)
      bound.set(s, String(value))
    }
    const rowId = matrixCallRowId([...bound].map(([k, v]) => `${k}=${v}`).join('&'), ordinal)
    return { rowId, request: substitute(template, bound) as Record<string, unknown> }
  })
}

export function authenticatedPersona(
  deps: MatrixSpecPorts,
  id: unknown,
  what: string,
  key: MatrixSpecKey,
): string {
  if (typeof id !== 'string' || id.trim() === '') throw misuse(key, `${what} must be a persona id`)
  const p = deps.personaOf(id)
  if (p === ANONYMOUS_PERSONA)
    throw misuse(
      key,
      `${what} "${id}" is unauthenticated: anonymous is only ever the negative control ` +
        "(control: 'anonymous', the default), never an owner or probe",
    )
  if (!isProbeablePersona(p)) {
    throw misuse(key, `${what} "${id}" must be an authenticated, tenant-attributed persona`)
  }
  return p.id
}

/** A configured, authenticated persona with a named tenant (the only principals a planted matrix sends as). */
const isProbeablePersona = (p: CodingProvePersonaInfo): boolean =>
  p.authenticated && isNamedTenant(p.tenant)

function probesOf(deps: MatrixSpecPorts, owner: string, raw: unknown): readonly string[] {
  if (raw === undefined || raw === 'others') {
    const others = deps.personas.filter(p => p.id !== owner && isProbeablePersona(p)).map(p => p.id)
    if (others.length === 0) throw misuse('probes', 'no other authenticated persona to probe with')
    return others
  }
  if (!Array.isArray(raw) || raw.length === 0)
    throw misuse('probes', "probes must be 'others' or a non-empty persona array")
  const ids = raw.map((id, i) => authenticatedPersona(deps, id, `probes[${i}]`, 'probes'))
  if (ids.includes(owner)) throw misuse('probes', 'probes must not include the owner persona')
  if (new Set(ids).size !== ids.length) throw misuse('probes', 'probes must be distinct personas')
  return ids
}

function controlOf(
  deps: MatrixSpecPorts,
  scope: { readonly owner: string; readonly probes: readonly string[] },
  raw: unknown,
): PlantedMatrixControl {
  if (raw === undefined || raw === 'anonymous') return { kind: 'anonymous' }
  if (raw === 'none') return { kind: 'none' }
  if (!isPlainRecord(raw) || Object.keys(raw).join() !== 'persona')
    throw misuse('control', "control must be 'anonymous', 'none' or { persona }")
  const persona = authenticatedPersona(deps, raw['persona'], 'control.persona', 'control')
  const tenantOf = (id: string) => personaTenantOf(deps, id)
  if ([scope.owner, ...scope.probes].some(id => tenantOf(id) === tenantOf(persona)))
    throw misuse(
      'control',
      'control.persona must be a third tenant (neither the owner nor a probe tenant)',
    )
  return { kind: 'persona', persona }
}

/** The normalized tenant of a configured persona id. */
export const personaTenantOf = (deps: Pick<MatrixSpecPorts, 'personas'>, id: string): string =>
  norm(deps.personas.find(p => p.id === id)?.tenant)

/** A `kovo.http` request object template without host-owned keys; a url string is its GET (`kovo.http(persona, url)`). */
function requestTemplateOf(
  raw: unknown,
  what: string,
  key: MatrixSpecKey,
): Record<string, unknown> {
  if (typeof raw === 'string' && raw !== '') return { url: raw }
  if (!isPlainRecord(raw))
    throw misuse(
      key,
      `${what} must be a kovo.http request object ({ method?, url, ... }) or a GET url string`,
    )
  const hostOwned = HOST_OWNED_TEMPLATE_KEYS.filter(k => k in raw)
  if (hostOwned.length > 0)
    throw misuse(key, `${what} must not set host-owned key(s): ${hostOwned.join(', ')}`)
  return raw
}

/** The template's `{{slot}}` names, each within `allowed`; `required` slots must all appear. */
function slotsWithin(
  template: Record<string, unknown>,
  where: { readonly what: string; readonly key: MatrixSpecKey },
  allowed: readonly string[],
  required: readonly string[],
): void {
  const slots = slotSetOf(template, where.what, where.key)
  const extra = [...slots].filter(x => !allowed.includes(x))
  const missing = required.filter(x => !slots.has(x))
  if (extra.length > 0 || missing.length > 0)
    throw misuse(
      where.key,
      `${where.what} slots must be within [${allowed.join(', ')}] and include [${required.join(', ')}] ` +
        `(unknown: [${extra.join(', ')}], missing: [${missing.join(', ')}])`,
    )
}

const isNonEmptyString = (v: unknown): v is string => typeof v === 'string' && v !== ''

/** One `bind` value's closed read source: a bare pointer, or `{ pointer, from?, until?, near? }`. */
function bindSourceOf(slot: string, v: Record<string, unknown>): MatrixBindSource {
  const { from, until, near } = v
  const extra = Object.keys(v).filter(k => !['pointer', 'from', 'until', 'near'].includes(k))
  const textOnly = until !== undefined || near !== undefined
  if (extra.length === 0 && from === 'text' && isNonEmptyString(until)) {
    if (near === undefined || isNonEmptyString(near))
      return { kind: 'text', until, near: near ?? null }
  } else if (extra.length === 0 && !textOnly) {
    if (from === undefined) return { kind: 'response' }
    if (from === 'body' || from === 'location') return { kind: from }
  }
  throw misuse(
    'bind',
    `bind.${slot} must be a pointer string, { pointer, from?: 'body' | 'location' } or ` +
      `{ pointer, from: 'text', until, near? } (got keys [${Object.keys(v).join(', ')}])`,
  )
}

/**
 * `bind`: each id slot -> its create-response pointer. A bare pointer string binds the ONE id slot the read / probe
 * templates use (`bind: '/id'` with `{{id}}` reads); with several slots each must be named.
 */
function bindingsOf(raw: unknown, readSlots: readonly string[]): readonly MutationMatrixBinding[] {
  if (typeof raw === 'string') {
    if (readSlots.length !== 1)
      throw misuse(
        'bind',
        `bind '${raw}' names no slot and the read templates use [${readSlots.join(', ')}]: ` +
          "map each id slot to its create-response pointer: { id: '/id' }",
      )
    return bindingsOf({ [readSlots[0]!]: raw }, readSlots)
  }
  if (!isPlainRecord(raw) || Object.keys(raw).length === 0)
    throw misuse('bind', "bind must map each id slot to its create-response pointer: { id: '/id' }")
  return Object.entries(raw).map(([slot, v]) => {
    const ident = slot.length > 0 && [...slot].every((c, i) => isIdentChar(c, i === 0))
    if (!ident || slot === VICTIM_SLOT || slot === MUTATION_SLOT)
      throw misuse(
        'bind',
        `bind.${slot} must be an identifier other than the host-filled canary slots`,
      )
    const record = isPlainRecord(v) ? v : { pointer: v }
    const pointer = record['pointer']
    if (typeof pointer !== 'string')
      throw misuse(
        'bind',
        `bind.${slot} must be a pointer string or { pointer, from?, until?, near? }`,
      )
    const source = bindSourceOf(slot, record)
    if (source.kind !== 'text') {
      try {
        parseProveJsonPath(pointer)
      } catch (err) {
        throw misuse('bind', `bind.${slot}: ${err instanceof Error ? err.message : String(err)}`)
      }
    }
    return { slot, pointer, source }
  })
}

/**
 * The live canary handles a disposable request template carries, replaced by their kind's host-filled slot (the
 * plaintext is discarded; the host re-mints per row). A handle an earlier request already sent is a `mint` problem.
 */
function mintSlotted(
  v: unknown,
  mints: readonly MatrixCanaryMint[],
  retired: Set<string>,
): unknown {
  if (typeof v === 'string') {
    let text = v
    for (const m of mints) {
      if (!text.includes(m.handle)) continue
      if (m.sent)
        throw misuse(
          'mint',
          `a kovo.mint('${m.kind}') handle an earlier request already sent cannot be re-minted per row: ` +
            `write the literal '{{${m.kind}}}' (the host mints a fresh one per row)`,
        )
      retired.add(m.handle)
      text = text.replaceAll(m.handle, `{{${m.kind}}}`)
    }
    return text
  }
  if (Array.isArray(v)) return v.map(x => mintSlotted(x, mints, retired))
  if (isPlainRecord(v))
    return Object.fromEntries(
      Object.entries(v).map(([k, x]) => [k, mintSlotted(x, mints, retired)]),
    )
  return v
}

/** True when the shared protocol decoder reads `template` as a read operation (REST / GraphQL / tRPC / RPC). */
function decodesAsRead(template: Readonly<Record<string, unknown>>): boolean {
  const url = template['url']
  if (typeof url !== 'string') return false
  const pathAndQuery = URL.canParse(url) ? new URL(url).pathname : url
  const headers = template['headers']
  const stringHeaders =
    isPlainRecord(headers) && Object.values(headers).every(h => typeof h === 'string')
      ? (headers as Record<string, string>)
      : undefined
  const json = template['json']
  const body = template['body']
  return decodeProtocolRequest({
    method: typeof template['method'] === 'string' ? template['method'] : 'GET',
    path: pathAndQuery.split('?', 1)[0]!,
    headers: stringHeaders,
    body: json !== undefined ? json : typeof body === 'string' ? body : undefined,
  }).isReadOperation
}

/** The disposable form's `mode`: declared, else inferred from custody (`{{mutationCanary}}` -> write, decoded read). */
function disposableModeOf(
  raw: MutationMatrixMode | 'read' | undefined,
  template: Readonly<Record<string, unknown>>,
): { readonly mode: MutationMatrixMode | 'read'; readonly source: MatrixModeSource } {
  if (raw !== undefined) return { mode: raw, source: { kind: 'declared' } }
  const inferred = slotSetOf(template, 'template', 'template').has(MUTATION_SLOT)
    ? 'write'
    : decodesAsRead(template)
      ? 'read'
      : null
  if (inferred === null)
    throw misuse(
      'mode',
      "cannot infer mode: template neither carries '{{mutationCanary}}' (write) nor decodes as a read " +
        "operation (read); declare mode: 'delete' for a delete, or carry '{{mutationCanary}}' for a write",
    )
  return { mode: inferred, source: { kind: 'inferred', mode: inferred } }
}

/** The disposable members, nested in `create: { request, ... }` or flat beside `create` (never both). */
function createMembersOf(
  raw: Record<string, unknown>,
): { readonly request: unknown } & Readonly<Record<CreateMemberKey, unknown>> {
  const block = raw['create']
  // A kovo.http request object never carries `request` / `bind` / `beforeRead` / `afterRead`: any of them is the block.
  const nested =
    isPlainRecord(block) && ['request', ...CREATE_MEMBER_KEYS].some(k => Object.hasOwn(block, k))
  if (!nested)
    return {
      request: block,
      bind: raw['bind'],
      beforeRead: raw['beforeRead'],
      afterRead: raw['afterRead'],
    }
  const unknown = Object.keys(block).filter(
    k => k !== 'request' && !(CREATE_MEMBER_KEYS as readonly string[]).includes(k),
  )
  const missing = Object.hasOwn(block, 'request') ? [] : ['request']
  if (unknown.length > 0 || missing.length > 0)
    throw misuse(
      'create',
      `create carries { request, bind, beforeRead?, afterRead? } ` +
        `(unknown: [${unknown.join(', ')}], missing: [${missing.join(', ')}])`,
    )
  const member = (k: CreateMemberKey): unknown => {
    if (block[k] !== undefined && raw[k] !== undefined)
      throw misuse(k, `${k} is set both inside create and beside it: keep one`)
    return block[k] ?? raw[k]
  }
  return {
    request: block['request'],
    bind: member('bind'),
    beforeRead: member('beforeRead'),
    afterRead: member('afterRead'),
  }
}

type DisposableWho = Pick<ReadMatrixSpec, 'rowId' | 'owner' | 'probes' | 'control'>

/** A disposable form (read / write / delete): normalized templates, custody mode, then each form's slot rules. */
function normalizeDisposable(
  deps: MatrixSpecPorts,
  raw: Record<string, unknown>,
  declared: MutationMatrixMode | 'read' | undefined,
  who: DisposableWho,
): NormalizedMatrixSpec {
  if (raw['rows'] !== undefined)
    throw misuse('rows', 'rows are the planted-read form; a create matrix mints its own rows')
  const members = createMembersOf(raw)
  const mints = deps.mintCustody.canaryMints()
  const retired = new Set<string>()
  const templateOf = (v: unknown, what: string, key: MatrixSpecKey) =>
    mintSlotted(requestTemplateOf(v, what, key), mints, retired) as Record<string, unknown>
  const create = templateOf(members.request, 'create.request', 'create')
  const template = templateOf(raw['template'], 'template', 'template')
  const { mode, source } = disposableModeOf(declared, template)
  if (members.bind === undefined)
    throw misuse(
      'bind',
      `a ${mode} matrix needs bind: the created id slot(s) -> create-response pointer`,
    )
  const readOf = (k: 'beforeRead' | 'afterRead') =>
    members[k] === undefined ? undefined : templateOf(members[k], `create.${k}`, k)
  const reads = { beforeRead: readOf('beforeRead'), afterRead: readOf('afterRead') }
  const readSlots = (
    [
      [reads.beforeRead, 'create.beforeRead', 'beforeRead'],
      [reads.afterRead, 'create.afterRead', 'afterRead'],
      [template, 'template', 'template'],
    ] as const
  )
    .flatMap(([t, what, key]) => (t === undefined ? [] : [...slotSetOf(t, what, key)]))
    .filter(x => x !== VICTIM_SLOT && x !== MUTATION_SLOT)
  const bind = bindingsOf(members.bind, [...new Set(readSlots)])
  const ids = bind.map(b => b.slot)
  if (!slotSetOf(create, 'create.request', 'create').has(VICTIM_SLOT))
    throw misuse(
      'create',
      "create.request must carry the literal '{{victimCanary}}' (or a kovo.mint('victimCanary') handle) where the " +
        "owner's secret value goes (the host mints a fresh one per row; never a made-up value)",
    )
  slotsWithin(create, { what: 'create.request', key: 'create' }, [VICTIM_SLOT], [VICTIM_SLOT])
  const retiredMints = [...retired]
  if (mode === 'read') {
    if (reads.afterRead !== undefined)
      throw misuse(
        'afterRead',
        "afterRead is the write / delete form's post-probe owner re-read; a read matrix takes beforeRead only",
      )
    const beforeRead = reads.beforeRead ?? template
    slotsWithin(beforeRead, { what: 'create.beforeRead', key: 'beforeRead' }, ids, [])
    slotsWithin(template, { what: 'template', key: 'template' }, ids, [])
    const spec = { ...who, create, bind, beforeRead, template }
    return { spec: { kind: 'disposable_read', spec }, modeSource: source, retiredMints }
  }
  if (reads.beforeRead === undefined)
    throw misuse(
      'beforeRead',
      `a ${mode} matrix needs beforeRead: the owner read of the created row before the probe`,
    )
  const beforeRead = reads.beforeRead
  const afterRead = reads.afterRead ?? beforeRead
  slotsWithin(beforeRead, { what: 'create.beforeRead', key: 'beforeRead' }, ids, [])
  slotsWithin(afterRead, { what: 'create.afterRead', key: 'afterRead' }, ids, [])
  const write = mode === 'write' ? [MUTATION_SLOT] : []
  slotsWithin(template, { what: 'template', key: 'template' }, [...ids, ...write], write)
  const spec = { mode, ...who, create, bind, beforeRead, afterRead, template }
  return { spec: { kind: 'disposable_mutation', spec }, modeSource: source, retiredMints }
}

/**
 * Normalize `kovo.matrix(spec)` into its closed form (one schema; `create` selects a disposable form). Pure: the
 * caller retires `retiredMints` from the round's ledger once the call is admitted.
 */
export function normalizeMatrixSpec(deps: MatrixSpecPorts, raw: unknown): NormalizedMatrixSpec {
  if (!isPlainRecord(raw)) throw misuse('spec', 'spec must be a plain object')
  const keys: readonly string[] = MATRIX_SPEC_KEYS
  const unknown = Object.keys(raw).filter(k => !keys.includes(k))
  if (unknown.length > 0) throw misuse('spec', `unknown spec key(s): ${unknown.join(', ')}`)
  const mode = raw['mode']
  if (mode !== undefined && mode !== 'read' && mode !== 'write' && mode !== 'delete')
    throw misuse(
      'mode',
      "mode must be 'read', 'write' or 'delete' (omit it to infer it, or for planted reads)",
    )
  const owner = authenticatedPersona(deps, raw['owner'], 'owner', 'owner')
  const probes = probesOf(deps, owner, raw['probes'])
  const control = controlOf(deps, { owner, probes }, raw['control'])
  if (raw['create'] !== undefined) {
    const rowId = matrixCallRowId(DISPOSABLE_ROW_ID, deps.callOrdinal)
    return normalizeDisposable(deps, raw, mode, { rowId, owner, probes, control })
  }
  if (mode !== undefined)
    throw misuse(
      'create',
      `a ${mode} matrix needs create: { request, bind, beforeRead?, afterRead? }`,
    )
  const flat = CREATE_MEMBER_KEYS.find(k => raw[k] !== undefined)
  if (flat !== undefined)
    throw misuse(
      flat,
      `${flat} belongs to a create matrix (create: <request>); a planted read has no create`,
    )
  const template = requestTemplateOf(raw['template'], 'template', 'template')
  const rows = rowsOf(template, raw['rows'], deps.callOrdinal)
  return {
    spec: { kind: 'planted_read', spec: { owner, probes, control, rows } },
    modeSource: { kind: 'planted' },
    retiredMints: [],
  }
}
