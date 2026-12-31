/** Persona credential/login configuration schemas and the public persona view. */
import { z } from 'zod'
import { id, shortText } from './primitives.ts'
import { scopedAssetOrigin } from './project-inputs.ts'

// RFC 9110 tchar, with the persona field-name length limit and escaping for HTML pattern's v flag.
export const HTTP_HEADER_NAME_PATTERN = "[!#$%&'*+\\-.^_`\\|~0-9A-Za-z]{1,64}"
export const httpHeaderNameSchema = z
  .string()
  .regex(new RegExp(`^${HTTP_HEADER_NAME_PATTERN}$`, 'v'))

export const personaHandle = z
  .string()
  .trim()
  .regex(/^[a-z0-9][a-z0-9_-]{0,47}$/)

export const personaAuthKinds = ['login', 'cookie', 'bearer', 'header'] as const
export type PersonaAuthKind = (typeof personaAuthKinds)[number]

/**
 * The three universal persona login adapters: `browser_session` (headless-Chromium login, or a captured browser
 * session), `json` (headless JSON API login), and `imported` (operator-imported cookie/token custody).
 */
export const personaLoginAdapters = ['browser_session', 'json', 'imported'] as const
export type PersonaLoginAdapter = (typeof personaLoginAdapters)[number]

/** Login session refresh cadence bounds (seconds): operator config and credential-derived (`exp`) cadences alike. */
export const personaRefreshIntervalSec = Object.freeze({ min: 10, max: 3600 })

/** Persisted pre-universal adapter ids and the universal adapter each one maps onto (read-time migration). */
const legacyPersonaLoginAdapters: Readonly<Record<string, PersonaLoginAdapter>> = Object.freeze({
  auto: 'browser_session',
  form: 'browser_session',
  oidc: 'browser_session',
  clerk: 'browser_session',
  supabase: 'browser_session',
  clerk_client: 'imported',
})

/**
 * Deterministic adapter migration: a universal id passes through, a persisted legacy id maps onto its universal
 * adapter, an absent id is `browser_session`, and anything else is `null` (callers fail closed).
 */
export function canonicalPersonaLoginAdapter(raw: unknown): PersonaLoginAdapter | null {
  if (raw === undefined || raw === null) return 'browser_session'
  if (typeof raw !== 'string') return null
  const universal = personaLoginAdapters.find(adapter => adapter === raw)
  if (universal) return universal
  return Object.hasOwn(legacyPersonaLoginAdapters, raw)
    ? (legacyPersonaLoginAdapters[raw] ?? null)
    : null
}

export const personaLoginUrl = z
  .string()
  .trim()
  .max(500)
  .transform((input, ctx) => {
    if (!input) return undefined
    try {
      const url = new URL(input)
      if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) {
        throw new Error()
      }
      return url.toString()
    } catch {
      ctx.addIssue({ code: 'custom', message: 'Enter a valid HTTP(S) login URL.' })
      return z.NEVER
    }
  })

/** A path Kovo prints later in a command: never one with a line break or another control character. */
export const isPrintablePath = (path: string): boolean => !/[\p{Cc}\p{Zl}\p{Zp}]/u.test(path)

/** The app path a sign-in check opens: one only a signed-in user gets, so it tells the account from a signed-out one. */
const personaVerifyPathSchema = z
  .string()
  .trim()
  .max(512)
  .refine(
    value => !value || (value.startsWith('/') && !value.startsWith('//')),
    'Verify path must start with "/".',
  )
  .refine(isPrintablePath, 'Verify path must not hold a line break or another control character.')
  .optional()

/**
 * A read-only `POST` a sign-in check sends instead of opening a page, for an app whose API takes no `GET` (tRPC, GraphQL,
 * RPC). The coding agent picks it from the app's source, and `readOnly` is its word that the request changes nothing: Kovo
 * cannot see that itself, so it refuses a request without it and records the word with every check that sent one.
 */
export const personaVerifyRequestSchema = z.object({
  method: z.literal('POST'),
  path: personaVerifyPathSchema
    .unwrap()
    .refine(
      value => value.length > 0 && !/[\t\r\n\\]/.test(value),
      'Verify path must start with "/".',
    ),
  body: z.string().refine(isJson, 'The verify body must be JSON.'),
  readOnly: z.literal(
    true,
    'A POST sign-in check must be marked read-only: Kovo sends it several times.',
  ),
})
export type PersonaVerifyRequest = z.output<typeof personaVerifyRequestSchema>

/** What a sign-in check asks the app: a page opened with `GET`, or the read-only `POST` a coding agent named. */
export type PersonaCheckRequest =
  | { readonly method: 'GET'; readonly path: string }
  | PersonaVerifyRequest

/**
 * The request saved with a persona, and the address of the app it is asked at. Without `origin` it is the persona's own
 * first one: so is every request an older Kovo saved.
 */
export type PersonaSavedRequest = PersonaCheckRequest & { readonly origin?: string }

function isJson(text: string): boolean {
  try {
    JSON.parse(text)
    return true
  } catch {
    return false
  }
}

/** A provider the lab's sign-in fake plays (`signIn` in `.kovo/lab.json`; `SignInKind` in `packages/cli/src/lab-idp.mjs`). */
const labIdpKinds = ['google', 'microsoft', 'oidc', 'auth0'] as const
export type LabIdpKind = (typeof labIdpKinds)[number]

/** Sign-ins without a password: the app mails the account a link to open, or a code to type (local labs only). */
const mailSignIns = ['mail-link', 'mail-code'] as const
export type MailSignIn = (typeof mailSignIns)[number]

/** The name a login persona types into the sign-in field. */
const personaSignInNames = ['email', 'username'] as const

/**
 * How a JSON login persona renews its session at `refreshUrl`: the RFC 6749 §6 form grant, a JSON `refresh_token` body,
 * or the session's own cookies with no body. Declared, never probed: a refresh token may be single-use.
 */
const personaRefreshGrantKinds = ['rfc6749_form', 'json_body', 'cookie_only'] as const

/**
 * How a JSON login's token is sent: under an `Authorization` scheme (RFC 9110 §11.4), or bare in a header of its own.
 * Absent: `Bearer`, or the scheme the app's own `401` challenge names. A header name is only ever declared, never guessed.
 */
const jsonTokenCarrierSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('authorization'), scheme: httpHeaderNameSchema }),
  z.object({ kind: z.literal('header'), name: httpHeaderNameSchema }),
])
export type JsonTokenCarrier = Readonly<z.output<typeof jsonTokenCarrierSchema>>

const personaLoginConfigFields = z.object({
  adapter: z.preprocess(
    raw => canonicalPersonaLoginAdapter(raw) ?? raw,
    z.enum(personaLoginAdapters),
  ),
  email: z
    .string()
    .trim()
    .max(320)
    .transform(v => v || undefined)
    .optional(),
  // What `email` holds: some apps sign in by username (absent on a persona stored before: see `personaSignsInWith`).
  signInWith: z.enum(personaSignInNames).optional(),
  // `sso`: the account signs in through the lab's sign-in provider, so Kovo follows the sign-in page's control that leads
  // there and never fills in a password form the page also has. A provider's name: only the control that leads to that one.
  // `mail-link` / `mail-code`: Kovo asks the page to mail the account, and opens the link or types the code from the lab's
  // own mail catcher. Absent: Kovo uses what the sign-in page offers.
  signInVia: z.enum(['sso', ...labIdpKinds, ...mailSignIns]).optional(),
  // Which link or code of that mail, when it offers several: a part of the link, or the words right before the code.
  mailHint: z.string().trim().min(1).max(200).optional(),
  // The account's role in its Clerk organization (`kovo persona add --clerk-role`), kept to add the account again as it was.
  clerkRole: z
    .string()
    .regex(/^org:[a-z0-9_]+$/)
    .optional(),
  loginUrl: personaLoginUrl.optional(),
  emailField: z.string().trim().min(1).max(64).optional(),
  passwordField: z.string().trim().min(1).max(64).optional(),
  tokenJsonPath: z.string().trim().min(1).max(160).optional(),
  tokenCarrier: jsonTokenCarrierSchema.optional(),
  refreshIntervalSec: z
    .number()
    .int()
    .min(personaRefreshIntervalSec.min)
    .max(personaRefreshIntervalSec.max)
    .optional(),
  // Optional public client key (e.g. Supabase anon/publishable key) or custom auth headers.
  apikey: z.string().trim().min(1).max(2048).optional(),
  apiKey: z.string().trim().min(1).max(2048).optional(),
  headers: z.record(httpHeaderNameSchema, z.string().trim().max(2048)).optional(),
  // Optional M2 session-hardening knobs (URLs/paths only — never tokens).
  refreshUrl: personaLoginUrl.optional(),
  refreshTokenJsonPath: z.string().trim().min(1).max(160).optional(),
  // The one wire format `refreshUrl` is sent (absent: `json_body`).
  refreshGrantKind: z.enum(personaRefreshGrantKinds).optional(),
  csrfPrefetchUrl: personaLoginUrl.optional(),
  // Optional browser_session verification & IdP allowlist hints (origins/paths only — never tokens).
  verifyOrigin: scopedAssetOrigin.optional(),
  verifyPath: personaVerifyPathSchema,
  idpOrigins: z.array(scopedAssetOrigin).max(32).optional(),
  // Optional non-secret JSON login body fields (e.g. tenant selector for multi-membership personas);
  // the email/password fields always win and can never be overridden by these.
  extraBodyFields: z
    .record(z.string().trim().min(1).max(64), z.union([z.string().trim().max(512), z.boolean()]))
    .optional(),
})

export const personaLoginConfigSchema = personaLoginConfigFields.superRefine((val, ctx) => {
  if (val.adapter !== 'imported' && !val.email) {
    ctx.addIssue({
      code: 'custom',
      path: ['email'],
      message: 'Email is required for password-based login adapters.',
    })
  }
  if (val.signInVia !== undefined && val.adapter !== 'browser_session') {
    ctx.addIssue({
      code: 'custom',
      path: ['signInVia'],
      message:
        'Only a browser sign-in can go through the lab sign-in provider or a mailed link or code.',
    })
  }
  if (val.refreshGrantKind !== undefined && val.refreshUrl === undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['refreshGrantKind'],
      message: 'A refresh grant kind needs the refresh URL it is sent to.',
    })
  }
  const byMail = isMailSignIn(val.signInVia)
  if (byMail && personaSignsInWith(val) !== 'email') {
    ctx.addIssue({
      code: 'custom',
      path: ['email'],
      message: 'An account that signs in by a mailed link or code needs its email address.',
    })
  }
  if (val.mailHint !== undefined && !byMail) {
    ctx.addIssue({
      code: 'custom',
      path: ['mailHint'],
      message: 'Only an account that signs in by a mailed link or code has a mail hint.',
    })
  }
})
export type PersonaLoginConfig = z.output<typeof personaLoginConfigSchema>

/**
 * Where an app sends a dead session, by what the operator recorded: a browser login's `loginUrl` is the sign-in page, a
 * JSON login's is the API its credentials are posted to. That is no page Kovo knows anything about, but an app that serves
 * its form and its credential POST on one URL still redirects to it.
 */
export function loginTargetsOf(
  config: Pick<PersonaLoginConfig, 'adapter' | 'loginUrl'> | null | undefined,
): { readonly loginUrl: string | undefined; readonly loginApiUrl: string | undefined } {
  const recorded = config?.loginUrl
  return canonicalPersonaLoginAdapter(config?.adapter) === 'json'
    ? { loginUrl: undefined, loginApiUrl: recorded }
    : { loginUrl: recorded, loginApiUrl: undefined }
}

/** Whether an account signs in with what the app mails it, and so has no password. */
export function isMailSignIn(via: PersonaLoginConfig['signInVia']): via is MailSignIn {
  return mailSignIns.some(kind => kind === via)
}

/**
 * Whether `email` holds an email address or a username. A persona stored without the kind (added with a username in
 * `--email`, or in the dashboard) signs in by email only when the name has the `@` every email address has. The CLI
 * reads stored personas the same way (`packages/cli/src/persona-scan.mjs`).
 */
export function personaSignsInWith(
  config: Pick<PersonaLoginConfig, 'email' | 'signInWith'>,
): (typeof personaSignInNames)[number] {
  return config.signInWith ?? (config.email?.includes('@') ? 'email' : 'username')
}

/**
 * Persona edit payload: an omitted key keeps the stored value, an explicit `null` (or an empty email) clears it.
 * The email-required rule is checked by the vault on the merged result.
 */
const personaLoginConfigPatchSchema = personaLoginConfigFields.extend({
  email: z
    .string()
    .trim()
    .max(320)
    .transform(v => v || null)
    .nullable()
    .optional(),
  loginUrl: personaLoginUrl.nullable().optional(),
  refreshUrl: personaLoginUrl.nullable().optional(),
  verifyPath: personaLoginConfigFields.shape.verifyPath.unwrap().nullable().optional(),
})
export type PersonaLoginConfigPatch = z.output<typeof personaLoginConfigPatchSchema>

/**
 * Typed verdict of a persona sign-in check (`testPersonaAuth`): `ok` signed in and differs from anonymous;
 * `inconclusive` could not be told apart from anonymous; `blocked` / `expired` per session-liveness detection;
 * `rejected` HTTP 401/403 or an explicit signed-out status; `failed` any other non-success response; `refused`
 * Kovo's credential origin policy refused the sign-in destination, so the secret never left the host (a policy
 * refusal, never evidence of a wrong secret); `rate_limited` the app or its identity provider throttled the check, which
 * says nothing about the credentials either.
 */
export type PersonaAuthTestOutcome =
  | 'ok'
  | 'inconclusive'
  | 'expired'
  | 'blocked'
  | 'rejected'
  | 'failed'
  | 'refused'
  | 'rate_limited'

/**
 * The last sign-in check of a persona (`testPersonaAuth`): only an account whose last check was `ok` counts as a
 * working test account. A page named for one check that refused only the persona's role leaves a last `ok` one in place,
 * and so does a check that could not tell.
 * `accountKeys` are digests of what the check attests about WHO signed in (the credential it
 * sent, and the user id the checked path answered): two personas sharing one are the same account.
 */
export interface PersonaSignInCheck {
  readonly outcome: PersonaAuthTestOutcome
  readonly path: string
  /** The address the check asked; absent on a check an older Kovo recorded, which is the persona's first one. */
  readonly origin?: string
  /** The check page's HTTP status, null when it was never opened; absent on a check an older Kovo recorded. */
  readonly status?: number | null
  /** The `POST` the check sent, with the agent's word that it is read-only; absent when it opened a page. */
  readonly request?: PersonaVerifyRequest
  readonly checkedAt: number
  readonly accountKeys: readonly string[]
  /**
   * The check (`undecidedCheckKey`) that stayed `inconclusive` right after a sign-in made for it. While it is the same, a new
   * sign-in would answer the same, so the next check reuses the session. Beside an `ok` outcome it is a later check, which
   * took nothing from the good one. Absent when there is none; a lab boot removes it.
   */
  readonly undecided?: string
}

/**
 * The retired per-persona canary marker count cap. Only sizes {@link PERSONA_CANARY_MARKERS_MAX_BYTES} so every
 * marker list the count cap ever accepted still validates; markers are no longer capped by count.
 */
const RETIRED_CANARY_MARKER_COUNT_CAP = 16
/** Worst-case UTF-8 bytes one UTF-16 code unit encodes to (a BMP code point; a surrogate pair is 4 bytes / 2 units). */
const UTF8_MAX_BYTES_PER_UTF16_UNIT = 3
const canaryMarkerMaxChars = shortText.maxLength
if (canaryMarkerMaxChars === null)
  throw new Error('shortText must declare a max length (canary byte ceiling).')

/**
 * Physical byte ceiling on one persona's canary markers (total UTF-8 bytes): the worst-case UTF-8 size of the retired
 * count envelope (`16 x shortText` = 7,680 bytes), so 24+ ordinary markers fit while the stored list stays bounded.
 * Registered in `src/server/run-safety-budgets.ts`.
 */
export const PERSONA_CANARY_MARKERS_MAX_BYTES =
  RETIRED_CANARY_MARKER_COUNT_CAP * canaryMarkerMaxChars * UTF8_MAX_BYTES_PER_UTF16_UNIT

/** Markers kept under {@link PERSONA_CANARY_MARKERS_MAX_BYTES}, how many were cut, and the input's total UTF-8 bytes. */
export interface PersonaCanaryByteCeilingResult {
  markers: string[]
  truncatedCount: number
  totalBytes: number
}

const canaryUtf8 = new TextEncoder()

/**
 * Keep the longest marker prefix whose total UTF-8 size fits {@link PERSONA_CANARY_MARKERS_MAX_BYTES}. Never silent:
 * `truncatedCount` counts every marker past the ceiling and `totalBytes` is the full input size.
 */
export function enforcePersonaCanaryByteCeiling(
  markers: readonly string[],
): PersonaCanaryByteCeilingResult {
  const kept: string[] = []
  let totalBytes = 0
  let truncatedCount = 0
  for (const marker of markers) {
    totalBytes += canaryUtf8.encode(marker).byteLength
    if (truncatedCount === 0 && totalBytes <= PERSONA_CANARY_MARKERS_MAX_BYTES) kept.push(marker)
    else truncatedCount += 1
  }
  return { markers: kept, truncatedCount, totalBytes }
}

/** Canary marker list bounded by total UTF-8 bytes; an over-ceiling list fails validation with its truncation counts. */
export const personaCanaryMarkers = z.array(shortText).superRefine((markers, ctx) => {
  const { truncatedCount, totalBytes } = enforcePersonaCanaryByteCeiling(markers)
  if (truncatedCount > 0) {
    ctx.addIssue({
      code: 'custom',
      message:
        `Canary markers total ${totalBytes} UTF-8 bytes, over the ${PERSONA_CANARY_MARKERS_MAX_BYTES}-byte ceiling; ` +
        `${truncatedCount} marker(s) would not fit.`,
    })
  }
})

/**
 * One declared FK edge of a planted row to the parent row the plant itself pinned it under (`fkCol` holds that parent
 * row's referenced value). Containment metadata only: an edge never credits its parent as a probe target without that
 * parent's own wire effect proof.
 */
const plantedFkEdge = z
  .object({ fkCol: shortText, parentTable: shortText, parentPkCol: shortText, parentPk: shortText })
  .strict()
export type PlantedFkEdge = z.infer<typeof plantedFkEdge>

/**
 * The host owner-FK walk outcome sealed into a custody row: `owned` (the lab `DbPlant` inserted it under the owner's own
 * FK parents, or seed adoption proved every owner-FK walk owned), or `owner_fk_foreign` (a walk reached another
 * tenant's anchor). Only an `owned` row is sealed custody ({@link sealedPlantedRowOf}); a foreign walk can never
 * masquerade as same-tenant ownership, and a custody row without this field is unattested and refused at parse.
 */
const plantedRowOwnerFkWalks = ['owned', 'owner_fk_foreign'] as const
export type PlantedRowOwnerFkWalk = (typeof plantedRowOwnerFkWalks)[number]

/**
 * Lossless host custody of one lab `DbPlant` row (C106 M2): its table, single primary-key column and value, the column
 * holding the planted marker, the declared FK edges to the parent rows the plant pinned it under, and the sealed
 * owner-FK walk outcome ({@link PlantedRowOwnerFkWalk}).
 */
const plantedRowCustodyShape = {
  table: shortText,
  pkCol: shortText,
  markerCol: shortText,
  pk: shortText,
  fkParents: z.array(plantedFkEdge),
  ownerFkWalk: z.enum(plantedRowOwnerFkWalks),
}
export type PlantedRowCustody = z.infer<z.ZodObject<typeof plantedRowCustodyShape>>

/**
 * A host-attested DB-plant row handle (lab `DbPlant`) of one planted marker plaintext: the full `PlantedRowCustody`
 * (lab-startup plants), or the legacy `{ table, pk }` handle older persona files / sidecars carry (no column custody;
 * read-mode compat only). The binding ledger seals a custody row for the kernel as the planted object's
 * last-resort id (`planted_row_custody`). Both variants are strict, so a custody row is never mistaken for legacy.
 */
export const personaPlantedRow = z.union([
  z.object({ plaintext: shortText, ...plantedRowCustodyShape }).strict(),
  z.object({ plaintext: shortText, table: shortText, pk: shortText }).strict(),
])
export type PersonaPlantedRow = z.infer<typeof personaPlantedRow>

/**
 * A planted-row handle under sealed host custody: the full {@link PlantedRowCustody} arm of {@link personaPlantedRow}
 * whose sealed owner-FK walk is `owned` (a foreign-walk row is never sealed custody).
 */
export type SealedPlantedRow = PlantedRowCustody & {
  readonly plaintext: string
  readonly ownerFkWalk: 'owned'
}

/** True for a custody-arm handle (column custody present), whatever its sealed owner-FK walk outcome. */
export const isCustodyPlantedRow = (
  row: PersonaPlantedRow,
): row is Extract<PersonaPlantedRow, { pkCol: string }> => 'pkCol' in row

const isSealedPlantedRow = (row: PersonaPlantedRow): row is SealedPlantedRow =>
  isCustodyPlantedRow(row) && row.ownerFkWalk === 'owned'

/**
 * The ONE custody-closure classifier of a planted-row handle: the sealed custody row, or `null` for a legacy
 * `{ plaintext, table, pk }` handle (no column custody, no FK edges: read-mode pk compat only, never sealed custody) or
 * a custody row whose sealed owner-FK walk is `owner_fk_foreign` (another tenant's row, never this owner's victim).
 */
export const sealedPlantedRowOf = (row: PersonaPlantedRow): SealedPlantedRow | null =>
  isSealedPlantedRow(row) ? row : null

/** True when two sealed rows attest the identical host row: same table, pk, pk / marker columns and FK edges. */
export function sameSealedCustody(a: PlantedRowCustody, b: PlantedRowCustody): boolean {
  const edgeKey = (e: PlantedFkEdge): string =>
    JSON.stringify([e.fkCol, e.parentTable, e.parentPkCol, e.parentPk])
  const edges = (c: PlantedRowCustody): string => JSON.stringify(c.fkParents.map(edgeKey).sort())
  return (
    a.table === b.table &&
    a.pk === b.pk &&
    a.pkCol === b.pkCol &&
    a.markerCol === b.markerCol &&
    a.ownerFkWalk === b.ownerFkWalk &&
    edges(a) === edges(b)
  )
}

/**
 * Seal one host-attested row handle (lab `DbPlant` startup or seed adoption): a deep-frozen lossless copy, so the one
 * handle every co-owner persona shares can never drift after the host attested it. The caller passes the host's own
 * owner-FK walk outcome, which must be `owned`: a foreign-walk row is a type error here, never sealed custody.
 */
export function sealPlantedRow(
  plaintext: string,
  custody: PlantedRowCustody & { readonly ownerFkWalk: 'owned' },
): SealedPlantedRow {
  const { table, pkCol, markerCol, pk, ownerFkWalk } = custody
  const fkParents = custody.fkParents.map(e => Object.freeze({ ...e }))
  Object.freeze(fkParents)
  return Object.freeze({ plaintext, table, pkCol, markerCol, pk, fkParents, ownerFkWalk })
}

/**
 * Declared persona privilege tiers, strictly ascending: `viewer < member < editor < admin < owner` (unauthenticated
 * `anon` sits below every declared tier). `editor` is the mid tier (an app's teacher / leader / operator role declared
 * above ordinary members but below administrators) and is preserved verbatim, never collapsed into `member`.
 */
export const personaPrivileges = ['viewer', 'member', 'editor', 'admin', 'owner'] as const
export type PersonaPrivilege = (typeof personaPrivileges)[number]
export const personaTenantRefSchema = z
  .string()
  .trim()
  .max(120)
  .transform(v => (v.length > 0 ? v : null))
  .nullable()
  .optional()

/**
 * The ONE normalization of an operator-declared parent tenant (`Persona.parentTenantRef`, host vault/seed config only):
 * trimmed, blank = none. Both the live seam (`GridPrincipal.parentTenantId`) and the retest projection read through it,
 * so a retest never sees a different ancestor than the confirmation did.
 */
export function declaredParentTenantOf(ref: string | null | undefined): string | null {
  return ref?.trim() || null
}

/**
 * Operator-declared principal identifier of a static `cookie`, `bearer` or `header` persona (e.g. the user id behind an
 * opaque session cookie, token or API key that carries no JWT claims). Vault custody only: attested as the persona's
 * prober identity solely while the vault holds its credential; never read from a request, probe input or credential.
 */
export const personaPrincipalIdentifierSchema = z.string().trim().min(1).max(320).optional()
export const personaPrivilegeSchema = z.enum(personaPrivileges).nullable().optional()

/**
 * Persona lifecycle: `shared` (the default) is one long-lived account every round signs in as; `round_owned_disposable`
 * is an operator pre-provisioned pool account for a closed-registration target, handed to exactly one proof round as
 * `kovo.users.disposableUser` and retired after it (never re-issued). Its credentials stay in vault custody either way.
 */
export const personaLifecycles = ['shared', 'round_owned_disposable'] as const
export type PersonaLifecycle = (typeof personaLifecycles)[number]
/** Omitted on create = `shared`; omitted on update = keep the stored lifecycle. */
export const personaLifecycleSchema = z.enum(personaLifecycles).optional()

/**
 * Persona custody policy (vault `.lifecycle` sidecar v2): which proof lane may sign in as the persona. `recon_only`
 * accounts feed navigation/recon and never a prove round; `prove_lane` accounts are the prove rounds' actors;
 * `round_disposable_pool` is a `round_owned_disposable` pool account; `shared_any` (every v1 / sidecar-less persona)
 * may serve any lane. A recon and a prove persona sharing one `tenantRef` fail preflight closed
 * (`PERSONA_CUSTODY_TENANT_COLLISION`): a recon write would otherwise land inside the prove lane's tenant.
 */
export const personaCustodyPolicies = [
  'recon_only',
  'prove_lane',
  'round_disposable_pool',
  'shared_any',
] as const
export type PersonaCustodyPolicy = (typeof personaCustodyPolicies)[number]

/**
 * Explicit custody policy of a create / update: omitted on create = the one the lifecycle implies; omitted on update =
 * keep the stored policy unless the lifecycle changes (then the new lifecycle's implied one).
 */
export const personaCustodyPolicySchema = z.enum(personaCustodyPolicies).optional()

/** The custody a lifecycle implies when no explicit policy was declared (a pool persona is pool custody). */
export function custodyPolicyOfLifecycle(lifecycle: PersonaLifecycle): PersonaCustodyPolicy {
  switch (lifecycle) {
    case 'shared':
      return 'shared_any'
    case 'round_owned_disposable':
      return 'round_disposable_pool'
    default: {
      const never: never = lifecycle
      throw new Error(`unknown persona lifecycle: ${String(never)}`)
    }
  }
}

/**
 * Where a persona's tenant came from: the operator's typed `tenantRef` (`declared`), a tenant parsed out of the
 * free-text role label (`label_fallback`, counted by its caller's `onLabelFallback`), or none (`unscoped`).
 */
export type PersonaTenancyScope =
  | { readonly kind: 'declared'; readonly tenant: string }
  | { readonly kind: 'label_fallback'; readonly tenant: string }
  | { readonly kind: 'unscoped' }

/** Operator-declared platform (cross-tenant) scope of a persona; omitted on create = `false`, on update = unchanged. */
export const personaPlatformScopeSchema = z.boolean().optional()

/** Free-text role label of a persona; empty = none given (it never defaults to the handle, which names no role). */
export const personaRoleLabelSchema = z.string().trim().max(160)

export const createPersona = z
  .object({
    requestId: id,
    projectId: id,
    handle: personaHandle,
    roleLabel: personaRoleLabelSchema,
    tenantRef: personaTenantRefSchema,
    parentTenantRef: personaTenantRefSchema,
    platformScope: personaPlatformScopeSchema,
    privilege: personaPrivilegeSchema,
    lifecycle: personaLifecycleSchema,
    custody: personaCustodyPolicySchema,
    originAllowlist: z.array(scopedAssetOrigin).min(1).max(64),
    authKind: z.enum(personaAuthKinds),
    headerName: httpHeaderNameSchema.optional(),
    /** The path a cookie, bearer or header persona is checked on (a login persona's is `loginConfig.verifyPath`). */
    verifyPath: personaVerifyPathSchema,
    loginConfig: personaLoginConfigSchema.optional(),
    secret: z.string().min(1).max(4096),
    canaryMarkers: personaCanaryMarkers.default([]),
    principalIdentifier: personaPrincipalIdentifierSchema,
  })
  .superRefine((val, ctx) => {
    if (val.principalIdentifier !== undefined && val.authKind === 'login') {
      ctx.addIssue({
        code: 'custom',
        path: ['principalIdentifier'],
        message:
          'A declared principal identifier is only valid for a cookie, bearer or header persona.',
      })
    }
    if (val.authKind === 'login' && val.verifyPath !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['verifyPath'],
        message: 'A login persona keeps its verify path in its login configuration.',
      })
    }
    if (val.authKind === 'login') {
      if (!val.loginConfig) {
        ctx.addIssue({
          code: 'custom',
          path: ['loginConfig'],
          message: 'Email and login configuration are required for Email + Password personas.',
        })
      } else if (val.loginConfig.adapter === 'imported' && !val.secret.trim()) {
        ctx.addIssue({
          code: 'custom',
          path: ['secret'],
          message: 'Imported cookie or token value is required.',
        })
      }
    } else if (!val.secret.trim()) {
      ctx.addIssue({
        code: 'custom',
        path: ['secret'],
        message: 'Credential secret is required.',
      })
    }
  })

export const deletePersona = z.object({
  requestId: id,
  projectId: id,
  personaId: id,
})

export const updatePersona = z
  .object({
    requestId: id,
    projectId: id,
    personaId: id,
    roleLabel: personaRoleLabelSchema,
    tenantRef: personaTenantRefSchema,
    parentTenantRef: personaTenantRefSchema,
    platformScope: personaPlatformScopeSchema,
    privilege: personaPrivilegeSchema,
    lifecycle: personaLifecycleSchema,
    custody: personaCustodyPolicySchema,
    originAllowlist: z.array(scopedAssetOrigin).min(1).max(64),
    authKind: z.enum(personaAuthKinds),
    headerName: httpHeaderNameSchema.optional(),
    loginConfig: personaLoginConfigPatchSchema.optional(),
    secret: z.string().max(4096).optional(),
    canaryMarkers: personaCanaryMarkers.optional(),
  })
  .superRefine((val, ctx) => {
    if (val.authKind === 'login' && !val.loginConfig) {
      ctx.addIssue({
        code: 'custom',
        path: ['loginConfig'],
        message: 'Email and login configuration are required for Email + Password personas.',
      })
    }
  })

/**
 * A lab persona's billing state, recorded by `kovo persona subscribe` after it subscribed the account in the lab's fake
 * Stripe: the Stripe price, the subscription's own status, the ids, and what became of the webhooks that tell the app
 * (`delivered`; `failed`: the app never accepted at least one, so it may not know; `pending`: still being retried;
 * `none`: the fake has no endpoint to send them to). Only a coverage hint for picking accounts, never kernel evidence.
 */
export const personaEntitlementSchema = z.object({
  price: shortText,
  status: z.string().trim().min(1).max(64),
  customer: shortText,
  subscription: shortText,
  webhooks: z.enum(['delivered', 'failed', 'pending', 'none']),
})
export type PersonaEntitlement = z.output<typeof personaEntitlementSchema>

/** `kovo persona subscribe`: record (or replace) one persona's {@link PersonaEntitlement}. */
export const recordPersonaEntitlementSchema = z.object({
  requestId: id,
  projectId: id,
  personaId: id,
  entitlement: personaEntitlementSchema,
})

/** `kovo persona subscribe --checkout-path`: sign in as the persona and pay in the lab's fake Stripe Checkout. */
export const payPersonaCheckoutSchema = z.object({
  projectId: id,
  personaId: id,
  /** The app's own path that starts Checkout (path and query on the persona's origin). */
  path: z
    .string()
    .trim()
    .min(1)
    .max(2048)
    .refine(v => v.startsWith('/') && !v.startsWith('//') && !/[\t\r\n\\]/.test(v), {
      message: 'The checkout path must start with one "/".',
    }),
})

export interface PublicPersona {
  id: string
  projectId: string
  handle: string
  roleLabel: string
  tenantRef?: string | null
  /** Operator-declared parent tenant (an ancestor office of `tenantRef`); `null` / absent = none declared. */
  parentTenantRef?: string | null
  /**
   * Operator-attested platform scope: this persona administers every tenant (host vault/seed config only, never the
   * wire). `true` stamps the canonical `superadmin` grid role regardless of the app's own role vocabulary.
   */
  platformScope?: boolean
  privilege?: PersonaPrivilege | null
  /** What `kovo persona subscribe` recorded for a lab account; `null` / absent = a free account as far as Kovo knows. */
  entitlement?: PersonaEntitlement | null
  /** The path a cookie, bearer or header persona is checked on; `null` / absent = the app root. */
  verifyPath?: string | null
  /**
   * The request checks send instead of opening `verifyPath`, saved when one passed: a `POST`, or a page at another address
   * of the app; `null` / absent = none.
   */
  verifyRequest?: PersonaSavedRequest | null
  /** The last sign-in check; `null` / absent = never checked since the persona was added or edited. */
  signInCheck?: PersonaSignInCheck | null
  originAllowlist: string[]
  authKind: PersonaAuthKind
  headerName: string | null
  loginConfig: PersonaLoginConfig | null
  canaryMarkers: string[]
  createdAt: number
}
