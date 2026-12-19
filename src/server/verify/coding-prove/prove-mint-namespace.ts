/**
 * Typed `kovo.mint.*` methods (`layer: verify`): `kovo.mint.canary()`, `.origin()`, `.redirect({ format })`,
 * `.password(user)`, `.callback({ reply? })`, `.file({ webRoot })`, `.expr()`, `.boolean({ baseValue })`,
 * `.membershipDecoy({ permutes })`.
 *
 * Every method is a thin, typed spelling of ONE keyed `kovo.mint(kind, opts)` call on the same round closure
 * (`roundMintApi`): the host mint, its ledgers, and the substitution / scrub paths stay the single implementation.
 * Methods only validate their own option keys (unknown keys fail fast as `sandbox_api_misuse`) and map them onto the
 * keyed options. `TYPED_MINT_METHOD_KINDS` is the one method -> kind table, so preflight resolves a
 * `kovo.mint.<method>()` call to the exact mint premise it plants.
 */
import type { ProveMintKind } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** The keyed `kovo.mint(kind, opts?)` round closure every typed method delegates to. */
export type ProveKeyedMint = (kind: ProveMintKind, opts?: Record<string, unknown>) => unknown

/** `kovo.mint.canary({ kind })` spellings: the v2 role names plus the keyed kind names they alias. */
const CANARY_KIND_ALIASES = {
  owner: 'victimCanary',
  victimCanary: 'victimCanary',
  mutation: 'mutationCanary',
  mutationCanary: 'mutationCanary',
} as const satisfies Record<string, ProveMintKind>
type TypedCanaryKind = keyof typeof CANARY_KIND_ALIASES
/** Every `kovo.mint.canary({ kind })` spelling (rendered into `kovo.d.ts`). */
export const TYPED_CANARY_KINDS = Object.keys(CANARY_KIND_ALIASES) as readonly TypedCanaryKind[]

/**
 * Typed method -> the keyed mint kind it plants (`canary` resolves through its `kind` option, default `mutation`).
 * Preflight reads this table; a method added here without a runtime arm fails tsc via `TypedMintMethods`.
 */
export const TYPED_MINT_METHOD_KINDS = {
  canary: 'canary',
  origin: 'corsCanaryOrigin',
  redirect: 'redirectCanary',
  password: 'passwordCanary',
  callback: 'oobCanary',
  file: 'fsSentinel',
  expr: 'mathChallenge',
  boolean: 'booleanPair',
  membershipDecoy: 'membershipDecoy',
} as const satisfies Record<string, ProveMintKind | 'canary'>
export type TypedMintMethod = keyof typeof TYPED_MINT_METHOD_KINDS

const DEFAULT_CANARY_KIND: TypedCanaryKind = 'mutation'

/**
 * `kovo.mint.redirect({ format })` spellings of ONE host-minted `redirectCanary` origin (`https://<host>`): `url` is the
 * origin itself, `protocolRelative` = `//<host>`, `host` = `<host>`. Every spelling carries the minted host, which is
 * what the open-redirect settlement matches (the ledgered origin stays the single canary).
 */
export const REDIRECT_CANARY_FORMATS = ['url', 'protocolRelative', 'host'] as const
type RedirectCanaryFormat = (typeof REDIRECT_CANARY_FORMATS)[number]

const isRedirectFormat = (f: unknown): f is RedirectCanaryFormat =>
  typeof f === 'string' && (REDIRECT_CANARY_FORMATS as readonly string[]).includes(f)

function redirectCanaryIn(origin: string, format: RedirectCanaryFormat): string {
  switch (format) {
    case 'url':
      return origin
    case 'protocolRelative':
      return `//${new URL(origin).host}`
    case 'host':
      return new URL(origin).host
    default:
      return assertNever(format)
  }
}

const isCanaryKind = (k: unknown): k is TypedCanaryKind =>
  typeof k === 'string' && Object.hasOwn(CANARY_KIND_ALIASES, k)

/**
 * The keyed kind a `kovo.mint.<method>(...)` call plants, given its literal `canary` `kind` option (`absent` when the
 * call passes none). `null` = not a typed mint method or an unknown canary kind (the caller treats it as dynamic).
 */
export function typedMintKindOf(
  method: string,
  canaryKind: { readonly kind: 'absent' } | { readonly kind: 'literal'; readonly value: string },
): ProveMintKind | null {
  if (!Object.hasOwn(TYPED_MINT_METHOD_KINDS, method)) return null
  const mapped = TYPED_MINT_METHOD_KINDS[method as TypedMintMethod]
  if (mapped !== 'canary') return mapped
  const k = canaryKind.kind === 'absent' ? DEFAULT_CANARY_KIND : canaryKind.value
  return isCanaryKind(k) ? CANARY_KIND_ALIASES[k] : null
}

const USAGE: Readonly<Record<TypedMintMethod, string>> = {
  canary:
    "kovo.mint.canary(opts?: { kind?: 'owner' | 'mutation'; format?: 'slug' | 'email' | 'uuid' | 'httpsUrl' | 'url' })",
  origin: 'kovo.mint.origin()',
  redirect: "kovo.mint.redirect(opts?: { format?: 'url' | 'protocolRelative' | 'host' })",
  password: 'kovo.mint.password(persona: string)',
  callback:
    'kovo.mint.callback(opts?: { carrier?: <oobCanary carrier except "inert">; reply?: Response }) -> { url, inertUrl }',
  file: 'kovo.mint.file({ webRoot: string })',
  expr: 'kovo.mint.expr(opts?: { template?: string; openDelim?: string; closeDelim?: string; mode?: string })',
  boolean:
    'kovo.mint.boolean({ baseValue: string; style?; param?; sqlBreakout?: { closeParens?; castType?; commentTail? } })',
  membershipDecoy:
    'kovo.mint.membershipDecoy({ permutes: <kovo.mint.canary({ kind: "owner" }) handle> })',
}

/** The option keys each optioned method admits (anything else, or a non-object, fails fast). */
const OPTION_KEYS = {
  canary: ['kind', 'format'],
  redirect: ['format'],
  callback: ['carrier', 'reply'],
  file: ['webRoot'],
  expr: ['template', 'openDelim', 'closeDelim', 'mode'],
  boolean: ['baseValue', 'style', 'param', 'sqlBreakout'],
  membershipDecoy: ['permutes'],
} as const satisfies Partial<Record<TypedMintMethod, readonly string[]>>

function optionsOf(
  method: keyof typeof OPTION_KEYS,
  raw: unknown,
  required: boolean,
): Record<string, unknown> {
  if (raw === undefined && !required) return {}
  const plain = raw !== null && typeof raw === 'object' && !Array.isArray(raw)
  const allowed: readonly string[] = OPTION_KEYS[method]
  const extra = plain ? Object.keys(raw).filter(k => !allowed.includes(k)) : []
  if (!plain || extra.length > 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint.${method}: ${plain ? `unsupported option(s) ${extra.join(', ')}` : 'options must be a plain object'}`,
      USAGE[method],
    )
  }
  return { ...(raw as Record<string, unknown>) }
}

function noArgs(method: 'origin', args: readonly unknown[]): void {
  if (args.length === 0) return
  throw new ProveSandboxApiMisuseError(`kovo.mint.${method} takes no arguments`, USAGE[method])
}

/** A record result that refuses primitive coercion (send one of its properties, never the record). */
function recordResult<T extends object>(
  method: TypedMintMethod,
  record: T,
  send: string,
): Readonly<T> {
  Object.defineProperty(record, Symbol.toPrimitive, {
    value: (): never => {
      throw new ProveSandboxApiMisuseError(
        `kovo.mint.${method}() returned a record, not a string, and it was coerced to a primitive`,
        `send one of its properties: ${send}`,
      )
    },
    enumerable: false,
  })
  return Object.freeze(record)
}

type TypedMintMethods = { readonly [M in TypedMintMethod]: (...args: unknown[]) => unknown }

/** The typed `kovo.mint.*` methods over one round's keyed mint closure. */
function typedMintMethods(mint: ProveKeyedMint): TypedMintMethods {
  return {
    canary: (raw?: unknown) => {
      const { kind = DEFAULT_CANARY_KIND, ...rest } = optionsOf('canary', raw, false)
      if (!isCanaryKind(kind)) {
        throw new ProveSandboxApiMisuseError(
          `kovo.mint.canary: unknown kind ${JSON.stringify(kind)}`,
          USAGE.canary,
        )
      }
      return mint(CANARY_KIND_ALIASES[kind], rest)
    },
    origin: (...args: unknown[]) => (noArgs('origin', args), mint('corsCanaryOrigin')),
    redirect: (raw?: unknown) => {
      const { format = 'url' } = optionsOf('redirect', raw, false)
      if (!isRedirectFormat(format)) {
        throw new ProveSandboxApiMisuseError(
          `kovo.mint.redirect: unknown format ${JSON.stringify(format)}`,
          USAGE.redirect,
        )
      }
      return redirectCanaryIn(String(mint('redirectCanary')), format)
    },
    password: (persona?: unknown) => {
      if (typeof persona !== 'string' || persona.length === 0) {
        throw new ProveSandboxApiMisuseError(
          'kovo.mint.password: pass the persona id the round signed in',
          USAGE.password,
        )
      }
      return mint('passwordCanary', { persona })
    },
    callback: (raw?: unknown) => {
      const { carrier = 'live', ...reply } = optionsOf('callback', raw, false)
      if (carrier === 'inert') {
        throw new ProveSandboxApiMisuseError(
          'kovo.mint.callback: the inert twin is always minted as .inertUrl; pick a live carrier',
          USAGE.callback,
        )
      }
      // The live carrier (serving `reply` when declared) and its never-calling-back inert twin (the control).
      const url = mint('oobCanary', { carrier, ...reply })
      const inertUrl = mint('oobCanary', { carrier: 'inert' })
      return recordResult('callback', { url, inertUrl }, '.url (probe), .inertUrl (control)')
    },
    file: (raw?: unknown) => mint('fsSentinel', optionsOf('file', raw, true)),
    expr: (raw?: unknown) => mint('mathChallenge', optionsOf('expr', raw, false)),
    boolean: (raw?: unknown) => mint('booleanPair', optionsOf('boolean', raw, true)),
    membershipDecoy: (raw?: unknown) =>
      mint('membershipDecoy', optionsOf('membershipDecoy', raw, true)),
  }
}

/** Attach the typed `kovo.mint.*` methods to the keyed round closure (frozen: scripts cannot swap a method). */
export function withTypedMintMethods<F extends ProveKeyedMint>(mint: F): F & TypedMintMethods {
  return Object.freeze(Object.assign(mint, typedMintMethods(mint)))
}
