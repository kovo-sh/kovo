/**
 * `kovo.d.ts` declarations of the typed `kovo.mint.*` methods (`prove-mint-namespace.ts`, `layer: verify`). Keyed by
 * `TypedMintMethod`, so a method added at runtime fails tsc until it is documented here. Each signature references the
 * keyed `KovoMintCatalog` entry it delegates to, so options / return shapes never drift from `kovo.mint(kind, opts)`.
 */
import {
  REDIRECT_CANARY_FORMATS,
  TYPED_CANARY_KINDS,
  type TypedMintMethod,
} from './prove-mint-namespace.ts'

/** One typed `kovo.mint.<method>`: its TypeScript method signature (rendered verbatim) and doc line. */
export interface SdkTypedMintSpec {
  readonly signature: string
  readonly doc: string
}

const literals = (values: readonly string[]): string =>
  values.map(v => JSON.stringify(v)).join(' | ')
const kinds = literals(TYPED_CANARY_KINDS)

export const TYPED_MINT_SPECS: Readonly<Record<TypedMintMethod, SdkTypedMintSpec>> = {
  canary: {
    signature:
      `canary(opts?: { kind?: ${kinds}; format?: KovoMintCatalog['mutationCanary']['opts']['format'] }): ` +
      'KovoMintHandle',
    doc:
      "128-bit host canary: `kind: 'mutation'` (default) = `kovo.mint('mutationCanary')`, `kind: 'owner'` = " +
      "`kovo.mint('victimCanary')`; `format` as for those kinds. The default is NOT the owner's seed: the value an " +
      "owner plants in `victimSetup` takes `{ kind: 'owner' }`.",
  },
  origin: {
    signature: "origin(): KovoMintCatalog['corsCanaryOrigin']['returns']",
    doc: "Unregistered canary origin (= `kovo.mint('corsCanaryOrigin')`).",
  },
  redirect: {
    signature:
      `redirect(opts?: { format?: ${literals(REDIRECT_CANARY_FORMATS)} }): ` +
      "KovoMintCatalog['redirectCanary']['returns']",
    doc:
      "One host redirect canary (= `kovo.mint('redirectCanary')`, `https://<host>`) spelled as `format`: " +
      "`'url'` (default) = `https://<host>`, `'protocolRelative'` = `//<host>`, `'host'` = `<host>`.",
  },
  password: {
    signature: "password(persona: KovoPersonaId): KovoMintCatalog['passwordCanary']['returns']",
    doc: "Rotation password for `persona` (= `kovo.mint('passwordCanary', { persona })`).",
  },
  callback: {
    signature:
      "callback(opts?: { carrier?: Exclude<KovoMintCatalog['oobCanary']['opts']['carrier'], 'inert'>; reply?: Response }): " +
      '{ readonly url: KovoMintHandle; readonly inertUrl: KovoMintHandle }',
    doc:
      "Out-of-band callback pair: `url` = `kovo.mint('oobCanary', { carrier })` (default live, the probe), " +
      "`inertUrl` = its never-calling-back `carrier: 'inert'` twin (the control). `reply`: a 200 `new Response(body, " +
      "{ headers: { 'content-type' } })` (<= 4096 B, handles substituted) `url` serves instead, e.g. an external DTD.",
  },
  file: {
    signature:
      "file(opts: KovoMintCatalog['fsSentinel']['opts']): KovoMintCatalog['fsSentinel']['returns']",
    doc: "Host-planted secret file + write-drop dir (= `kovo.mint('fsSentinel', { webRoot })`).",
  },
  expr: {
    signature:
      "expr(opts?: KovoMintCatalog['mathChallenge']['opts']): KovoMintCatalog['mathChallenge']['returns']",
    doc: "Server-side evaluation challenge (= `kovo.mint('mathChallenge', opts)`): send `.expr`, control `.benign`.",
  },
  boolean: {
    signature:
      "boolean(opts: KovoMintCatalog['booleanPair']['opts']): KovoMintCatalog['booleanPair']['returns']",
    doc: "Boolean differential arms (= `kovo.mint('booleanPair', opts)`): `.base` / `.trueArm` / `.falseArm`.",
  },
  membershipDecoy: {
    signature:
      "membershipDecoy(opts: KovoMintCatalog['membershipDecoy']['opts']): " +
      "KovoMintCatalog['membershipDecoy']['returns']",
    doc:
      "Host permutation decoy of the owner canary `permutes` (= `kovo.mint('membershipDecoy', { permutes })`): " +
      'the `field_scope_rls` `membership` false arm.',
  },
}
