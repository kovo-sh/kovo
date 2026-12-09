/**
 * Universal `ctx.prove.*` SDK methods taught in Mode D (each maps 1:1 to a `prove.<method>` host RPC op). Mirrors the
 * staged SDK's `UNIVERSAL_PROVE_OPS` keys (src/** may not import worker/** at runtime); sys-contract-canary pins parity.
 */
export const UNIVERSAL_PROVE_SDK_METHODS = Object.freeze([
  'isolation',
  'mutation',
  'headerContract',
  'revocation',
  'conservation',
  'fileBoundary',
  'authTakeover',
  'bindingHijack',
  'artifactReplay',
] as const)
/**
 * Non-AuthZ `ctx.prove.*` SDK methods (native `VerifyContext` members of the staged SDK, each routed through the
 * existing host proof op: `booleanDiff` / `timingDiff` -> `prove.differential`, `injection` -> `prove.injection`,
 * `oob` -> `prove.oob`). `tests/non-authz-ctx-prove-parity.test.ts` pins SDK <-> guide <-> trace-hint parity.
 */
export const NON_AUTHZ_PROVE_SDK_METHODS = Object.freeze([
  'booleanDiff',
  'timingDiff',
  'injection',
  'oob',
] as const)
export type NonAuthzProveSdkMethod = (typeof NON_AUTHZ_PROVE_SDK_METHODS)[number]
