/**
 * `kovo.bind` settlement-param kinds (`layer: verify`): the params `kovo.bind({ params })` (and the top-level
 * `kovo.bind` spelling of each) set; they overlay `kovo.args` for settlement. DERIVED from every `requiredParams`
 * entry of `ORACLE_SPEC_REGISTRY` (`json_path` -> `path`, `string` -> `string`, `json` -> `json`) plus the host-read
 * params no registry mode declares, so a registry param (`selfIdentityPath`, `revocationKind`, `allowedLimit`) is
 * a known top-level `kovo.bind` key and a typed `kovo.d.ts` member with no hand-kept list to drift. `path` values
 * accept an RFC 6901 pointer, a dotted path or a segment array and are stored as segment arrays; `json` values and
 * any other `params` key are stored as a JSON copy.
 */
import { ORACLE_SPEC_REGISTRY, type OracleParamSpec } from './oracle-spec-registry.ts'

export type ConfigureParamKind = 'path' | 'string' | 'object' | 'json'
/**
 * Host-read params no registry mode declares (`mode`, `vulnClass`, the white-box `handler` object, ...), including
 * the white-box restriction citation `self_role_grant` / `authority_twin_mass_assign` share (`restrictionAnchor: 'relPath:line'` + the declared
 * `restriction`, `oracles/intra-tenant-rbac/self-role-grant.variant.ts`).
 */
const HOST_PARAM_KINDS: ReadonlyArray<readonly [string, ConfigureParamKind]> = [
  ['mode', 'string'],
  ['tamperKind', 'string'],
  ['effect', 'string'],
  ['vulnClass', 'string'],
  ['handler', 'object'],
  ['mintedUrl', 'string'],
  ['restrictionAnchor', 'string'],
  ['restriction', 'string'],
]
const REGISTRY_PARAM_KIND: Readonly<Record<OracleParamSpec['type'], ConfigureParamKind>> = {
  json_path: 'path',
  string: 'string',
  json: 'json',
}
/** `HOST_PARAM_KINDS` plus every `requiredParams` entry of `ORACLE_SPEC_REGISTRY` (a host kind wins on overlap). */
function configureParamKinds(): ReadonlyMap<string, ConfigureParamKind> {
  const kinds = new Map(HOST_PARAM_KINDS)
  for (const spec of ORACLE_SPEC_REGISTRY)
    for (const m of spec.modes)
      for (const p of m.requiredParams)
        if (!kinds.has(p.name)) kinds.set(p.name, REGISTRY_PARAM_KIND[p.type])
  return kinds
}
/** Param name -> its normalization kind (`normalizeParam` in `prove-explicit-bindings.ts`). */
export const CONFIGURE_PARAM_KINDS: ReadonlyMap<string, ConfigureParamKind> = configureParamKinds()
