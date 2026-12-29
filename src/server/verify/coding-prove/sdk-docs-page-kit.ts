/**
 * What every topic page of `/kovo-shared/docs/*.md` is built from (`layer: verify`): the page types and the helpers that
 * render a member, a route, a mode or a mint kind from the host registries. The pages are `sdk-docs-pages.ts`.
 */
import {
  ROUTE_ORACLE_SPECS,
  type OracleModeSpec,
  type RouteOracleSpec,
} from './oracle-spec-registry.ts'
import type { V2MinimalSnippetId } from './prove-sdk-hints.ts'
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'
import type { SdkMemberSpec, SdkMintSpec } from './sdk-surface-types.ts'

/** The closed set of topic doc files (`/kovo-shared/docs/<file>`). */
export type ProveSdkDocFile =
  | '01-quickstart.md'
  | '02-users-and-fetch.md'
  | '03-mint-and-handles.md'
  | '04-dom-and-forms.md'
  | '05-sync-and-concurrency.md'
  | '06-cleanup-aftereach.md'
  | '07-browser-playwright.md'
  | '08-websockets.md'
  | '09-har-and-artifacts.md'
  | '10-preflight-and-errors.md'
  | '11-verdict-and-settlement.md'

/** One topic page: its file name, its `# title`, its body lines and the minimal scripts printed at its end. */
export interface ProveSdkDocPage {
  readonly file: ProveSdkDocFile
  readonly title: string
  readonly lines: () => readonly string[]
  readonly snippets: readonly V2MinimalSnippetId[]
}

/** The body lines of one page. */
export const prose = (...lines: readonly string[]): readonly string[] => lines

export const fence = (...code: readonly string[]): readonly string[] => ['```ts', ...code, '```']

/** The spec of one `kovo.<name>` member; a page naming a member the spec dropped throws instead of rendering a gap. */
export const memberOf = (name: string): SdkMemberSpec => {
  const spec = SDK_SURFACE_SPEC.members[name]
  if (spec === undefined) throw new Error(`SDK_SURFACE_SPEC has no member kovo.${name}`)
  return spec
}

/** One registry route; a page naming a route or mode the registry dropped throws instead of rendering a gap. */
export const routeOf = (oracle: string): RouteOracleSpec => {
  const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === oracle)
  if (spec === undefined) throw new Error(`ORACLE_SPEC_REGISTRY has no route ${oracle}`)
  return spec
}

export const modeOf = (oracle: string, mode: string): OracleModeSpec => {
  const spec = routeOf(oracle).modes.find(m => m.mode === mode)
  if (spec === undefined) throw new Error(`ORACLE_SPEC_REGISTRY has no mode ${oracle}/${mode}`)
  return spec
}

export const paramLines = ({ requiredParams }: OracleModeSpec): readonly string[] =>
  requiredParams.map(p => `- \`${p.name}\` (${p.type}): ${p.summary}`)

const mintOptsOf = ({ opts, optsRequired }: SdkMintSpec): string =>
  opts === 'Record<string, never>' ? '' : `, opts${optsRequired ? '' : '?'}: ${opts}`

/** One mint kind's entry: its call shape, its return type and the spec's own doc text. */
export const mintEntry = ([kind, spec]: readonly [string, SdkMintSpec]): readonly string[] => [
  `### \`${kind}\``,
  '',
  `- Call: \`kovo.mint('${kind}'${mintOptsOf(spec)})\``,
  `- Returns: \`${spec.returns}\``,
  '',
  spec.doc,
  '',
]
