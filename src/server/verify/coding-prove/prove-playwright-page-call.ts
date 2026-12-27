/**
 * One script call on a live page (`layer: verify`): its refusal, its option bags and its line in the arm transcript.
 * Shared by the page wrapper, its argument decoders and its views.
 */
import { isRegExp } from 'node:util/types'
import type {
  LiveNavCustody,
  LiveNavigationOptions,
  LiveTimeoutOptions,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { PAGE_USAGE, type FillTarget } from './prove-playwright-page-io.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export const misuse = (
  problem: string,
  usage = PAGE_USAGE,
  code: ProveSandboxMisuseCode = 'sandbox_api_misuse',
): never => {
  throw new ProveSandboxApiMisuseError(`live page: ${problem}`, usage, code)
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && !isRegExp(v)

/** A Playwright option bag (`undefined` or a plain object) whose keys all belong to `allowed`. */
export function optionsOf(
  raw: unknown,
  allowed: readonly string[],
  what: string,
): Record<string, unknown> {
  if (raw === undefined) return {}
  if (!isRecord(raw)) return misuse(`${what} options must be an object`)
  for (const key of Object.keys(raw)) {
    if (allowed.includes(key)) continue
    const near = allowed.find(a => key.startsWith(a))
    const fix = near === undefined ? '' : `; did you mean "${near}"? ${what}({ ${near}: ... })`
    misuse(`${what}: unknown option "${key}" (allowed: ${allowed.join(', ')})${fix}`)
  }
  const t = raw.timeout
  if (t !== undefined && (typeof t !== 'number' || !Number.isFinite(t) || t < 0))
    misuse(`${what}: timeout must be a finite number >= 0 (ms)`)
  return raw
}

export const timeoutOf = (raw: unknown, what: string): LiveTimeoutOptions =>
  optionsOf(raw, ['timeout'], what) as LiveTimeoutOptions

export const LOAD_STATES: readonly string[] = ['load', 'domcontentloaded', 'networkidle']
export const navigationOf = (raw: unknown, what: string): LiveNavigationOptions => {
  const o = optionsOf(raw, ['timeout', 'waitUntil'], what)
  if (o.waitUntil !== undefined && ![...LOAD_STATES, 'commit'].includes(String(o.waitUntil)))
    misuse(`${what}: waitUntil must be one of load, domcontentloaded, networkidle, commit`)
  return o as LiveNavigationOptions
}

export interface ActionSite {
  readonly custody: LiveNavCustody
  readonly path: string
  readonly document: FillTarget
}

export const canonical = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) => (isRegExp(x) ? String(x) : x))

/**
 * Playwright crosses into a child frame only through its `internal:control=enter-frame` selector part (what
 * `frameLocator` itself emits); its parser compares that part's body verbatim, so a raw `locator()` selector that never
 * contains the body cannot leave the page's own document. Matching the bare body over-refuses quoted or malformed
 * variants, which only fails a secret fill closed.
 */
const PLAYWRIGHT_ENTER_FRAME_BODY = 'enter-frame'
const entersFrame = (step: string, args: readonly unknown[]): boolean =>
  step === 'frameLocator' ||
  (step === 'locator' &&
    args.some(a => typeof a === 'string' && a.includes(PLAYWRIGHT_ENTER_FRAME_BODY)))

export const childSite = (
  site: ActionSite,
  step: string,
  args: readonly unknown[],
): ActionSite => ({
  custody: site.custody,
  path: `${site.path} >> ${step}(${canonical(args).slice(1, -1)})`,
  document: { url: site.document.url, framed: site.document.framed || entersFrame(step, args) },
})

export function recordArmActionTranscript(
  site: ActionSite,
  verb: string,
  args: readonly unknown[],
): void {
  site.custody.recordAction(canonical([site.path, verb, args]))
}
