/**
 * Argument decoders of the live page's policy table (`layer: verify`): one per `PageArgKind`. Each turns a script value
 * into what the live page receives (mint handles resolved, unknown options refused) and what the arm transcript records.
 */
import { createHash } from 'node:crypto'
import type {
  LiveLoadState,
  LiveLocatorOptions,
  LiveRequestMatcher,
  LiveResponseMatcher,
  ScopedLiveLocator,
  ScopedLivePage,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { browserInputFilesOf } from './prove-form-carriers.ts'
import type { PageArgKind } from './prove-page-policy.ts'
import {
  canonical,
  LOAD_STATES,
  misuse,
  navigationOf,
  optionsOf,
  timeoutOf,
} from './prove-playwright-page-call.ts'
import {
  PAGE_USAGE,
  playwrightFilePayload,
  stringArg,
  type PageIo,
} from './prove-playwright-page-io.ts'
import { requestOf, responseOf } from './prove-playwright-page-views.ts'
import { waitForUrlPredicate } from './prove-playwright-page-wait-url.ts'
import { hostRecordOfRealmCopy } from './prove-realm-copy-identity.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const FILES_USAGE =
  "await locator.setInputFiles({ name: 'a.txt', mimeType: 'text/plain', buffer: Buffer.from('hi') }) (or an array of them)"

const truthy = (boxed: unknown): boolean => Boolean(unboxRealmValue(boxed))

export function waitForUrlOf(
  live: ScopedLivePage,
  raw: unknown,
  o: unknown,
  io: PageIo,
): Promise<void> {
  const options = navigationOf(o, 'waitForURL')
  if (typeof raw !== 'function') {
    const m = io.urlMatcher(raw, 'waitForURL url')
    return live.waitForURL(typeof m === 'function' ? url => m(url.href) : m.hostMatcher, options)
  }
  const fn = raw as (...a: unknown[]) => unknown
  const test = async (url: URL) => truthy(await io.callScript(fn, [url]))
  return waitForUrlPredicate({ live, test, mask: io.mask, options })
}

function responseMatcherOf(raw: unknown, io: PageIo): LiveResponseMatcher {
  if (typeof raw !== 'function') {
    const m = io.urlMatcher(raw, 'waitForResponse url')
    return typeof m === 'function' ? r => m(r.url) : m.hostMatcher
  }
  const fn = raw as (...a: unknown[]) => unknown
  return async r => truthy(await io.callScript(fn, [responseOf(r, io)]))
}

function requestMatcherOf(raw: unknown, io: PageIo): LiveRequestMatcher {
  if (typeof raw !== 'function') {
    const m = io.urlMatcher(raw, 'waitForRequest url')
    return typeof m === 'function' ? r => m(r.url()) : m.hostMatcher
  }
  const fn = raw as (...a: unknown[]) => unknown
  return async r => truthy(await io.callScript(fn, [requestOf(r, io)]))
}

/** One decoded argument: what the live page receives, and what the transcript and locator path record of it. */
export interface DecodedArg {
  readonly value: unknown
  readonly recorded: readonly unknown[]
}

const plainArg = (value: unknown): DecodedArg => ({ value, recorded: [value] })
/** Waiting options change when a call answers, never what it does: no transcript entry. */
const waitArg = (value: unknown): DecodedArg => ({ value, recorded: [] })
/** A locator option bag, `null` when absent: part of the locator's recorded path. */
const pathArg = (value: unknown): DecodedArg => ({ value, recorded: [value ?? null] })

/** A string or `RegExp` the live page matches its own text against. */
const matchArg = (raw: unknown, io: PageIo, what: string): string | RegExp => {
  const m = io.matcherOrRegExp(raw, what)
  return 'hostMatcher' in m ? m.hostMatcher : m
}

const ROLE_OPTION_KEYS = [
  'name',
  'exact',
  'checked',
  'disabled',
  'expanded',
  'includeHidden',
  'level',
  'pressed',
  'selected',
]
const roleOptions = (raw: unknown, io: PageIo): Record<string, unknown> => {
  const o = optionsOf(raw, ROLE_OPTION_KEYS, 'getByRole')
  return o.name === undefined ? o : { ...o, name: matchArg(o.name, io, 'getByRole name') }
}

/** The live locator and recorded path behind each script-facing locator (`has` / `hasNot` name one by identity). */
export const LOCATOR_HANDLES = new WeakMap<
  object,
  { readonly live: ScopedLiveLocator; readonly path: string }
>()

function locatorOptions(raw: unknown, io: PageIo, what: string): DecodedArg {
  if (raw === undefined) return waitArg(undefined)
  const o = optionsOf(raw, ['hasText', 'hasNotText', 'has', 'hasNot'], what)
  const inner = (key: 'has' | 'hasNot') => {
    const handle = LOCATOR_HANDLES.get(hostRecordOfRealmCopy(o[key]) ?? Object(o[key]))
    return (
      handle ?? misuse(`${what}: ${key} must be a locator, e.g. { ${key}: page.getByRole('link') }`)
    )
  }
  const texts = (['hasText', 'hasNotText'] as const).flatMap(key =>
    o[key] === undefined ? [] : [[key, matchArg(o[key], io, `${what} ${key}`)] as const],
  )
  const locators = (['has', 'hasNot'] as const).flatMap(key =>
    o[key] === undefined ? [] : [[key, inner(key)] as const],
  )
  const value: LiveLocatorOptions = Object.fromEntries([
    ...texts,
    ...locators.map(([key, h]) => [key, h.live] as const),
  ])
  const path = Object.fromEntries([...texts, ...locators.map(([key, h]) => [key, h.path] as const)])
  return { value, recorded: [path] }
}

function clickOptions(raw: unknown, what: string): Record<string, unknown> {
  const o = optionsOf(raw, ['timeout', 'noWaitAfter'], what)
  if (o.noWaitAfter !== undefined && typeof o.noWaitAfter !== 'boolean')
    misuse(`${what}: noWaitAfter must be a boolean`)
  return o
}

function loadStateOf(raw: unknown): LiveLoadState | undefined {
  if (raw !== undefined && !LOAD_STATES.includes(String(raw)))
    misuse('waitForLoadState(state): one of load, domcontentloaded, networkidle')
  return raw as LiveLoadState | undefined
}

/** `setInputFiles` payloads; the transcript records their digest, never a file's content. */
function inputFiles(raw: unknown, io: PageIo): DecodedArg {
  const files = browserInputFilesOf(
    (Array.isArray(raw) ? raw : [raw]).map(playwrightFilePayload),
    'setInputFiles files',
    problem => {
      throw new ProveSandboxApiMisuseError(problem, FILES_USAGE)
    },
    s => io.text(s, 'setInputFiles file'),
  )
  return {
    value: files,
    recorded: [createHash('sha256').update(canonical(files)).digest('hex')],
  }
}

type ArgDecoder = (raw: unknown, io: PageIo, what: string) => DecodedArg

/** The decoder of every {@link PageArgKind}. */
export const DECODE: Readonly<Record<PageArgKind, ArgDecoder>> = {
  url: (raw, io) => plainArg(io.url(raw, PAGE_USAGE)),
  timeout: (raw, _io, what) => waitArg(timeoutOf(raw, what)),
  navigation: (raw, _io, what) => waitArg(navigationOf(raw, what)),
  click: (raw, _io, what) => waitArg(clickOptions(raw, what)),
  waitFor: (raw, _io, what) => waitArg(optionsOf(raw, ['timeout', 'state'], what)),
  files: (raw, io) => inputFiles(raw, io),
  locator: (raw, io, what) => locatorOptions(raw, io, what),
  event: (raw, _io, what) => plainArg(stringArg(raw, `${what} event`)),
  selector: (raw, io) => plainArg(io.matcher(raw, 'selector').hostMatcher),
  text: (raw, io, what) => plainArg(matchArg(raw, io, `${what} text`)),
  textOptions: (raw, _io, what) =>
    pathArg(raw === undefined ? undefined : optionsOf(raw, ['exact'], what)),
  role: raw => plainArg(stringArg(raw, 'role')),
  roleOptions: (raw, io) => pathArg(raw === undefined ? undefined : roleOptions(raw, io)),
  index: (raw, _io, what) =>
    plainArg(Number.isInteger(raw) ? raw : misuse(`${what}(index) needs an integer`)),
  key: (raw, _io, what) => plainArg(stringArg(raw, `${what} key`)),
  value: (raw, io, what) => plainArg(io.text(raw, `${what} value`)),
  values: (raw, io, what) =>
    plainArg((Array.isArray(raw) ? raw : [raw]).map(v => io.text(v, `${what} value`))),
  name: raw => plainArg(stringArg(raw, 'attribute name')),
  loadState: raw => waitArg(loadStateOf(raw)),
  responseMatcher: (raw, io) => waitArg(responseMatcherOf(raw, io)),
  requestMatcher: (raw, io) => waitArg(requestMatcherOf(raw, io)),
}
