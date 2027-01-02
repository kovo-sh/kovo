/**
 * The last check before an advisory bundle is written, and the blinding that keeps lab names out of it to begin with.
 *
 * - `buildRunBlindingMap` / `blindAdvisoryText` replace the run's test-account handles, sign-in names and lab origins with
 *   role labels and `https://target.example` before any prompt or renderer sees them.
 * - `assertAdvisoryBundleLeakFree` reads the rendered texts in memory. One violation blocks the whole bundle, and a violation
 *   says only where and what kind: it never holds the text that leaked.
 *
 * What is checked depends on what the file is. A patch is the target's own source, so ordinary code (`session_token = …`, an
 * SSRF deny list, a role name) is never a leak there: only exact run secrets, whole credential tokens, recorded origins and
 * Kovo's own markers are. Prose and JSON are written by Kovo, so credential shapes, internal hosts and handles count too.
 */
import type { PublicPersona } from '../../../domain.ts'
import {
  findPemPrivateKeySpans,
  JWT_RE,
  KNOWN_CREDENTIAL_TOKEN_RE,
} from '../../../secret-redaction.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { ipRangeOf, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { redactAllLayers, withoutLayers } from '../../core/redact/redact-encoded.ts'
import {
  compileSecretMatcher,
  scanSecrets,
  splitForRedaction,
  type NamedSecret,
  type SecretMatcher,
} from '../../redact.ts'
import type { ADVISORY_BUNDLE_FILES } from './advisory-export.ts'
import { holdsKovoCheck } from './reproduction/shown-text.ts'

// --- Blinding --------------------------------------------------------------------------------------

/** RFC 2606 stand-in for every recorded origin. */
const BLINDED_HOST = 'target.example'
const BLINDED_ORIGIN = `https://${BLINDED_HOST}`

export interface BlindedActor {
  readonly handle: string
  /** The email or username the account signs in with; `null`: it does not sign in with one. */
  readonly loginName: string | null
  /** The operator's role label, else `Account <n>`. */
  readonly label: string
  /** The neutral name of the account in a replay plan. */
  readonly slot: `ACTOR_${number}`
}

/** One run's private names. The gate checks for exactly what the blinding replaces. */
export interface RunBlindingMap {
  readonly actors: readonly BlindedActor[]
  readonly origins: readonly CanonicalOrigin[]
}

export function buildRunBlindingMap(
  personas: readonly Pick<PublicPersona, 'handle' | 'roleLabel' | 'loginConfig'>[],
  origins: readonly CanonicalOrigin[],
): RunBlindingMap {
  return {
    actors: personas.map(({ handle, roleLabel, loginConfig }, i) => ({
      handle,
      loginName: loginConfig?.email || null,
      label: roleLabel.trim() || `Account ${i + 1}`,
      slot: `ACTOR_${i + 1}`,
    })),
    origins: [...new Set(origins)].filter(origin => new URL(origin).hostname !== BLINDED_HOST),
  }
}

interface StandIn {
  readonly needle: string
  readonly placesIn: (text: string) => readonly number[]
  readonly by: string
}

/**
 * What the blinding looks for and what it writes there: emails before origins, as an email can end in a recorded host, then
 * origins before other names, and longer names before shorter ones.
 */
function standInsOf(map: RunBlindingMap): StandIn[] {
  const origins = map.origins
    .toSorted((a, b) => b.length - a.length)
    .flatMap(origin =>
      originNeedles(origin, 'prose').map(needle => ({
        needle,
        placesIn: (text: string) => hostPlaces(text, needle),
        by: needle === origin ? BLINDED_ORIGIN : BLINDED_HOST,
      })),
    )
  const names = privateNameLabels(map)
    .toSorted((a, b) => b.name.length - a.name.length)
    .map(({ name, label }) => ({
      needle: name,
      placesIn: (text: string) => namePlaces(text, name),
      by: label,
    }))
  return [
    ...names.filter(({ needle }) => isEmail(needle)),
    ...origins,
    ...names.filter(({ needle }) => !isEmail(needle)),
  ]
}

/**
 * `text` with recorded origins, test-account handles and sign-in names replaced. Give it raw text, before any escaping.
 * The gate also reads a text without its percent-encoding, so a name is found there too (`redirect_uri=https%3A%2F%2F…`).
 * Its stand-in is written unencoded, as the reproducer looks for it; the rest of the text keeps its encoding.
 */
export function blindAdvisoryText(text: string, map: RunBlindingMap): string {
  const standIns = standInsOf(map)
  const spans = (decoded: string) =>
    standIns.flatMap(({ needle, placesIn, by }) =>
      placesIn(decoded).map(start => ({ start, end: start + needle.length, placeholder: by })),
    )
  const outer = text.includes('%') ? redactAllLayers(text, [{ spans }], view => view) : text
  return standIns.reduce(
    (out, { needle, placesIn, by }) => replaceAt(out, needle, placesIn(out), by),
    outer,
  )
}

function replaceAt(text: string, needle: string, places: readonly number[], by: string): string {
  const parts: string[] = []
  let cursor = 0
  for (const at of places) {
    parts.push(text.slice(cursor, at), by)
    cursor = at + needle.length
  }
  return parts.join('') + text.slice(cursor)
}

// --- Finding names and hosts -----------------------------------------------------------------------

// @syntactic-regex: lexer `asciiLower` — ASCII capitals, lower-cased alone, so every offset stays valid
const CAPITALS = /[A-Z]+/g
const asciiLower = (text: string): string => text.replace(CAPITALS, run => run.toLowerCase())

// @syntactic-regex: lexer `placesOf` — one letter or digit
const ALNUM = /[\p{L}\p{N}]/u
// @syntactic-regex: lexer `namePlaces` — a name made of letters only
const LETTERS_ONLY = /^\p{L}+$/u
// @syntactic-regex: lexer `privateNames` — what stands between the words of a label
const NOT_WORD = /[^\p{L}\p{N}_-]+/u

/** Every place `needle` stands in `text` where `isWhole` accepts the text around it. Places never overlap. */
function placesOf(
  text: string,
  needle: string,
  isWhole: (before: string, after: string, afterNext: string) => boolean,
): number[] {
  const places: number[] = []
  if (needle === '') return places
  for (let at = text.indexOf(needle); at !== -1;) {
    const end = at + needle.length
    const whole = isWhole(text.charAt(at - 1), text.charAt(end), text.charAt(end + 1))
    if (whole) places.push(at)
    at = text.indexOf(needle, whole ? end : at + 1)
  }
  return places
}

/** A host name goes on through a letter, a digit, `-`, `_`, or a dot with a label after it. */
const hostPlaces = (text: string, needle: string): number[] => {
  const joins = (char: string): boolean => char === '-' || char === '_' || ALNUM.test(char)
  return placesOf(
    asciiLower(text),
    asciiLower(needle),
    (before, after, next) =>
      !joins(before) && !joins(after) && !(after === '.' && ALNUM.test(next)),
  )
}

/**
 * A handle with a digit or a separator (`principal_a`) is a slug: it is found in any case and inside a longer identifier.
 * One of letters only (`alice`) can also be a word, a path segment or part of an identifier, so it is found only as a word
 * of its own, spelled exactly. A single letter names nobody.
 */
function namePlaces(text: string, name: string): number[] {
  if (name.length < 2) return []
  if (!LETTERS_ONLY.test(name))
    return placesOf(
      asciiLower(text),
      asciiLower(name),
      (before, after) => !ALNUM.test(before) && !ALNUM.test(after),
    )
  const joins = (char: string): boolean =>
    char === '-' || char === '_' || char === '/' || ALNUM.test(char)
  return placesOf(
    text,
    name,
    (before, after, next) =>
      !joins(before) && before !== '.' && !joins(after) && !(after === '.' && ALNUM.test(next)),
  )
}

/** Names that are not also a word of some account's role label: `member` with the label `Member` gives nothing away. */
function privateNames(names: readonly string[], { actors }: RunBlindingMap): string[] {
  const roleWords = new Set(actors.flatMap(a => a.label.toLowerCase().split(NOT_WORD)))
  return names.filter(name => !roleWords.has(name.toLowerCase()))
}

const isEmail = (name: string): boolean => name.includes('@')

/** Every private handle and sign-in name, with the label of its account. */
function privateNameLabels(map: RunBlindingMap): { name: string; label: string }[] {
  return map.actors.flatMap(({ handle, loginName, label }) =>
    privateNames(loginName === null ? [handle] : [handle, loginName], map).map(name => ({
      name,
      label,
    })),
  )
}

function privateActors(map: RunBlindingMap): BlindedActor[] {
  const names = new Set(
    privateNames(
      map.actors.map(a => a.handle),
      map,
    ),
  )
  return map.actors.filter(a => names.has(a.handle))
}

/**
 * How a recorded origin can be written. A host without a port counts only where it cannot be ordinary text: never in a
 * patch (a deny list holds `127.0.0.1`), and never as a bare service name (`app`).
 */
function originNeedles(origin: CanonicalOrigin, artifact: ArtifactClass): string[] {
  const { host, hostname, port } = new URL(origin)
  const isDotted = hostname.includes('.') || hostname.startsWith('[')
  const withHost = port !== '' ? [origin, host] : [origin]
  switch (artifact) {
    case 'patch':
      return withHost
    case 'replay_script':
      return port === '' && isDotted ? [origin, host] : withHost
    case 'prose':
      return isDotted ? [...new Set([...withHost, hostname])] : withHost
    default:
      return assertNever(artifact, 'ArtifactClass')
  }
}

// @syntactic-regex: rfc RFC 3986 §3.2 — the authority of a URL inside a text
const AUTHORITY = /:\/\/([^\s/?#"'`<>()|\\,;*{}]+)/g
// @syntactic-regex: rfc RFC 3986 §3.2 — sentence punctuation after an authority
const TRAILING_PUNCTUATION = /[.:!_]+$/

function urlHostsOf(line: string): string[] {
  return [...line.matchAll(AUTHORITY)].flatMap(([, raw = '']) => {
    const authority = raw.slice(raw.lastIndexOf('@') + 1).replace(TRAILING_PUNCTUATION, '')
    const bare = authority.includes('[') ? authority : authority.replaceAll(']', '')
    const host = URL.parse(`http://${bare}`)?.hostname
    return host ? [host] : []
  })
}

const isLocalName = (host: string): boolean =>
  host === 'localhost' ||
  host.endsWith('.localhost') ||
  host.endsWith('.local') ||
  host.endsWith('.internal')

/** The address a host stands for, however it is spelled; `null` for a name. */
function addressKey(host: string): string | null {
  const range = ipRangeOf(host)
  return range === null ? null : (range.embeddedIpv4 ?? range).bytes.join('.')
}

// --- The gate --------------------------------------------------------------------------------------

type ArtifactClass = 'patch' | 'replay_script' | 'prose'
type Decoder = 'json' | 'markdown'

/** Everything the exporter renders: the bundle's files, and the cluster summary it logs. */
export type LeakGateArtifact = (typeof ADVISORY_BUNDLE_FILES)[number] | 'cluster-summary'

const ARTIFACTS: Readonly<
  Record<LeakGateArtifact, { readonly kind: ArtifactClass; readonly decoders: readonly Decoder[] }>
> = {
  'remediation.patch': { kind: 'patch', decoders: [] },
  'reproducer.mjs': { kind: 'replay_script', decoders: ['json'] },
  'advisory.md': { kind: 'prose', decoders: ['markdown'] },
  'ghsa-advisory.json': { kind: 'prose', decoders: ['json', 'markdown'] },
  'disclosure-target.json': { kind: 'prose', decoders: ['json', 'markdown'] },
  'cluster-summary': { kind: 'prose', decoders: ['json', 'markdown'] },
}

export type LeakRuleKind =
  | 'run_secret'
  | 'secret_keyring_overflow'
  | 'identity_marker'
  | 'hard_token'
  | 'credential_shape'
  | 'recorded_origin'
  | 'internal_host'
  | 'persona_handle'
  | 'harness_marker'

/** Where a leak is and of what kind. It never carries the matched text. */
export interface LeakGateViolation {
  readonly file: LeakGateArtifact
  readonly ruleKind: LeakRuleKind
  readonly lineNumber: number
}

export type LeakGateResult =
  | { readonly status: 'passed' }
  | {
      readonly status: 'blocked_leak_gate'
      readonly bundleId: string
      readonly violations: readonly LeakGateViolation[]
    }

export interface LeakGateInput {
  readonly bundleId: string
  readonly artifacts: Readonly<Record<LeakGateArtifact, string>>
  /** The run's fail-closed keyring (`loadExportRedactionPolicy`). */
  readonly secrets: readonly NamedSecret[]
  readonly canaryMarkers: readonly string[]
  /** The email or username each account signs in with. */
  readonly loginNames: readonly string[]
  readonly blinding: RunBlindingMap
}

interface View {
  readonly text: string
  /** The rendered file's line (1-based) that holds the character at `offset`. */
  readonly lineAt: (offset: number) => number
}

/** The text read through `decode`, line by line: a decoded line break never moves the line numbers after it. */
function viewOf(lines: readonly string[]): View {
  const starts: number[] = []
  let length = 0
  for (const line of lines) {
    starts.push(length)
    length += line.length + 1
  }
  return {
    text: lines.join('\n'),
    lineAt: offset => {
      let [low, high] = [0, starts.length]
      while (low < high) {
        const mid = (low + high) >>> 1
        if (starts[mid]! <= offset) low = mid + 1
        else high = mid
      }
      return low
    },
  }
}

// @syntactic-regex: rfc RFC 8259 §7 — one escape inside a JSON string
const JSON_ESCAPE = /\\(?:u[\dA-Fa-f]{4}|["\\/bfnrt])/g
// @syntactic-regex: lexer CommonMark §2.4 — a backslash escape
const MARKDOWN_ESCAPE = /\\([!-/:-@[-`{-~])/g
// @syntactic-regex: lexer CommonMark §2.5 — a decimal character reference in ASCII
const CHARACTER_REFERENCE = /&#(\d{2,3});/g
// @syntactic-regex: lexer `\p{Cf}` — Unicode format characters, which no reader sees
const INVISIBLE = /\p{Cf}+/gu

function decodeLine(line: string, decoder: Decoder): string {
  switch (decoder) {
    case 'json':
      return line.replace(JSON_ESCAPE, escape => JSON.parse(`"${escape}"`) as string)
    case 'markdown':
      return line
        .replace(INVISIBLE, '')
        .replace(MARKDOWN_ESCAPE, '$1')
        .replace(CHARACTER_REFERENCE, (_, code: string) => String.fromCharCode(Number(code)))
        .replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&amp;', '&')
    default:
      return assertNever(decoder, 'Decoder')
  }
}

/** The text as it is, then with each layer of its own format taken off, then without percent-encoding. */
function viewsOf(text: string, decoders: readonly Decoder[]): View[] {
  let lines = text.split('\n')
  const views = [viewOf(lines)]
  for (const decoder of decoders) {
    lines = lines.map(line => decodeLine(line, decoder))
    views.push(viewOf(lines))
  }
  if (text.includes('%')) views.push(viewOf(lines.map(withoutLayers)))
  return views
}

/**
 * Kovo's own stand-ins for a removed value, with the `name=` or auth scheme before one and the `;` after it. What is
 * left of `Cookie: [redacted]; sid=abc123` still reads as a cookie header, and is caught.
 */
const PLACEHOLDER =
  // @syntactic-regex: redaction `[redacted:<kind>]` / `[persona:<handle>:secret]` / `[pii:<kind>]` / `<ACTOR_<n>_…>` placeholders
  /(?:[\w.-]+=|\b(?:Bearer|Basic|Token)\s+)?(?:\[(?:redacted|persona|pii)(?::[^\]\n]*)?\]|<ACTOR_\d+(?:_[A-Z\d_]+)?>)(;\s*)?/g

/** An empty quoted value: every credential pattern stops at it. */
const withoutPlaceholders = (line: string): string =>
  line.replace(PLACEHOLDER, (_, more: string | undefined) => (more === undefined ? '""' : ''))

const holdsCredentialShape = (line: string): boolean =>
  splitForRedaction(withoutPlaceholders(line)).some(
    chunk => scanSecrets(chunk, { jsonPaths: false, maxMatches: 1 }).length > 0,
  )

// @syntactic-regex: canary `cap:hop_<id>` / `cap:cap<N>` / `KOVO-CANARY-` — Kovo's own handles and markers
const HARNESS_MARKER = /cap:hop_|cap:cap\d|KOVO-CANARY-/

// @syntactic-regex: rfc RFC 8259 §7 — the `persona` member of a replay step
const PERSONA_SLOT = /"persona"\s*:\s*("(?:[^"\\\n]|\\.)*")/g

interface Needles {
  readonly secrets: SecretMatcher
  readonly markers: SecretMatcher
  /** Sign-in names that are no email address but still tell one account: `qa_owner_1`, never `admin`. */
  readonly loginSlugs: readonly string[]
  readonly handles: readonly string[]
  readonly blinding: RunBlindingMap
  readonly addresses: ReadonlySet<string>
}

/** A secret that holds escapes itself is also looked for without them, as the last view shows it. */
const exactMatcher = (secrets: readonly NamedSecret[]): SecretMatcher =>
  compileSecretMatcher([
    ...secrets,
    ...secrets
      .filter(({ value }) => value.includes('%'))
      .map(({ value, placeholder }) => ({ value: withoutLayers(value), placeholder })),
  ])

function needlesOf({ secrets, canaryMarkers, loginNames, blinding }: LeakGateInput): Needles {
  const addresses = blinding.origins.map(origin => addressKey(new URL(origin).hostname))
  return {
    secrets: exactMatcher(secrets),
    markers: exactMatcher(
      [...canaryMarkers, ...loginNames.filter(isEmail)].map(value => ({ value, placeholder: '' })),
    ),
    loginSlugs: privateNames(slugsOf(loginNames.filter(name => !isEmail(name))), blinding),
    handles: privateActors(blinding).map(a => a.handle),
    blinding,
    addresses: new Set(addresses.filter(key => key !== null)),
  }
}

type Report = (ruleKind: LeakRuleKind, lineNumber: number) => void

/** What leaks in every file, whatever it is. */
function checkExact(view: View, kind: ArtifactClass, needles: Needles, report: Report): void {
  const { text, lineAt } = view
  for (const { start } of needles.secrets.spans(text)) report('run_secret', lineAt(start))
  for (const { start } of needles.markers.spans(text)) report('identity_marker', lineAt(start))
  for (const { start } of findPemPrivateKeySpans(text)) report('hard_token', lineAt(start))
  // @syntactic-regex: redaction `KNOWN_CREDENTIAL_TOKEN_RE` / `JWT_RE` — whole credential tokens
  for (const pattern of [KNOWN_CREDENTIAL_TOKEN_RE, JWT_RE])
    for (const { index } of text.matchAll(pattern)) report('hard_token', lineAt(index))
  for (const origin of needles.blinding.origins)
    for (const needle of originNeedles(origin, kind))
      for (const at of hostPlaces(text, needle)) report('recorded_origin', lineAt(at))
}

function checkNames(
  view: View,
  names: readonly string[],
  ruleKind: LeakRuleKind,
  report: Report,
): void {
  for (const name of names)
    for (const at of namePlaces(view.text, name)) report(ruleKind, view.lineAt(at))
}

/** In code a name of letters only is an ordinary identifier. */
const slugsOf = (names: readonly string[]): string[] => names.filter(n => !LETTERS_ONLY.test(n))

function eachLine(view: View, visit: (line: string, lineNumber: number) => void): void {
  let offset = 0
  for (const line of view.text.split('\n')) {
    visit(line, view.lineAt(offset))
    offset += line.length + 1
  }
}

function checkPersonaSlots(text: string, { actors }: RunBlindingMap, report: Report): void {
  const slots = new Set<string>(actors.map(a => a.slot))
  const handles = new Set(actors.map(a => a.handle).filter(handle => !slots.has(handle)))
  const view = viewOf(text.split('\n'))
  for (const { index, 1: literal = '""' } of text.matchAll(PERSONA_SLOT))
    if (handles.has(decodeLine(literal, 'json').slice(1, -1)))
      report('persona_handle', view.lineAt(index))
}

function checkArtifact(file: LeakGateArtifact, text: string, needles: Needles, report: Report) {
  const { kind, decoders } = ARTIFACTS[file]
  const views = viewsOf(text, decoders)
  for (const view of views) {
    checkExact(view, kind, needles, report)
    checkNames(view, needles.loginSlugs, 'identity_marker', report)
    eachLine(view, (line, lineNumber) => {
      if (holdsKovoCheck(line) || HARNESS_MARKER.test(line)) report('harness_marker', lineNumber)
    })
  }
  switch (kind) {
    case 'patch':
      return
    case 'replay_script':
      checkPersonaSlots(text, needles.blinding, report)
      for (const view of views) checkNames(view, slugsOf(needles.handles), 'persona_handle', report)
      return
    case 'prose':
      for (const view of views) checkNames(view, needles.handles, 'persona_handle', report)
      // Credential shapes and URLs read as such only once the file's own escapes are gone.
      for (const view of views.slice(decoders.length))
        eachLine(view, (line, lineNumber) => {
          if (holdsCredentialShape(line)) report('credential_shape', lineNumber)
          for (const host of urlHostsOf(line)) {
            if (isLocalName(host)) report('internal_host', lineNumber)
            const address = addressKey(host)
            if (address !== null && needles.addresses.has(address))
              report('recorded_origin', lineNumber)
          }
        })
      return
    default:
      return assertNever(kind, 'ArtifactClass')
  }
}

/** Reads every rendered text. Call it after redaction and before the first directory or file is made. */
export function assertAdvisoryBundleLeakFree(input: LeakGateInput): LeakGateResult {
  const needles = needlesOf(input)
  const violations = new Map<string, LeakGateViolation>()
  for (const [file, text] of Object.entries(input.artifacts) as [LeakGateArtifact, string][]) {
    const report: Report = (ruleKind, lineNumber) =>
      violations.set([file, ruleKind, lineNumber].join('\0'), { file, ruleKind, lineNumber })
    // A matcher that had to drop secrets can vouch for nothing.
    if (needles.secrets.mask('', false) === null || needles.markers.mask('', false) === null)
      report('secret_keyring_overflow', 1)
    checkArtifact(file, text, needles, report)
  }
  return violations.size === 0
    ? { status: 'passed' }
    : {
        status: 'blocked_leak_gate',
        bundleId: input.bundleId,
        violations: [...violations.values()],
      }
}
