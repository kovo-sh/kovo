// Pure helpers that turn a Kovo finding (+ replay spec, proof receipt, retest history) into
// secret-redacted structured facts, a redacted cURL reproduction, and a Markdown fix brief for
// coding agents. No I/O: every input is plain data from the `runData` Web-RPC projection.
import { LIVE_VERIFIED, LIVE_VERIFIED_MEANS } from './finding-levels.mjs'
import { maskNamedLiterals } from './named-literals.mjs'
import { maskSettings } from './settings-values.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, redactSecrets } from './util.mjs'

export const SEVERITY_RANK = Object.freeze({ informational: 0, low: 1, medium: 2, high: 3, critical: 4 })
const REDACTED = '[redacted]'
// Render caps for the MCP fix brief; every list cut below leaves an explicit omission marker.
const MAX_TEXT = 2_000 // kovo-cap: render:lane=mcp-fix-brief
const MAX_SNIPPET = 1_500 // kovo-cap: render:lane=mcp-fix-brief
const MAX_BODY = 2_048 // kovo-cap: render:lane=mcp-fix-brief
const MAX_CURL_STEPS = 4 // kovo-cap: render:lane=mcp-fix-brief
const MAX_VALUE_ITEMS = 50 // kovo-cap: render:lane=mcp-fix-brief
const MAX_CAPABILITIES = 8 // kovo-cap: render:lane=mcp-fix-brief
const MAX_CODE_LOCATIONS = 10 // kovo-cap: render:lane=mcp-fix-brief
const MAX_RETESTS = 5 // kovo-cap: render:lane=mcp-fix-brief

/** First `max` items plus an `{ omitted: N }` marker when the list was cut. */
function capList(list, max) {
  return list.length > max ? [...list.slice(0, max), { omitted: list.length - max }] : list
}

// --- Redaction ------------------------------------------------------------------------------------

// Whole secret header and parameter names that `SECRET_FIELD_NAME_RE` does not cover (mirrors the host `SENSITIVE_HTTP_HEADER_RE`
// and `SECRET_QUERY_PARAM_RE`): the name must match in full, so `key_count`, `primary_key`, `signature_algorithm`,
// `status_code`, `session_count` and `auth_method` stay readable.
const SENSITIVE_WHOLE_NAMES = new Set([
  'set-cookie2', 'www-authenticate', 'proxy-authenticate', 'x-amz-signature', 'x-amz-credential', 'x-goog-signature',
  'x-goog-credential', 'signature', 'sig', 'key', 'session', 'auth',
])
// Credential-named fields (mirrors host `SECRET_JSON_FIELD_RE`): the whole name must END in a credential noun, so
// `client_secret` / `new_password` match while `api_key_id` and `primary_key` do not.
const SECRET_FIELD_NAME_RE =
  /^[a-z0-9_-]{0,48}(?:passw(?:or)?d|secret|token|(?:api|private|access)[_-]?key|session[_-]?id|credentials?|authorization|cookie)$/
// `X-Webhook-Signing-Key`, `X-Internal-Salt`: the vendor family in the host `SENSITIVE_HTTP_HEADER_RE`.
const SECRET_HEADER_FAMILY_RE = /^x-(?=[a-z0-9-]*(?:delegation|signing|hmac|webhook|secret|api|service|internal))[a-z0-9-]*(?:key|salt)$/

/** True for header / query / JSON key names that carry credentials or signatures (whole-name match, never segments). */
export function isSensitiveName(name) {
  const lower = String(name ?? '').trim().toLowerCase()
  if (!lower) return false
  return SENSITIVE_WHOLE_NAMES.has(lower) || SECRET_FIELD_NAME_RE.test(lower) || SECRET_HEADER_FAMILY_RE.test(lower)
}

// Any `Name:` in text; `isSensitiveName` decides which of them hold a secret.
const FIELD_NAME_RE = /(?<![\w.$/-])([A-Za-z][A-Za-z0-9_-]{0,63})\s*:\s*/g
// The value of a field: a quoted string, or all up to the end of the line or a closing delimiter.
const FIELD_VALUE_RE = /"[^"\r\n]*"?|'[^'\r\n]*'?|[^\r\n"'<>)\]}]+/y
// Kept: a value that starts with a placeholder (`[redacted]`, `[persona:…]`), so a second pass is a no-op, and no value at all.
const KEPT_VALUE_RE = /["']?\[|(?:null|true|false)\b/y
// These names are also words of a sentence: in "Kovo could not save the key: HTTP 500" a reason follows, not a key.
const NOUN_NAME_RE = /^(?:key|token|secret|password|session|signature|credentials?)$/i
// The first word after such a noun; it is masked when it looks like a token.
const SENTENCE_VALUE_RE = /["']?([A-Za-z0-9._~+/=-]{6,})[^\s"'<>)\]},;]*/y
const AUTH_SCHEME_RE = /\b((?:Bearer|Basic|Token|Digest)\s+)([A-Za-z0-9._~+/=-]{6,})/gi
/**
 * Mirrors host `isTokenShaped` in `src/secret-redaction.ts`: a credential has a digit, token punctuation, an inner `.` or
 * an upper-case letter after the first one. A plain word after "token" or "basic" is prose.
 */
const isTokenShaped = value => /[0-9_~+/=]/.test(value) || /[A-Z]/.test(value.slice(1)) || /\.[A-Za-z0-9]/.test(value)
// Mirrors host `JWT_RE` in `src/secret-redaction.ts` (compact JWS/JWT; the signature segment is optional).
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g
// `name=value` pairs in URLs and free text (after `?`, `&`, `;`, whitespace, or an opening delimiter). A name holds no `?`,
// so the first parameter of a bare URL or path is read by its own name, not as part of the path.
// HTML source (a captured or logged email) may write the `=`, and any `=`, `/` or `+` of the value, as a character reference.
const QUERY_PARAM_RE =
  /(^|[?&;\s(\[{,])([^=&#?\s"'<>()[\]{},;]{1,64})(=|&(?:#x0*3d|#0*61|equals);)((?:[^&#\s"'<>)\]}]|&(?:#x0*(?:3d|2f|2b)|#0*(?:61|47|43)|equals|sol|plus);)*)/gim
const JSON_SECRET_RE = /("([A-Za-z0-9_.-]{1,64})"\s*:\s*")((?:[^"\\]|\\.)*)"/g
// Mirrors `KNOWN_CREDENTIAL_TOKEN_RE` in `src/secret-redaction.ts` (this package ships standalone with zero deps;
// `tests/redaction-parity.test.ts` pins both to the same adversarial vector).
const KNOWN_TOKEN_RES = [
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, // AWS access key id
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g, // GitHub fine-grained PAT
  /\bgh[pousr]_[A-Za-z0-9_]{20,}/g, // GitHub tokens
  /\bglpat-[0-9A-Za-z_-]{16,}/g, // GitLab PAT
  /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}/g, // Stripe secret / restricted keys
  /\bwhsec_[0-9A-Za-z]{16,}/g, // Stripe webhook signing secret
  /\bsk-svcacct-[A-Za-z0-9_-]+/g, // OpenAI service-account keys
  /\bsk-[A-Za-z0-9_-]{20,}/g, // OpenAI / Anthropic / OpenRouter API keys
  /\bAIza[0-9A-Za-z_-]{35}/g, // Google API key
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, // Slack tokens
  /\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}/g, // SendGrid
  /\b(?:npm_[0-9A-Za-z]{20,}|pypi-[0-9A-Za-z_-]{20,}|hf_[0-9A-Za-z]{20,})/g, // npm / PyPI / Hugging Face
]

const PEM_BEGIN = '-----BEGIN '
const PEM_END = '-----END '
const PEM_SUFFIX = 'PRIVATE KEY-----'
// Mirror the host cut-off key grammar: encapsulated headers, base64 body with raw or escaped line breaks, decorated lines.
const PEM_ENCAPSULATED_HEADER_RE = /(?:\s|\\+[nrt])*(?:Proc-Type|DEK-Info):[^\n\\"'<]*/y
const PEM_BODY_RE = /[A-Za-z0-9+/=\s\\]*/y
const PEM_BODY_JOINT_RE = /&#(?:[xX]0*[aAdD]|0*1[03]);|[^A-Za-z0-9]+[A-Za-z0-9+/=]{40}/y
// Mirrors host `URL_PASSWORD_RE`: the password of `scheme://user:PASS@host` (any scheme, optional user).
const URL_PASSWORD_RE = /(:(?:\/\/|\\\/\\\/)(?:\[[^\]\s/@]*\])?[^\s/?#:@"'<>`[\]]*:)([^\s/?#"'<>`]+)(?=@)/g

/** Linear `indexOf` scan for `-----BEGIN|END … PRIVATE KEY-----` (no regex backtracking on unclosed markers). */
function pemMarker(text, prefix, from) {
  let pos = from
  for (;;) {
    const idx = text.indexOf(prefix, pos)
    if (idx === -1) return null
    let cursor = idx + prefix.length
    while (cursor < text.length && text[cursor] !== '-' && text[cursor] !== '\n') cursor += 1
    if (text[cursor] === '-' && cursor - (idx + prefix.length) >= PEM_SUFFIX.length - 5 && text.startsWith(PEM_SUFFIX, cursor - (PEM_SUFFIX.length - 5))) {
      return { start: idx, end: cursor + 5 }
    }
    pos = Math.max(cursor, idx + prefix.length)
  }
}

function stickyEnd(re, text, pos) {
  re.lastIndex = pos
  return re.test(text) ? re.lastIndex : pos
}

/** End of the key body after a `BEGIN` marker without `END`, or `from` when no body follows (mirrors the host). */
function unclosedPemBodyEnd(text, from) {
  let pos = from
  for (let next = stickyEnd(PEM_ENCAPSULATED_HEADER_RE, text, pos); next > pos;) {
    pos = next
    next = stickyEnd(PEM_ENCAPSULATED_HEADER_RE, text, pos)
  }
  for (let joint = pos; ; pos = joint) {
    pos = stickyEnd(PEM_BODY_RE, text, joint)
    joint = stickyEnd(PEM_BODY_JOINT_RE, text, pos)
    if (joint === pos) break
  }
  while (pos > from && /[\s\\]/.test(text[pos - 1])) pos -= 1
  return pos
}

/**
 * Replace every PEM private-key block, cut-off ones included, with `[redacted]` (public certificates are kept).
 * @param {string} text @param {(body: string) => boolean} isKey whether what stands after the `BEGIN` marker is a key
 */
export function redactPemBlocks(text, isKey = () => true) {
  if (!text.includes(PEM_BEGIN)) return text
  let out = ''
  let pos = 0
  let endsExhausted = !text.includes(PEM_END)
  for (let begin = pemMarker(text, PEM_BEGIN, 0); begin; begin = pemMarker(text, PEM_BEGIN, pos)) {
    const close = endsExhausted ? null : pemMarker(text, PEM_END, begin.end)
    if (!close) endsExhausted = true
    const end = close ? close.end : unclosedPemBodyEnd(text, begin.end)
    const masked = end > begin.end && isKey(text.slice(begin.end, end))
    out += text.slice(pos, begin.start) + (masked ? REDACTED : text.slice(begin.start, end))
    pos = end
  }
  return out + text.slice(pos)
}

/** Does a word, or the end of a quote, stand before it on the line? A log's time, `|` or `[info]` does not make a sentence. */
function inSentence(text, start) {
  let before = start - 1
  while (text[before] === ' ' || text[before] === '\t') before -= 1
  return before < start - 1 && /[\p{L}_'"`)]/u.test(text[before] ?? '')
}

/** End of the secret value of `name` that starts at `from`, or `from` when nothing there is to be masked. */
function secretValueEnd(text, name, start, from) {
  // The quote that opened `'Name: '` closes it here: the value is empty.
  if (/["']/.test(text[from] ?? '') && text[start - 1] === text[from]) return from
  if (stickyEnd(KEPT_VALUE_RE, text, from) > from) return from
  const sentence = NOUN_NAME_RE.test(name) && inSentence(text, start)
  const re = sentence ? SENTENCE_VALUE_RE : FIELD_VALUE_RE
  re.lastIndex = from
  const found = re.exec(text)
  if (!found) return from
  return sentence && !isTokenShaped(found[1]) ? from : re.lastIndex
}

/** Mask the value of every `Name: value` in text whose name is a secret one. */
function redactFields(text) {
  let out = ''
  let pos = 0
  for (const field of text.matchAll(FIELD_NAME_RE)) {
    if (field.index < pos || !isSensitiveName(field[1])) continue
    const from = field.index + field[0].length
    const end = secretValueEnd(text, field[1], field.index, from)
    if (end === from) continue
    out += `${text.slice(pos, from)}${REDACTED}`
    pos = end
  }
  return out + text.slice(pos)
}

const isPlaceholder = password => /^\[[^\]]*\]$/.test(password)

const redactKnownTokens = text => KNOWN_TOKEN_RES.reduce((out, re) => out.replace(re, REDACTED), text)

const cut = (text, max) => (text.length > max ? `${text.slice(0, max)}… [truncated]` : text)

// Code that strips or builds a PEM block names both markers with no key between them; a key has a line of base64.
const PEM_KEY_LINE_RE = /[A-Za-z0-9+/=]{40}/
// `postgres://${user}:${password}@host`: the code puts the password in, so none is written there.
const INTERPOLATION_RE = /^(?:[$#]?\{[^{}]*\}|\$\w+|%\w)$/

/**
 * Redact source code that somebody applies: a diff, the inserted text of a patch. They must get the code that was verified, so
 * only what is a secret by its own shape goes: private keys, URL passwords, JWTs, known tokens. A name before a value
 * (`key: user.id`, `token=next()`) proves nothing in code. The caller knows from the place in the document that it is code.
 * Code that somebody only reads goes through `redactSnippet`.
 */
export function redactCode(value, { max = Number.POSITIVE_INFINITY } = {}) {
  const text = redactPemBlocks(String(value ?? ''), body => PEM_KEY_LINE_RE.test(body))
    .replace(URL_PASSWORD_RE, (all, lead, password) =>
      (isPlaceholder(password) || INTERPOLATION_RE.test(password) ? all : `${lead}${REDACTED}`))
    .replace(JWT_RE, REDACTED)
  return cut(redactKnownTokens(text), max)
}

/**
 * Redact source code that somebody reads: the lines a finding cites. Beside what `redactCode` masks, the quoted literal under the
 * name of a credential goes (`password: '[redacted]'`): a password in the source can be the finding itself, and reports are passed on.
 * `file` is the path the lines come from: in a file of settings a value without quotes goes too. Without it, those stay.
 */
export function redactSnippet(value, { file, max = Number.POSITIVE_INFINITY } = {}) {
  const settled = maskSettings(redactCode(value), file, isSensitiveName, REDACTED)
  return cut(maskNamedLiterals(settled, isSensitiveName, REDACTED), max)
}

/**
 * Redact credentials from free text (source code: `redactCode`, `redactSnippet`): header lines, auth schemes, JWTs, secret query params / JSON
 * keys, known token shapes.
 */
export function redactText(value, { max = MAX_TEXT } = {}) {
  if (value === undefined || value === null) return ''
  const text = redactFields(redactPemBlocks(redactSecrets(String(value)))
    .replace(URL_PASSWORD_RE, (all, lead, password) => (isPlaceholder(password) ? all : `${lead}${REDACTED}`)))
    .replace(AUTH_SCHEME_RE, (all, scheme, val) => (isTokenShaped(val) ? `${scheme}${REDACTED}` : all))
    .replace(JWT_RE, REDACTED)
    .replace(QUERY_PARAM_RE, (all, sep, name, eq, val) => (isSensitiveName(name) && val && !val.startsWith('[') ? `${sep}${name}${eq}${REDACTED}` : all))
    .replace(JSON_SECRET_RE, (all, prefix, name, val) => (isSensitiveName(name) && val ? `${prefix}${REDACTED}"` : all))
  return cut(redactKnownTokens(text), max)
}

/** Redact secret-bearing query parameters in a path+query or absolute URL. */
export function redactUrl(value) {
  return redactText(value, { max: 4_096 })
}

/** Deep-copy JSON-like data, replacing values under sensitive keys and redacting every string. */
export function redactValue(value, depth = 0) {
  if (depth > 12) return '[depth limit]'
  if (typeof value === 'string') return redactText(value)
  if (Array.isArray(value)) {
    const kept = value.slice(0, MAX_VALUE_ITEMS).map(item => redactValue(item, depth + 1))
    return value.length > MAX_VALUE_ITEMS ? [...kept, { omitted: value.length - MAX_VALUE_ITEMS }] : kept
  }
  if (value && typeof value === 'object') {
    const out = {}
    for (const [key, val] of Object.entries(value)) {
      out[key] = isSensitiveName(key) && val !== null && val !== '' && typeof val !== 'boolean' ? REDACTED : redactValue(val, depth + 1)
    }
    return out
  }
  return value
}

/** Redact a header map: sensitive names become `[redacted]`, other values are text-redacted. */
export function redactHeaders(headers) {
  const out = {}
  if (!headers || typeof headers !== 'object') return out
  for (const [name, val] of Object.entries(headers)) {
    out[name] = isSensitiveName(name) ? REDACTED : redactText(Array.isArray(val) ? val.join(', ') : val, { max: 512 })
  }
  return out
}

// --- Finding facts --------------------------------------------------------------------------------

/**
 * Rendering label only (fix-brief heading): `confirmed` for runtime-confirmed rows, `advisory` for
 * static-verified rows, `unverified` for every lead. List membership and severity come from the
 * server projection (`findingProjection`), never from this label.
 */
export function findingDisposition(f) {
  const isStatic = f?.status === 'static_verified' || f?.verificationTier === 'static_verified' || f?.verificationStatus === 'static_advisory'
  if (isStatic) return 'advisory'
  const runtimeClass = f?.verificationStatus == null || f.verificationStatus === 'runtime_confirmed'
  return f?.status === 'confirmed' && runtimeClass ? 'confirmed' : 'unverified'
}

/**
 * Server-authoritative `{ disposition, effectiveSeverity, excludedReason }` that `runData` attaches to
 * every finding (`projectRunFindings` over the run scope: superseded, out-of-scope, disallowed provenance,
 * tainted fact, merged duplicates, operator suppression, severity override). Fails closed without it.
 */
export function findingProjection(f) {
  const p = f?.projection
  if (!p || typeof p.disposition !== 'string' || !(p.effectiveSeverity in SEVERITY_RANK) || p.excludedReason === undefined) {
    throw new CliError(`Finding ${f?.id ?? '?'} carries no server finding projection; this Kovo server predates it.`, {
      hint: 'Upgrade the Kovo server (`kovo up --pull`) so CLI/MCP results match the report and SARIF.',
    })
  }
  return p
}

/** Listed at all: not excluded from the report (superseded, out of scope, tainted, merged duplicate, ...). */
export function isListedFinding(f) {
  return findingProjection(f).excludedReason === null
}

/** Reportable = the report/SARIF headline set: confirmed or static advisory, never excluded or suppressed. */
export function isReportableFinding(f) {
  const p = findingProjection(f)
  return p.excludedReason === null && (p.disposition === 'confirmed' || p.disposition === 'advisory')
}

export function findReplaySpec(runData, finding) {
  const specs = Array.isArray(runData?.replaySpecs) ? runData.replaySpecs : []
  return specs.find(s => s && finding?.replaySpecId && s.id === finding.replaySpecId)
    ?? specs.find(s => s && s.findingId === finding?.id)
    ?? null
}

export function retestHistory(runData, findingId) {
  return (Array.isArray(runData?.retestRuns) ? runData.retestRuns : [])
    .filter(r => r && r.findingId === findingId)
    .sort((a, b) => Number(b.createdAt ?? 0) - Number(a.createdAt ?? 0))
}

/** Every `{ request: { origin, method, pathAndQuery } }` step in a replay spec, in document order. */
export function replaySteps(spec) {
  const steps = []
  const seen = new Set()
  const visit = (node, depth) => {
    if (!node || typeof node !== 'object' || depth > 6 || seen.has(node)) return
    seen.add(node)
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1)
      return
    }
    const req = node.request
    if (req && typeof req === 'object' && typeof req.method === 'string' && typeof req.pathAndQuery === 'string') {
      steps.push({ id: node.id, role: node.role, description: node.description, request: req })
      return
    }
    for (const val of Object.values(node)) visit(val, depth + 1)
  }
  visit(spec, 0)
  if (!steps.length && spec && typeof spec.method === 'string' && typeof spec.pathAndQuery === 'string') {
    steps.push({ id: 'request', role: 'probe', request: { origin: spec.origin ?? spec.targetOrigin, method: spec.method, pathAndQuery: spec.pathAndQuery, headers: spec.headers, jsonBody: spec.jsonBody } })
  }
  return steps
}

function stripQuery(path) {
  return String(path ?? '').split(/[?#]/)[0]
}

/** `METHOD origin/path` (query stripped) from the probe step, proof target, or first exchange. */
export function findingEndpoint(finding, spec, runData) {
  const steps = replaySteps(spec?.spec)
  const step = steps.find(s => s.role === 'probe') ?? steps[0]
  const target = step?.request ?? spec?.proofReceipt?.receipt?.target
  if (target?.method && target?.pathAndQuery) {
    return redactUrl(`${String(target.method).toUpperCase()} ${target.origin ?? finding?.origin ?? ''}${stripQuery(target.pathAndQuery)}`)
  }
  const exchanges = Array.isArray(runData?.exchangesSummary) ? runData.exchangesSummary : []
  const ex = exchanges.find(e => (finding?.exchangeIds ?? []).includes(e?.id))
  if (ex?.method && ex?.pathAndQuery) return redactUrl(`${String(ex.method).toUpperCase()} ${ex.origin ?? finding?.origin ?? ''}${stripQuery(ex.pathAndQuery)}`)
  return null
}

const OBSERVED_KEYS = [
  // signed-URL mint / upload policy oracle facts
  'provider', 'bucket', 'signatureParam', 'algorithm', 'writeReason', 'policyField', 'policyFields', 'conditions',
  'contentLengthRange', 'acl', 'keyPrefix', 'expiresInSec', 'controlStatus', 'probeStatus',
  // XFF rate-limit progression facts
  'limitPolicy', 'step', 'baselineRemaining', 'spoofedRemaining', 'spoofedFollowUpRemaining', 'postSpoofControlRemaining',
  // XFF throttle-differential witness facts (no limit-policy header: statuses, never remaining-quota counters)
  'witness', 'passStatus', 'baselinePassCount', 'baselineThrottledCount',
]

/** Parse the (possibly 600-char truncated) JSON `verification.observed` string into known primitive facts. */
export function parseObservedFacts(observed) {
  if (observed && typeof observed === 'object') return pickKnown(observed)
  if (typeof observed !== 'string' || !observed.trim()) return {}
  try {
    const parsed = JSON.parse(observed)
    if (parsed && typeof parsed === 'object') return pickKnown(parsed)
  } catch { /* truncated JSON: fall back to per-key extraction below */ }
  const facts = {}
  for (const key of OBSERVED_KEYS) {
    const m = new RegExp(`"${key}"\\s*:\\s*("(?:[^"\\\\]|\\\\.)*"|-?\\d+(?:\\.\\d+)?|true|false|null)`).exec(observed)
    if (!m) continue
    try {
      facts[key] = JSON.parse(m[1])
    } catch { /* partial value: skip */ }
  }
  return redactValue(facts)
}

function pickKnown(obj) {
  const facts = {}
  for (const key of OBSERVED_KEYS) if (obj[key] !== undefined) facts[key] = obj[key]
  return redactValue(facts)
}

function hopTarget(target) {
  if (!target || typeof target !== 'object') return typeof target === 'string' ? redactUrl(stripQuery(target)) : null
  const label = [target.method, `${target.origin ?? ''}${stripQuery(target.pathAndQuery ?? target.path ?? '')}`].filter(Boolean).join(' ')
  return label ? redactUrl(label) : null
}

/** Compact composite (multi-hop) chain summary from the finding evidence or the proof receipt. */
export function compositeSummary(finding, spec) {
  const holder = [finding?.evidence, spec?.proofReceipt].find(h => h && typeof h === 'object' && h.compositeReceipt)
  if (!holder) return null
  const receipt = holder.compositeReceipt
  const verification = holder.compositeVerification ?? {}
  const hops = Array.isArray(receipt?.hops) ? receipt.hops : []
  return redactValue({
    chainId: receipt?.chainId ?? null,
    terminalVulnClass: receipt?.terminalVulnClass ?? holder.terminalOracleFamily ?? null,
    replayMode: receipt?.replayMode ?? null,
    hopCount: holder.hopCount ?? hops.length,
    hops: hops.slice(0, 12).map(h => ({
      hopId: h?.hopId ?? null,
      surface: h?.surface ?? null,
      target: hopTarget(h?.target),
      produces: Array.isArray(h?.producedCapabilities) ? capList(h.producedCapabilities, MAX_CAPABILITIES) : [],
      consumes: Array.isArray(h?.consumedCapabilities) ? capList(h.consumedCapabilities, MAX_CAPABILITIES) : [],
    })),
    verification: {
      confirmed: verification.confirmed ?? null,
      reason: verification.reason ?? null,
      failedStage: verification.failedStage ?? null,
      terminalOracleFamily: verification.terminalOracleFamily ?? holder.terminalOracleFamily ?? null,
      terminalEndpoint: hopTarget(verification.terminalEndpoint ?? holder.terminalEndpoint),
      verifiedEdges: Array.isArray(verification.verifiedEdges) ? verification.verifiedEdges.length : null,
    },
  })
}

/** Structured, redacted proof facts: replay verdict, oracle receipt, parsed oracle observations, composite chain. */
export function proofFacts(finding, spec) {
  const diff = spec?.lastVerificationDiff
  const receipt = spec?.proofReceipt
  const corroboration = spec?.spec?.kernelCorroboration
  const facts = {
    replaySpecKind: spec?.spec?.kind ?? null,
    replayAttempts: spec?.attemptCount ?? null,
    verifiedInline: spec?.verifiedInline ?? null,
    proofVerdict: spec?.proofVerdict ?? null,
    lastReplay: diff ? {
      verdict: diff.verdict ?? null,
      controlPassed: diff.controlPassed ?? null,
      failedStepId: diff.failedStepId ?? null,
      assertion: diff.assertionSummary ? {
        expected: redactText(diff.assertionSummary.expected, { max: 400 }),
        observed: redactText(diff.assertionSummary.observed, { max: 400 }),
        reason: diff.assertionSummary.reason ? redactText(diff.assertionSummary.reason, { max: 400 }) : null,
      } : null,
      steps: (Array.isArray(diff.stepStatuses) ? diff.stepStatuses : []).slice(0, 12).map(s => ({ id: s?.id, role: s?.role, status: s?.status ?? null })),
    } : null,
    oracle: receipt?.verification || receipt?.receipt ? {
      vulnClass: receipt?.verification?.vulnClass ?? receipt?.receipt?.vulnClass ?? null,
      rule: receipt?.verification?.rule ?? null,
      confirmed: receipt?.verification?.confirmed ?? null,
      reason: receipt?.verification?.reason ? redactText(receipt.verification.reason, { max: 600 }) : null,
      target: hopTarget(receipt?.receipt?.target),
      observedFacts: parseObservedFacts(receipt?.verification?.observed),
    } : null,
    corroboration: corroboration && typeof corroboration === 'object' ? {
      oracleId: corroboration.oracleId ?? null,
      verdict: corroboration.verdict ?? null,
      confirmedAt: corroboration.confirmedAt ?? null,
    } : null,
    composite: compositeSummary(finding, spec),
  }
  return facts
}

// --- cURL reproduction ----------------------------------------------------------------------------

/** Single-quote an argument of the cURL command, which the prompt shows as a `bash` block on every OS. */
function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`
}

/** Build one redacted cURL command for a replay step request. */
export function curlForRequest(req, { fallbackOrigin } = {}) {
  const origin = req?.origin ?? fallbackOrigin ?? ''
  const method = String(req?.method ?? 'GET').toUpperCase()
  const parts = ['curl -sS -i']
  if (method !== 'GET') parts.push(`-X ${method}`)
  parts.push(shellQuote(`${origin}${redactUrl(req?.pathAndQuery ?? '/')}`))
  for (const [name, val] of Object.entries(redactHeaders(req?.headers))) parts.push(`-H ${shellQuote(`${name}: ${val}`)}`)
  const persona = req?.persona && !/^anon/i.test(String(req.persona)) ? String(req.persona) : null
  const carriesAuth = Object.keys(req?.headers ?? {}).some(h => ['cookie', 'authorization'].includes(h.toLowerCase()))
  if ((persona || req?.session) && !carriesAuth) {
    parts.push(`-H ${shellQuote(`Cookie: <session for ${persona ? `persona ${persona}` : 'the authenticated session'}>`)}`)
  }
  let body
  if (req?.jsonBody !== undefined) {
    if (!Object.keys(req?.headers ?? {}).some(h => h.toLowerCase() === 'content-type')) parts.push(`-H ${shellQuote('Content-Type: application/json')}`)
    body = JSON.stringify(redactValue(req.jsonBody))
  } else if (typeof req?.textBody === 'string') {
    body = redactText(req.textBody, { max: MAX_BODY })
  }
  if (body !== undefined) parts.push(`--data-raw ${shellQuote(body.length > MAX_BODY ? `${body.slice(0, MAX_BODY)}…` : body)}`)
  if (req?.followRedirects) parts.push('-L')
  return parts.join(' \\\n  ')
}

/**
 * Redacted cURL of the requests a replay spec names, each once, or `null` when no replayable request is known. The spec of a
 * proof names the request that shows the finding twice (probe and control): that is one command, not a comparison.
 */
export function redactedCurl(finding, spec, runData) {
  const steps = replaySteps(spec?.spec)
  if (steps.length) {
    const byCommand = new Map()
    for (const s of steps.filter(s => s.role !== 'cleanup')) {
      const command = curlForRequest(s.request, { fallbackOrigin: finding?.origin })
      if (!byCommand.has(command)) byCommand.set(command, s)
    }
    const runnable = [...byCommand]
    const blocks = runnable.slice(0, MAX_CURL_STEPS).map(([command, s]) => {
      const label = [s.role, s.id].filter(Boolean).join(' ')
      const desc = s.description ? ` — ${redactText(s.description, { max: 160 }).replace(/\s+/g, ' ')}` : ''
      return `# ${label || 'step'}${desc}\n${command}`
    })
    const omitted = runnable.length - MAX_CURL_STEPS
    if (omitted > 0) blocks.push(`# … ${omitted} more step(s) omitted; the full chain is in the replay spec (kovo_verify_fix replays all of it).`)
    return blocks.join('\n\n')
  }
  const exchanges = Array.isArray(runData?.exchangesSummary) ? runData.exchangesSummary : []
  const ex = exchanges.find(e => (finding?.exchangeIds ?? []).includes(e?.id))
  if (ex?.method && ex?.pathAndQuery) return `# recorded exchange ${ex.id}\n${curlForRequest({ origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery })}`
  return null
}

// --- Finding detail + fix brief -------------------------------------------------------------------

/** One-line list entry for `kovo_list_findings`. */
export function summarizeFinding(finding, runData, runId) {
  const spec = findReplaySpec(runData, finding)
  const sev = findingProjection(finding).effectiveSeverity
  return {
    id: finding.id,
    runId,
    title: redactText(finding.title, { max: 300 }),
    severity: sev,
    ...(sev !== finding.severity ? { reportedSeverity: finding.severity } : {}),
    status: finding.status,
    category: finding.category ?? null,
    cwe: finding.cwe ?? null,
    origin: finding.origin ? redactUrl(finding.origin) : null,
    endpoint: findingEndpoint(finding, spec, runData),
    triageStatus: finding.operatorTriage?.status ?? 'open',
    verificationTier: finding.verificationTier ?? null,
    // Server invariant `retest_confirmed_only`: Verify Fix replays only confirmed rows with a bound spec.
    replayable: finding.status === 'confirmed' && Boolean(finding.replaySpecId),
    summary: redactText(finding.reason, { max: 300 }),
  }
}

/** The steps as one script, `null` when the server says one is missing; else what the replay spec names. */
function wholeWay(found, named) {
  const steps = found?.reproduction
  if (steps?.kind === 'steps') return redactText(steps.script, { max: Number.POSITIVE_INFINITY })
  return steps?.kind === 'incomplete' ? null : named()
}

/**
 * Full structured, redacted finding detail for `kovo_get_finding` and `findings.json`. `found`: the server's plain title and
 * steps for it (`report-steps.mjs`); `null` when the server gave none.
 * @param {any} finding @param {any} runData @param {string} runId
 * @param {import('./report-steps.mjs').FindingReproduction | null} found
 */
export function findingDetail(finding, runData, runId, found = null) {
  const spec = findReplaySpec(runData, finding)
  const retests = retestHistory(runData, finding.id)
  const codeLocations = Array.isArray(finding.codeLocations) ? finding.codeLocations : []
  return {
    ...summarizeFinding(finding, runData, runId),
    ...(found === null ? {} : { title: redactText(found.title), category: found.className ?? finding.category ?? null }),
    verificationStatus: finding.verificationStatus ?? null,
    disposition: findingDisposition(finding),
    project: runData?.project?.name ?? null,
    confidence: finding.confidence ?? null,
    findingKind: finding.findingKind ?? null,
    reason: redactText(finding.reason),
    impact: finding.impact ? redactText(finding.impact) : null,
    remediation: finding.remediation ? redactText(finding.remediation) : null,
    verification: finding.verification ? redactText(finding.verification) : null,
    recheck: finding.recheck ? redactText(finding.recheck) : null,
    counterevidence: finding.counterevidence ? redactText(finding.counterevidence) : null,
    runtimeProofGap: finding.runtimeProofGap ? redactText(finding.runtimeProofGap) : null,
    triage: finding.operatorTriage ? {
      status: finding.operatorTriage.status,
      severityOverride: finding.operatorTriage.severityOverride ?? null,
      notes: redactText(finding.operatorTriage.notes ?? ''),
      updatedAt: finding.operatorTriage.updatedAt ?? null,
    } : null,
    codeLocations: codeLocations.slice(0, MAX_CODE_LOCATIONS).map(loc => ({
      repo: loc.repo,
      file: loc.file,
      startLine: loc.startLine,
      endLine: loc.endLine,
      ...(loc.label ? { label: redactText(loc.label, { max: 200 }) } : {}),
      ...(loc.snippet ? { snippet: redactSnippet(loc.snippet, { file: loc.file, max: MAX_SNIPPET }) } : {}),
    })),
    proof: proofFacts(finding, spec),
    retests: retests.slice(0, MAX_RETESTS).map(r => ({
      verdict: r.verdict,
      summary: redactText(r.summary, { max: 400 }),
      createdAt: r.createdAt ? new Date(Number(r.createdAt)).toISOString() : null,
      ...(r.patchBrokeHopId ? { patchBrokeHopId: r.patchBrokeHopId } : {}),
    })),
    omitted: {
      codeLocations: Math.max(0, codeLocations.length - MAX_CODE_LOCATIONS),
      retests: Math.max(0, retests.length - MAX_RETESTS),
    },
    curl: wholeWay(found, () => redactedCurl(finding, spec, runData)),
    reproduction: found?.reproduction ?? null,
  }
}

/** Tri-state oracle confirmation: only a literal boolean may claim (or deny) confirmation; null/absent is unknown. */
function confirmationLabel(confirmed) {
  return confirmed === true ? 'confirmed' : confirmed === false ? 'not confirmed' : 'confirmation unknown'
}

/** Tri-state replay control outcome: null/absent is unknown, never "did not pass" (or "passed"). */
function controlLabel(passed) {
  return passed === true ? 'passed' : passed === false ? 'did not pass' : 'outcome unknown'
}

function replayLine(replay) {
  const steps = replay.steps?.length
    ? `; steps ${replay.steps.map(s => `${s.role ?? s.id}=${s.status ?? '-'}`).join(', ')}`
    : ''
  return `Last replay verdict: ${replay.verdict}; control ${controlLabel(replay.controlPassed)}${steps}`
}

function bullet(lines) {
  return lines.filter(Boolean).map(line => `- ${line}`).join('\n')
}

function code(text) {
  return `\`${String(text).replace(/`/g, "'")}\``
}

/**
 * Markdown fix brief for a coding agent. `detail` is the output of `findingDetail`, or a finding seen live and judged
 * (`LiveVerifiedFinding` in `live-verified.mjs`): that one has no severity, no replay and no triage, and is never called proven.
 */
export function formatFixPrompt(detail) {
  // Final defense-in-depth pass: every interpolated field (endpoint, origin, proof lines, cURL) is scrubbed again, code as code.
  const prose = text => redactText(text, { max: Number.POSITIVE_INFINITY })
  const sections = []
  const addProse = text => sections.push(prose(text))
  const disposition = detail.disposition ?? findingDisposition(detail)
  const seenLive = disposition === 'live_verified'
  addProse(`# Fix: ${detail.title}`)
  addProse(bullet([
    seenLive
      ? `**Level:** ${LIVE_VERIFIED} (not proven, no severity)`
      : `**Severity:** ${String(detail.severity).toUpperCase()}${detail.reportedSeverity ? ` (reported ${detail.reportedSeverity}, operator override)` : ''}`,
    detail.cwe ? `**CWE:** ${detail.cwe}` : null,
    detail.category ? `**Category:** ${detail.category}` : null,
    seenLive
      ? null
      : `**Status:** ${detail.status}${detail.verificationTier ? ` · tier ${detail.verificationTier}` : ''} · triage ${detail.triageStatus}`,
    detail.endpoint ? `**Endpoint:** ${code(detail.endpoint)}` : detail.origin ? `**Origin:** ${code(detail.origin)}` : null,
    `**Kovo finding:** ${code(detail.id)} in run ${code(detail.runId)}`,
  ]))

  const observed = [detail.reason, detail.impact ? `**Impact:** ${detail.impact}` : null, detail.verification ? `**How it was verified:** ${detail.verification}` : null]
  // Only runtime-confirmed rows may claim confirmation; leads and static advisories say what they are.
  const observedHeading = seenLive
    ? `## What Kovo saw (not proven)\n\n${LIVE_VERIFIED_MEANS}`
    : disposition === 'confirmed'
      ? '## What Kovo confirmed'
      : disposition === 'advisory'
        ? '## What Kovo verified statically (not runtime-confirmed)'
        : '## Unverified lead (not confirmed by Kovo)\n\nKovo did not confirm this observation; reproduce it before changing code.'
  addProse(`${observedHeading}\n\n${observed.filter(Boolean).join('\n\n')}`)

  if (detail.codeLocations?.length) {
    sections.push(`## Source locations\n\n${detail.codeLocations.map(loc => {
      const lines = `${loc.startLine}${loc.endLine && loc.endLine !== loc.startLine ? `-${loc.endLine}` : ''}`
      const head = prose(`- ${code(`${loc.file}:${lines}`)}${loc.repo ? ` (${loc.repo})` : ''}${loc.label ? ` — ${loc.label}` : ''}`)
      return loc.snippet ? `${head}\n\n\`\`\`\n${redactSnippet(loc.snippet, { file: loc.file }).replace(/```/g, "'''")}\n\`\`\`` : head
    }).join('\n')}${detail.omitted?.codeLocations ? `\n- … ${detail.omitted.codeLocations} more source location(s) omitted` : ''}`)
  }

  const proof = detail.proof ?? {}
  const proofLines = [
    proof.replaySpecKind ? `Replay spec: ${proof.replaySpecKind}${proof.replayAttempts ? ` (${proof.replayAttempts} attempt(s))` : ''}${proof.verifiedInline ? ', verified inline' : ''}` : null,
    proof.lastReplay ? replayLine(proof.lastReplay) : null,
    proof.lastReplay?.assertion ? `Assertion: expected ${proof.lastReplay.assertion.expected}; observed ${proof.lastReplay.assertion.observed}` : null,
    proof.oracle
      ? `Oracle ${proof.oracle.rule ?? proof.oracle.vulnClass ?? 'receipt'}: ${confirmationLabel(proof.oracle.confirmed)}`
        + (proof.oracle.reason ? ` — ${proof.oracle.reason}` : '')
      : null,
    proof.oracle && Object.keys(proof.oracle.observedFacts ?? {}).length
      ? `Observed: ${Object.entries(proof.oracle.observedFacts).map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ')}`
      : null,
    proof.corroboration ? `Kernel corroboration: ${proof.corroboration.oracleId ?? 'oracle'} → ${proof.corroboration.verdict ?? 'unknown'}` : null,
    proof.composite ? `Composite chain (${proof.composite.hopCount} hop(s)) → ${proof.composite.terminalVulnClass ?? 'terminal impact'}: ${proof.composite.hops.map(h => `${h.hopId ?? '?'}${h.target ? ` ${h.target}` : ''}`).join(' → ')}` : null,
    detail.counterevidence ? `Counterevidence considered: ${detail.counterevidence}` : null,
  ]
  if (proofLines.some(Boolean)) addProse(`## ${seenLive ? 'What speaks against it' : 'Proof'}\n\n${bullet(proofLines)}`)

  if (detail.curl) {
    addProse(`## Reproduce (secrets redacted)\n\nRun only against the environment you are authorized to test. Replace \`[redacted]\` / \`<session …>\` placeholders with a test account's credentials.\n\n\`\`\`bash\n${detail.curl}\n\`\`\``)
  }

  const checklist = [
    ...(seenLive ? ['Check that this is a fault and not intended, before you change any code.'] : []),
    ...(detail.remediation ? detail.remediation.split(/\n+|(?<=\.)\s+(?=[A-Z])/).map(s => s.trim().replace(/^[-*]\s*/, '')).filter(Boolean) : []),
    'Add a regression test that replays the request above and asserts the fixed (denied/sanitized) behavior.',
  ]
  addProse(`## Remediation checklist\n\n${checklist.map(item => `- [ ] ${item}`).join('\n')}`)

  const rescan = kovoCommand(['scan', '--origin', detail.origin ?? '<origin>'])
  const verifyArgs = JSON.stringify({ findingId: detail.id, runId: detail.runId })
  addProse(detail.replayable
    ? `## Verify the fix\n\nDeploy the fix to the scanned environment, then call the \`kovo_verify_fix\` tool with ${code(verifyArgs)}. Kovo re-runs its recorded replay spec server-side and reports \`fixed: true\` when the issue no longer reproduces. If it is fixed, mark it with \`kovo_triage_finding\` (\`status: "fixed"\`).`
    : seenLive
      ? '## Verify the fix\n\nKovo has no replay of this finding, so `kovo_verify_fix` cannot check it. '
        + `Deploy the fix, repeat the steps above, and scan again (\`${rescan}\`).`
      : `## Verify the fix\n\n${detail.status === 'confirmed' ? 'This finding has no declarative replay spec' : 'Kovo has not confirmed this finding'}, so one-click \`kovo_verify_fix\` is unavailable. Re-scan the origin (\`${rescan}\`) after deploying the fix, then mark it with \`kovo_triage_finding\` (\`status: "fixed"\`).`)

  return `${sections.join('\n\n')}\n`
}
