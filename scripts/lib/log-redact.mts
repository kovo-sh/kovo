/**
 * Redaction for log text quoted into generated briefs, dossiers and stderr (ci-auto-heal, post-merge P0 retries).
 * Strips ANSI escapes, masks secrets, and rewrites absolute home directory prefixes (`/home/<user>/`,
 * `/Users/<user>/`, `/root/`) to `~/`: worker nodes have different homes, and the dispatcher's brief lint
 * (`hardcoded-home-repo-path` in scripts/check-worker-brief.mjs) refuses a brief quoting a devbox home path.
 */
import { mkdirSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname } from 'node:path'

const MASK = '[redacted]'
/** Provider keys, GitHub / Slack tokens and AWS key ids, recognised by their issuer prefix (`x-pk-and-y` is a slug). */
const PREFIXED_SECRET_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|(?<![\w-])(?:sk|pk|rk)-[A-Za-z0-9_-]{12,}|xox[abp]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{12,})/g
/** `Bearer <value>`: 16+ characters, or 8+ with a digit (prose such as "Bearer authentication" stays). */
const BEARER_RE = /(?<=\bBearer\s+)(?:[\w.~+/=-]{16,}|(?=[A-Za-z_.~+/=-]*\d)[\w.~+/=-]{8,})/gi
/** `--token <value>`, `password <value>`: only a value mixing letters and digits, never a file path or a prose word. */
const SPACED_SECRET_RE =
  /(?<=(?:token|api[_-]?key|password|secret)[ \t]+)(?=[\w+=-]*\d)(?=[\w+=-]*[A-Za-z])[\w+=-]{8,}(?![\w+=./-])/gi
/**
 * `token=<value>`, `"password": "<value>"`, `API_KEY: <value>`: a quoted value up to its closing quote, else up to the next
 * space. A TypeScript / JSON keyword in the value position (`token: string`, `secret=undefined`) or a call (`token = mint(...)`) is not a value.
 */
const ASSIGNED_SECRET_RE =
  /((?:bearer|token|api[_-]?key|password|secret)(?:\\?["'`])?[ \t]*[=:]+[ \t]*)(?!(?:string|number|boolean|unknown|undefined|null|true|false)(?:[\s,;)|}\]]|$)|[A-Za-z_][\w.]*\()(?:(\\?(["'`]))(?!\s)(?:(?!\3)[^\n]){5,}|[^\s"'`\\]\S{4,})/gi
/** A long base64 / hex / path-shaped run; `isReadablePath` tells a path or slug from an opaque value. */
const LONG_RUN_RE = /[A-Za-z0-9+/_-]{48,}={0,2}/g
/** A path word: short, or camelCase / lower / UPPER letters with at most a trailing number. */
const PATH_WORD_RE = /^(?:.{0,8}|(?:[a-z]{0,20}(?:[A-Z][a-z]{1,20})*|[A-Z]{1,20})\d{0,16})$/
/** A content hash or lower-case id inside a file name or finding id (`kernel-<slug>-<sha12>-p0-<hash>`). */
const ID_WORD_RE = /^(?:[0-9a-f]{0,16}|[0-9a-z]{0,12})$/
/** A compact ISO time in an artifact name (`20260102T030405`, optional milliseconds and `Z`): digits only, never a credential. */
const STAMP_WORD_RE = /^20\d{6}T\d{6}(?:\d{3})?Z?$/
/** A letters-only lower-case word beyond hex: with none, joined ids (UUID pairs) stay opaque. */
const PLAIN_WORD_RE = /^[a-z]*[g-z][a-z]*$/
/** Paths and slugs are words joined by separators; random text of this length holds an unreadable piece. */
const isReadablePath = (run: string): boolean => {
  const words = run.split(/[+/_-]/)
  const named = words.some(w => PLAIN_WORD_RE.test(w))
  return (
    !run.endsWith('=') &&
    words.every(w => PATH_WORD_RE.test(w) || STAMP_WORD_RE.test(w) || (named && ID_WORD_RE.test(w)))
  )
}
/** The per-attempt babysitter trip nonce: a `[contract-trip]` line's `nonce=` field or its env assignment. */
const TRIP_NONCE_RE = /(?<=\[contract-trip\][^\n]*\snonce=|\bKOVO_TRIP_NONCE=)\S+/g
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
// `/home/<user>/` and `/Users/<user>/` anywhere (the lint matches anywhere too); `/root/` only at a path start.
const HOME_DIR_RE = /\/(?:home|Users)\/[A-Za-z0-9._-]+\/|(?<![\w.~/-])\/root\//g

export const redact = (s: unknown): string =>
  String(s)
    .replace(ANSI_RE, '')
    .replace(TRIP_NONCE_RE, MASK)
    .replace(PREFIXED_SECRET_RE, MASK)
    .replace(BEARER_RE, MASK)
    .replace(SPACED_SECRET_RE, MASK)
    .replace(ASSIGNED_SECRET_RE, (_m, key: string, quote: string = '') => `${key}${quote}${MASK}`)
    .replace(LONG_RUN_RE, run => (isReadablePath(run) ? run : MASK))
    .replace(HOME_DIR_RE, '~/')

/** Mask credential-shaped values in one run-log line quoted into a report, keeping the rest verbatim. */
export function redactLine(line: string): string {
  return line
    .replace(TRIP_NONCE_RE, MASK)
    .replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 <redacted>')
    .replace(
      /\b([\w-]*(?:token|secret|password|passwd|api[-_]?key|authorization|cookie|session)[\w-]*)=\S+/gi,
      '$1=<redacted>',
    )
    .replace(/\bsk-[A-Za-z0-9_-]{8,}/g, '<redacted>')
}

/**
 * Streaming mask for one known secret: `push` returns the text that is safe to write now and holds back a tail that
 * could be the start of the secret, so a secret split across two chunks never reaches the sink; `end` returns the rest.
 */
export function createSecretMask(secret: string): {
  push: (chunk: string) => string
  end: () => string
} {
  let held = ''
  return {
    push(chunk) {
      const text = (held + chunk).replaceAll(secret, MASK)
      let keep = Math.min(secret.length - 1, text.length)
      while (keep > 0 && !secret.startsWith(text.slice(-keep))) keep--
      held = text.slice(text.length - keep)
      return text.slice(0, text.length - keep)
    },
    end() {
      const rest = held
      held = ''
      return rest
    },
  }
}

const PATH_CHAR_RE = /[A-Za-z0-9._-]/

/**
 * Rewrite the `home` prefix (default `os.homedir()`) to `$HOME` wherever it starts a path in a generated prompt:
 * worker nodes have different home directories and scripts/check-worker-brief.mjs rejects host home paths
 * (`hardcoded-home-repo-path`). Only whole path components match (`/home/u` never rewrites `/home/u2`).
 */
export function sanitizeHomePaths(text: string, home: string = homedir()): string {
  const root = home.replace(/\/+$/, '')
  if (!root) return text
  let out = ''
  let from = 0
  for (let i = text.indexOf(root); i >= 0; i = text.indexOf(root, i + root.length)) {
    const prev = text[i - 1]
    const next = text[i + root.length]
    const startsPath = prev === undefined || !(prev === '/' || PATH_CHAR_RE.test(prev))
    const endsComponent = next === undefined || !PATH_CHAR_RE.test(next)
    if (!startsPath || !endsComponent) continue
    out += `${text.slice(from, i)}$HOME`
    from = i + root.length
  }
  return out + text.slice(from)
}

/**
 * The one writer for generated worker briefs / prompt files in `scripts/**` (guard:
 * `scripts/static-invariants/generated-brief-writer.mts`): briefs quote raw gate / merge / dispatcher log text, so the
 * file always holds `redact(text)` (no devbox home path for the brief lint to refuse, no secret for the provider),
 * mode 0o600, written to a sibling temp file and renamed so a reader never sees a half-written brief.
 */
export function writeGeneratedBrief(file: string, text: string): void {
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, redact(text), { mode: 0o600 })
  renameSync(tmp, file)
}
