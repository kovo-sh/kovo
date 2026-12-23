/**
 * Redaction for log text quoted into generated briefs, dossiers and stderr (ci-auto-heal, post-merge P0 retries).
 * Strips ANSI escapes, masks secrets, and rewrites absolute home directory prefixes (`/home/<user>/`,
 * `/Users/<user>/`, `/root/`) to `~/`: worker nodes have different homes, and the dispatcher's brief lint
 * (`hardcoded-home-repo-path` in scripts/check-worker-brief.mjs) refuses a brief quoting a devbox home path.
 */
import { mkdirSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

const SECRET_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|xox[abp]-[A-Za-z0-9-]{10,})\b|(?<=Bearer\s+)[A-Za-z0-9._~+/=-]{16,}/g
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
// `/home/<user>/` and `/Users/<user>/` anywhere (the lint matches anywhere too); `/root/` only at a path start.
const HOME_DIR_RE = /\/(?:home|Users)\/[A-Za-z0-9._-]+\/|(?<![\w.~/-])\/root\//g

export const redact = (s: unknown): string =>
  String(s).replace(ANSI_RE, '').replace(SECRET_RE, '[redacted]').replace(HOME_DIR_RE, '~/')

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

/** Deep-copy a JSON value with `redact` applied to every string leaf (keys are schema names, left as is). */
const redactJson = (v: unknown): unknown =>
  typeof v === 'string'
    ? redact(v)
    : Array.isArray(v)
      ? v.map(redactJson)
      : v !== null && typeof v === 'object'
        ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redactJson(x)]))
        : v

/**
 * The JSON twin of `writeGeneratedBrief` for structured briefs (e.g. merge-queue rework briefs, whose path is the
 * pointer handed to workers): every string leaf is `redact`ed, the parent dir is created, and the file is written
 * mode 0o600 through a sibling temp file + rename.
 */
export function writeGeneratedBriefJson(file: string, value: unknown): void {
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(redactJson(value), null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, file)
}
