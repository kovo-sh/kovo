/**
 * Redaction for log text quoted into generated briefs, dossiers and stderr (ci-auto-heal, post-merge P0 retries).
 * Strips ANSI escapes, masks secrets, and rewrites absolute home directory prefixes (`/home/<user>/`,
 * `/Users/<user>/`, `/root/`) to `~/`: worker nodes have different homes, and the dispatcher's brief lint
 * (`hardcoded-home-repo-path` in scripts/check-worker-brief.mjs) refuses a brief quoting a devbox home path.
 */
import { renameSync, writeFileSync } from 'node:fs'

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
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, redact(text), { mode: 0o600 })
  renameSync(tmp, file)
}
