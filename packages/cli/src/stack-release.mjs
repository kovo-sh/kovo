// `kovo upgrade` passive update hint: latest published release lookup + 1-line "newer release" notice.
import { httpRequest } from './http.mjs'
import { updateCommand } from './install-behind.mjs'
import { DEFAULT_IMAGE_TAG, compareVersions, installSource } from './version.mjs'

export const RELEASES_LATEST_API = 'https://api.github.com/repos/kovo-sh/kovo/releases/latest'
const COMMITS_API = 'https://api.github.com/repos/kovo-sh/kovo/commits'
const LOOKUP_TIMEOUT_MS = 1_500
export { UPGRADE_COMMAND } from './install-behind.mjs'
const RELEASE_TAG_RE = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/

/** `-1 | 0 | 1` with SemVer prerelease ordering at the core-version tie (`0.0.7-rc.1 < 0.0.7`). */
export function compareReleaseTags(a, b) {
  const core = compareVersions(a, b)
  if (core !== 0) return core
  const preA = String(a).includes('-')
  const preB = String(b).includes('-')
  return preA === preB ? 0 : preA ? -1 : 1
}

/**
 * One anonymous GET of the public GitHub API (no tokens, no telemetry) read by `parse`, or null. Hard `timeoutMs`
 * deadline, never throws.
 * @template T @param {object} ctx @param {string} url @param {string} accept @param {number} timeoutMs
 * @param {(text: string) => T | null} parse @returns {Promise<T | null>}
 */
async function githubGet(ctx, url, accept, timeoutMs, parse) {
  const request = ctx.request ?? httpRequest
  let timer
  const deadline = new Promise(resolve => { timer = setTimeout(() => resolve(null), timeoutMs) })
  const attempt = (async () => {
    try {
      const res = await request(url, { method: 'GET', headers: { accept, 'user-agent': 'kovo' }, timeoutMs })
      if (res.status !== 200 || String(res.text ?? '').length > 512 * 1024) return null
      return parse(res.text)
    } catch {
      return null
    }
  })()
  try {
    return await Promise.race([attempt, deadline])
  } finally {
    clearTimeout(timer)
  }
}

/** Latest published Kovo release tag (`vX.Y.Z`), or null when GitHub did not say. */
export async function fetchLatestReleaseTag(ctx, { timeoutMs = LOOKUP_TIMEOUT_MS } = {}) {
  return githubGet(ctx, RELEASES_LATEST_API, 'application/vnd.github+json', timeoutMs, text => {
    const body = JSON.parse(text)
    const tag = typeof body?.tag_name === 'string' ? body.tag_name.trim() : ''
    if (body?.draft === true || body?.prerelease === true || !RELEASE_TAG_RE.test(tag)) return null
    return tag.startsWith('v') ? tag : `v${tag}`
  })
}

/** The newest commit of a git ref (branch, tag or commit), or null when GitHub did not say. @param {string} ref */
export async function fetchNewestCommit(ctx, ref) {
  const url = `${COMMITS_API}/${encodeURIComponent(ref)}`
  return githubGet(ctx, url, 'application/vnd.github.sha', LOOKUP_TIMEOUT_MS, text => {
    const sha = text.trim()
    return /^[0-9a-f]{40}$/.test(sha) ? sha : null
  })
}

/**
 * Whether the passive update hint may hit the network. Opt-outs: `--json`, `KOVO_DISABLE_UPDATE_CHECK=1`,
 * `KOVO_OFFLINE=1`. Without an injected `ctx.latestRelease`, the real lookup only runs for interactive
 * terminals (never in CI, pipes, or `node --test`).
 */
function updateHintEnabled(ctx, flags) {
  if (flags.json) return false
  const env = ctx.env ?? {}
  if (env.KOVO_DISABLE_UPDATE_CHECK === '1' || process.env.KOVO_DISABLE_UPDATE_CHECK === '1') return false
  if (env.KOVO_OFFLINE === '1') return false
  if (typeof ctx.latestRelease === 'function') return true
  return Boolean(process.stdout.isTTY) && !process.env.NODE_TEST_CONTEXT && !env.CI
}

/**
 * 1-line non-blocking "newer release available" hint for text-mode `doctor` / `status` / `upgrade`. A git install follows its
 * ref, not the releases, so it gets none.
 */
export async function maybePrintUpdateHint(ctx, flags, currentTag) {
  if (!updateHintEnabled(ctx, flags)) return null
  const update = updateCommand(ctx)
  if (update.kind === 'pinned' || (ctx.installSource ?? installSource)().kind !== 'package') return null
  let latest = null
  try {
    latest = typeof ctx.latestRelease === 'function' ? await ctx.latestRelease() : await fetchLatestReleaseTag(ctx)
  } catch {
    return null
  }
  if (typeof latest !== 'string' || !RELEASE_TAG_RE.test(latest)) return null
  const current = RELEASE_TAG_RE.test(String(currentTag ?? '')) ? String(currentTag) : DEFAULT_IMAGE_TAG
  if (compareReleaseTags(latest, current) <= 0) return null
  const tag = latest.startsWith('v') ? latest : `v${latest}`
  ctx.err(`[kovo] Update available: Kovo ${tag} (you have ${current.startsWith('v') ? current : `v${current}`}) — run \`${update.command}\``)
  return tag
}
