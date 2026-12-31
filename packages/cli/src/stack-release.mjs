// `kovo upgrade` passive update hint: latest published release lookup + 1-line "newer release" notice.
import { updateCommand } from './install-behind.mjs'
import { outsideRequest } from './outside-request.mjs'
import { isPrivacySwitchOn } from './privacy-switch.mjs'
import { DEFAULT_IMAGE_TAG, compareVersions, installSource } from './version.mjs'

export const RELEASES_LATEST_API = 'https://api.github.com/repos/kovo-sh/kovo/releases/latest'
const COMMITS_API = 'https://api.github.com/repos/kovo-sh/kovo/commits'
const LOOKUP_TIMEOUT_MS = 1_500
/** GitHub ends its own slow requests with HTTP 504 after about 10 s; a lookup the user waits for must see that answer. */
const PATIENT_TIMEOUT_MS = 15_000
/** How long Kovo waits before each new try of a download that a passing outage ended. */
export const RETRY_PAUSES_MS = Object.freeze([2_000, 4_000, 8_000])
const RELEASE_TAG_RE = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/

/** `-1 | 0 | 1` in SemVer order: `0.0.7-rc.2 < 0.0.7-rc.10 < 0.0.7`. @param {string} a @param {string} b @returns {-1 | 0 | 1} */
export function compareReleaseTags(a, b) {
  const core = compareVersions(a, b)
  if (core !== 0) return core
  const [x, y] = [a, b].map(tag => /-([^+]*)/.exec(String(tag))?.[1].split('.') ?? null)
  if (x === null || y === null) return x === y ? 0 : x === null ? 1 : -1
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const order = comparePrereleasePart(x[i], y[i])
    if (order !== 0) return order
  }
  return 0
}

/** A missing part is older than any, a number older than a word. @param {string | undefined} a @param {string | undefined} b @returns {-1 | 0 | 1} */
function comparePrereleasePart(a, b) {
  if (a === b) return 0
  if (a === undefined || b === undefined) return a === undefined ? -1 : 1
  const [numA, numB] = [/^\d+$/.test(a), /^\d+$/.test(b)]
  if (numA !== numB) return numA ? -1 : 1
  const older = numA ? Number(a) < Number(b) : a < b
  return older ? -1 : 1
}

/**
 * How long a lookup may take: a `passing` one (a hint beside other work) is a single short try; a `patient` one (the user
 * waits for this answer) tries again after an outage and `say`s so once.
 * @typedef {{ kind: 'passing' } | { kind: 'patient', say: (line: string) => void }} Patience
 * @typedef {{ kind: 'answered', value: string } | { kind: 'unanswered', reason: string }} Lookup
 */

/**
 * One try. `outage` (HTTP 500-599, no connection, no answer in time) is worth another one. The reason names the status,
 * never the body: an outage page is HTML.
 * @returns {Promise<Lookup | { kind: 'outage', reason: string }>}
 */
async function githubTry(ctx, url, accept, timeoutMs, parse) {
  const request = ctx.request ?? outsideRequest
  let timer
  const deadline = new Promise(resolve => {
    timer = setTimeout(() => resolve({ kind: 'outage', reason: 'GitHub did not answer in time.' }), timeoutMs)
  })
  const attempt = (async () => {
    let res
    try {
      res = await request(url, { method: 'GET', headers: { accept, 'user-agent': 'kovo' }, timeoutMs })
    } catch (error) {
      return { kind: 'outage', reason: `GitHub could not be reached (${error?.message || error?.code || error}).` }
    }
    if (res.status >= 500) return { kind: 'outage', reason: `GitHub has a problem (HTTP ${res.status}).` }
    if (res.status === 403 || res.status === 429) {
      return { kind: 'unanswered', reason: `GitHub limits requests from this network (HTTP ${res.status}). ${limitEnd(ctx, res.headers ?? {})}` }
    }
    const value = res.status === 200 && String(res.text ?? '').length <= 512 * 1024 ? parse(res.text) : null
    return value === null ? { kind: 'unanswered', reason: `GitHub gave no usable answer (HTTP ${res.status}).` } : { kind: 'answered', value }
  })()
  try {
    return await Promise.race([attempt, deadline])
  } finally {
    clearTimeout(timer)
  }
}

/** When to ask again: `retry-after` (seconds or a date), else the reset time of a used-up quota. */
function limitEnd(ctx, headers) {
  const after = headers['retry-after']
  const reset = headers['x-ratelimit-reset']
  let at = NaN
  if (after) at = /^\d+$/.test(after) ? ctx.now() + Number(after) * 1000 : Date.parse(after)
  else if (reset && (headers['x-ratelimit-remaining'] ?? '0') === '0') at = Number(reset) * 1000
  if (Number.isNaN(new Date(at).getTime())) return 'Wait a minute, then try again.'
  const minutes = Math.max(1, Math.ceil((at - ctx.now()) / 60_000))
  return `Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`
}

/**
 * Every GitHub call of the CLI's update checks: an anonymous GET of the public API (no tokens, no telemetry) read by
 * `parse` (null: not an answer). Never throws.
 * @param {object} ctx @param {string} url @param {string} accept @param {Patience} patience
 * @param {(text: string) => string | null} parse @returns {Promise<Lookup>}
 */
async function githubGet(ctx, url, accept, patience, parse) {
  if (patience.kind === 'passing') {
    const answer = await githubTry(ctx, url, accept, LOOKUP_TIMEOUT_MS, parse)
    return answer.kind === 'outage' ? { kind: 'unanswered', reason: answer.reason } : answer
  }
  for (let attempt = 0; ; attempt += 1) {
    const answer = await githubTry(ctx, url, accept, PATIENT_TIMEOUT_MS, parse)
    if (answer.kind !== 'outage') return answer
    if (attempt === RETRY_PAUSES_MS.length) return { kind: 'unanswered', reason: `${answer.reason} Wait a minute, then try again.` }
    if (attempt === 0) patience.say(`[kovo] ${answer.reason} Trying again ...`)
    await ctx.sleep(RETRY_PAUSES_MS[attempt])
  }
}

/** Latest published Kovo release tag (`vX.Y.Z`). @param {Patience} patience */
export async function fetchLatestReleaseTag(ctx, patience) {
  return githubGet(ctx, RELEASES_LATEST_API, 'application/vnd.github+json', patience, text => {
    let body
    try {
      body = JSON.parse(text)
    } catch {
      return null
    }
    const tag = typeof body?.tag_name === 'string' ? body.tag_name.trim() : ''
    if (body?.draft === true || body?.prerelease === true || !RELEASE_TAG_RE.test(tag)) return null
    return tag.startsWith('v') ? tag : `v${tag}`
  })
}

/** The newest commit of a git ref (branch, tag or commit). @param {string} ref @param {Patience} patience */
export async function fetchNewestCommit(ctx, ref, patience) {
  const url = `${COMMITS_API}/${encodeURIComponent(ref)}`
  return githubGet(ctx, url, 'application/vnd.github.sha', patience, text => {
    const sha = text.trim()
    return /^[0-9a-f]{40}$/.test(sha) ? sha : null
  })
}

/**
 * Whether the passive update hint may hit the network. Opt-outs: `--json`, `KOVO_DISABLE_UPDATE_CHECK=1`,
 * `KOVO_OFFLINE` on. Without an injected `ctx.latestRelease`, the real lookup only runs for interactive
 * terminals (never in CI, pipes, or `node --test`).
 */
function updateHintEnabled(ctx, flags) {
  if (flags.json) return false
  const env = ctx.env ?? {}
  if (env.KOVO_DISABLE_UPDATE_CHECK === '1' || process.env.KOVO_DISABLE_UPDATE_CHECK === '1') return false
  if (isPrivacySwitchOn(env.KOVO_OFFLINE)) return false
  if (typeof ctx.latestRelease === 'function') return true
  return Boolean(process.stdout.isTTY) && !process.env.NODE_TEST_CONTEXT && !env.CI
}

/**
 * 1-line non-blocking "newer release available" hint for text-mode `doctor` / `status` / `upgrade`. A git install follows its
 * ref, not the releases, so it gets none.
 */
export async function maybePrintUpdateHint(ctx, flags, currentTag) {
  if (!updateHintEnabled(ctx, flags)) return null
  const update = updateCommand(ctx, 'release')
  if (update.kind === 'pinned' || (ctx.installSource ?? installSource)().kind !== 'package') return null
  let latest = null
  try {
    if (typeof ctx.latestRelease === 'function') latest = await ctx.latestRelease()
    else {
      const answer = await fetchLatestReleaseTag(ctx, { kind: 'passing' })
      latest = answer.kind === 'answered' ? answer.value : null
    }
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
