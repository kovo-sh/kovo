// The server-image guard: the CLI and its server move together. Before `kovo up` / `kovo upgrade` / setup's start step
// recreate the stack, the pulled `kovo` image's OCI labels must name the pinned image (a refused image is never
// started); after it, the running `kovo` container's OCI labels (set by .github/workflows/docker-publish.yml on every
// main and release image) must name the image this CLI pins (`serverPin` in version.mjs); anything else stops with
// both versions and the exact fix. A container whose labels cannot be read is a mismatch too (fail closed).
import { AGENT_SCHEMA_VERSION, agentExitCode } from './agent-envelope.mjs'
import { checkHealth } from './rpc.mjs'
import { compose, runStackDocker } from './stack.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, readState } from './util.mjs'
import { CLI_VERSION, DEFAULT_IMAGE_TAG, KOVO_IMAGE_REPOSITORY, PACKAGE_COMMIT, installSource, serverPin } from './version.mjs'

const REVISION_LABEL = 'org.opencontainers.image.revision'
const VERSION_LABEL = 'org.opencontainers.image.version'

/**
 * @typedef {import('./version.mjs').ServerPin} ServerPin
 * @typedef {{ kind: 'labeled', revision: string | null, version: string | null }
 *   | { kind: 'unreadable', reason: string }} RunningServer what the running `kovo` container says it is
 * @typedef {{ kind: 'match', pin: ServerPin, running: Extract<RunningServer, { kind: 'labeled' }> }
 *   | { kind: 'mismatch', pin: ServerPin, running: RunningServer }} ServerCheck
 * @typedef {{ kind: 'image', image: string } | { kind: 'container' }} CheckedSubject what the labels came from: the
 *   pulled image before it starts (refused = never started), or the running container after `compose up`
 */

/** Semver prerelease suffix (`-rc.1`): dot-separated alphanumeric identifiers. */
const PRERELEASE_SUFFIX_RE = /^-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*$/

/**
 * A release pin accepts its own version label, or, for a final release, a prerelease of that same version: release.yml
 * promotes a final version by re-tagging the smoked prerelease manifest by digest, so `v0.0.6` keeps the
 * `v0.0.6-rc.1` label. Which of its prereleases that was, only the commit tells ({@link isOtherBuild}). Never an unrelated version.
 * @param {string} tag @param {string | null} label
 */
export function releaseVersionMatches(tag, label) {
  if (label === null) return false
  if (label === tag) return true
  return !tag.includes('-') && label.startsWith(tag) && PRERELEASE_SUFFIX_RE.test(label.slice(tag.length))
}

/**
 * A prerelease of this CLI's version that is not the one it was promoted from: another commit than the package records. Without a record
 * nothing tells. The pin of another version, which the way back asks about, has a commit that this package does not know.
 * @param {string} tag @param {Extract<RunningServer, { kind: 'labeled' }>} running
 */
const isOtherBuild = (tag, { version, revision }) =>
  PACKAGE_COMMIT.kind === 'recorded' && tag === DEFAULT_IMAGE_TAG && version !== tag && revision !== PACKAGE_COMMIT.commit

/** @param {unknown} labels a container's `.Config.Labels` @returns {RunningServer} */
export function runningFromLabels(labels) {
  if (typeof labels !== 'object' || labels === null) return { kind: 'unreadable', reason: 'the kovo container has no image labels' }
  const read = name => (typeof labels[name] === 'string' && labels[name] !== '' ? labels[name] : null)
  return { kind: 'labeled', revision: read(REVISION_LABEL), version: read(VERSION_LABEL) }
}

/**
 * Pure comparison: exact and nearest_image pins match the image's git revision; a release pin matches its version,
 * and a prerelease label only on the build that this release was promoted from.
 * @param {ServerPin} pin @param {RunningServer} running @returns {ServerCheck}
 */
export function checkServer(pin, running) {
  if (running.kind !== 'labeled') return { kind: 'mismatch', pin, running }
  let matches
  switch (pin.kind) {
    case 'release':
      matches = releaseVersionMatches(pin.tag, running.version) && !isOtherBuild(pin.tag, running)
      break
    case 'exact':
      matches = running.revision === pin.commit
      break
    case 'nearest_image':
      matches = running.revision === pin.imageCommit
      break
    default:
      throw new Error(`unhandled server pin: ${JSON.stringify(pin)}`)
  }
  return matches ? { kind: 'match', pin, running } : { kind: 'mismatch', pin, running }
}

/** @param {ServerPin} pin */
export function describePin(pin) {
  const image = `${KOVO_IMAGE_REPOSITORY}:${pin.tag}`
  switch (pin.kind) {
    case 'release':
      return `${image} (Kovo ${CLI_VERSION})`
    case 'exact':
      return `${image} (commit ${pin.commit})`
    case 'nearest_image':
      return `${image} (commit ${pin.imageCommit}, the nearest published image to this CLI's commit ${pin.cliCommit ?? 'unknown'})`
    default:
      throw new Error(`unhandled server pin: ${JSON.stringify(pin)}`)
  }
}

/** @param {RunningServer} running */
export function describeRunning(running) {
  if (running.kind !== 'labeled') return `unknown (${running.reason})`
  if (running.version === null && running.revision === null) return 'an image without Kovo version labels'
  return [running.version ?? 'no version label', running.revision ? `commit ${running.revision}` : 'no revision label'].join(', ')
}

/** The nearest_image warning: this branch's own commit has no image, so the server is an ancestor's. */
export function nearestImageWarning(pin) {
  return pin.kind === 'nearest_image'
    ? `This branch's commit has no published server image; Kovo runs ${describePin(pin)}. Server changes on the branch are not in it.`
    : null
}

/**
 * Why the started image is not the pin: this command's own `--tag` or a KOVO_IMAGE override, named so the user can drop
 * it. The tag a past start saved in `kovo-cli.json` is nobody's choice and is never named.
 */
function overrides(ctx, config, flags) {
  const named = []
  const tag = String(flags.tag ?? '').trim()
  if (tag !== '' && tag !== config.pin.tag) named.push(`--tag ${tag}`)
  const envImage = String(ctx.env.KOVO_IMAGE ?? '').trim()
  if (envImage !== '' && envImage !== `${KOVO_IMAGE_REPOSITORY}:${config.pin.tag}`) named.push(`KOVO_IMAGE=${envImage}`)
  return named
}

/** `kovo up --pull --json` for this stack dir: recreates the stack on the freshly pulled pinned image. */
export function serverFixCommand(dir) {
  return kovoCommand(['up', ...(dir ? ['--dir', dir] : []), '--pull', '--json'])
}

/**
 * A running server that is not the pinned image; `message` alone names both versions and the fix (setup's start
 * job keeps only the message).
 */
export class ServerMismatchError extends CliError {
  /**
   * @param {Extract<ServerCheck, { kind: 'mismatch' }>} check @param {CheckedSubject} subject
   * @param {string[]} named @param {string} command
   */
  constructor(check, subject, named, command) {
    const cause = named.length
      ? ` ${named.join(' and ')} ${named.length > 1 ? 'override' : 'overrides'} the pin: drop it (unset KOVO_IMAGE / omit --tag), then run \`${command}\`.`
      : ` Run \`${command}\` to pull the pinned image and recreate the server.`
    super(`${describeSubject(subject, check.running)}, but this CLI pins ${describePin(check.pin)}.${cause}`, {
      remediation: [{ code: 'server_image_mismatch', message: 'Run the server image this CLI pins', command }],
    })
    this.check = check
    this.subject = subject
  }
}

/**
 * The commands that resolve `error`, as onboarding remediation: a refused server or an engine that is not ready names
 * its own; any other error none.
 * @param {unknown} error @returns {{ text: string, command: string }[]}
 */
export const errorFixes = error =>
  error instanceof CliError ? error.remediation.map(({ message, command }) => ({ text: message, command })) : []

/** @param {CheckedSubject} subject @param {RunningServer} running */
function describeSubject(subject, running) {
  switch (subject.kind) {
    case 'image':
      return `Kovo was not started: the server image ${subject.image} is ${describeRunning(running)}`
    case 'container':
      return `The running Kovo server is ${describeRunning(running)}`
    default:
      throw new Error(`unhandled checked subject: ${JSON.stringify(subject)}`)
  }
}

/** Labels of a local image or container (`docker inspect`), or why they cannot be read. @returns {Promise<RunningServer>} */
async function inspectLabels(ctx, config, ref, what) {
  const res = await runStackDocker(ctx, config, ['inspect', '--format', '{{json .Config.Labels}}', '--type', what, ref])
  if (res.code !== 0) return { kind: 'unreadable', reason: `docker inspect ${what} exited ${res.code}` }
  try {
    return runningFromLabels(JSON.parse(String(res.stdout ?? '')))
  } catch {
    return { kind: 'unreadable', reason: `unparseable docker inspect ${what} labels` }
  }
}

/**
 * Refuse a local (just pulled or already present) server image that is not the pinned one, BEFORE `compose up`
 * starts it: a refused image is never started and the previous server, if any, keeps running.
 * @param {object} ctx @param {{ pin: ServerPin, kovoImage: string }} config
 * @param {{ dir?: string, tag?: string }} flags
 * @returns {Promise<Extract<ServerCheck, { kind: 'match' }>>}
 */
export async function assertImagePin(ctx, config, flags) {
  const check = checkServer(config.pin, await inspectLabels(ctx, config, config.kovoImage, 'image'))
  if (check.kind === 'match') return check
  throw new ServerMismatchError(check, { kind: 'image', image: config.kovoImage }, overrides(ctx, config, flags), serverFixCommand(flags.dir))
}

/** Read the running `kovo` container's image labels. @returns {Promise<RunningServer>} */
async function readRunningServer(ctx, config) {
  const ps = await compose(ctx, config, ['ps', '-q', 'kovo'])
  const id = String(ps.stdout ?? '').trim().split('\n').filter(Boolean).at(-1)
  if (ps.code !== 0 || !id) return { kind: 'unreadable', reason: 'no running kovo container' }
  return inspectLabels(ctx, config, id, 'container')
}

/**
 * Refuse a running server that is not the pinned image. Called right after `docker compose up` recreated the stack.
 * @param {object} ctx @param {{ pin: ServerPin }} config @param {{ dir?: string, tag?: string }} flags
 * @returns {Promise<Extract<ServerCheck, { kind: 'match' }>>}
 */
export async function assertServerPin(ctx, config, flags) {
  const check = checkServer(config.pin, await readRunningServer(ctx, config))
  if (check.kind === 'match') return check
  throw new ServerMismatchError(check, { kind: 'container' }, overrides(ctx, config, flags), serverFixCommand(flags.dir))
}

/** Is the server of a pin the one that runs now, as its labels say, and healthy? @returns {Promise<(pin: ServerPin) => boolean>} */
export async function healthyServer(ctx, config) {
  if (!(await checkHealth(ctx, { url: config.url, origin: config.origin })).ok) return () => false
  const running = await readRunningServer(ctx, config)
  return pin => checkServer(pin, running).kind === 'match'
}

/**
 * The pair `kovo status --json` reports without touching Docker: the pin, and the running server the last
 * `kovo up` / start step verified against this same pin (null when never verified or the pin changed since).
 * `ctx.installSource` is the same test seam `resolveStackConfig` reads.
 * @returns {{ pinned: ServerPin, running: RunningServer | null }}
 */
export function serverStatus(ctx, home) {
  const pinned = serverPin((ctx.installSource ?? installSource)())
  const recorded = readState(home).server
  const samePin = recorded && JSON.stringify(recorded.pinned) === JSON.stringify(pinned)
  return { pinned, running: samePin ? recorded.running : null }
}

/**
 * True when the server the last start left running is not the image this CLI pins, e.g. after a reinstall: setup and a
 * lab boot then move it before they use it. Reads only the saved state, no Docker. A start that saved a tag but no
 * verified server (an older CLI, or a start that failed half way) counts as outdated.
 * @param {object} ctx @param {string} home @returns {boolean}
 */
export function serverOutdated(ctx, home) {
  const { tag, server } = readState(home)
  if (!server?.running) return Boolean(tag)
  return checkServer(serverPin((ctx.installSource ?? installSource)()), server.running).kind === 'mismatch'
}

/**
 * That the server which runs is still the one from before an update, for `kovo status`; null when it is not. Reads what
 * {@link serverOutdated} reads.
 * @param {object} ctx @param {string} home @param {string} command what goes on with the update @returns {string | null}
 */
export function unfinishedUpdate(ctx, home, command) {
  const running = readState(home).server?.running
  if (!running || !serverOutdated(ctx, home)) return null
  const pin = describePin(serverPin((ctx.installSource ?? installSource)()))
  return `An update of Kovo is not finished: its server is still ${describeRunning(running)}, and this Kovo needs ${pin}. ` +
    `\`${command}\` goes on with it.`
}

/**
 * Refuse to call a Kovo up to date whose server is not the image this CLI pins, in the words of a start that finds one. Reads what
 * {@link serverOutdated} reads.
 * @param {object} ctx @param {{ home: string, pin: ServerPin }} config @param {{ dir?: string, tag?: string }} flags
 */
export function assertServerNotOutdated(ctx, config, flags) {
  if (!serverOutdated(ctx, config.home)) return
  const running = readState(config.home).server?.running ?? { kind: 'unreadable', reason: 'its last start did not end well' }
  const check = { kind: /** @type {const} */ ('mismatch'), pin: config.pin, running }
  throw new ServerMismatchError(check, { kind: 'container' }, overrides(ctx, config, flags), serverFixCommand(flags.dir))
}

/** The `kovo.agent/v1` error envelope for a refused server, naming the pinned and running versions. */
export function serverMismatchEnvelope(command, error, durationMs) {
  return {
    schemaVersion: AGENT_SCHEMA_VERSION,
    command,
    status: 'error',
    exitCode: agentExitCode(command, 'error'),
    data: {
      message: error.message,
      server: { pinned: error.check.pin, running: error.check.running, checked: error.subject },
    },
    warnings: [],
    remediation: error.remediation,
    telemetry: { durationMs, runId: null },
  }
}
