// What a lab image build is doing. A first build can take an hour (native extensions), so while `docker compose build`
// runs the boot job republishes its progress every BUILD_HEARTBEAT_MS and whenever BuildKit starts another step: the
// image being built (not just the first service that uses it), the time spent so far, the build step and the last line
// it printed. When the build has printed nothing new for a minute or more, it says for how long and what the build's
// egress gate saw meanwhile: data that arrives or no open connection (waiting is right), or open connections that receive
// nothing (how to start over). Kovo only tells: it never stops or repeats a build by itself. Without the gate's word it says
// that waiting is right (a healthy `npm ci` can be silent for minutes) and, as the last resort, how to start over. An Emulate sidecar's
// build also says what it waits on (its npm install from the registry). Progress only: the build keeps the boot's own
// wall clock.
//
// BuildKit's plain progress numbers every line of a step:
//   #7 [builder 2/9] RUN bundle install       the step's header
//   #7 12.33 Installing nokogiri 1.16.0       a line its command printed
//   #7 DONE 61.2s                             its status (or CACHED)
// Once every stage's last step ended, BuildKit exports the image and buildx loads it into the engine. Those steps have
// no brackets (`exporting to oci image format`, `importing to docker`) and print nothing while they copy the layers.
// A step without brackets before that is a pull (`FROM nginx:1.29` of a `COPY --from=nginx:1.29`).
// The header holds the instruction with build args EXPANDED, so only its bracketed name is ever shown. A command can
// print any value it was given, so its lines are shown with the lab's build arg and env values masked, except the few that
// cannot be secrets (`NODE_ENV: production`). A value of `.kovo/.env` is always masked.
import { posix, win32 } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { ANSI_ESCAPES } from './lab-network.mjs'

/** How often a running build step republishes its progress. */
export const BUILD_HEARTBEAT_MS = 30_000

/** The step shown while the finished image is exported and loaded; a Dockerfile step always reads `builder 2/9`. */
const SAVING_STEP = 'saving the image'

/**
 * How long open connections may receive nothing before the progress calls the download stopped. Words only: a server that
 * makes an archive on request can take a minute or two for its first byte.
 */
const STOPPED_MINUTES = 3

/** What a masked build arg or env value reads as. */
const MASK = '[hidden value]'
/** A shorter value also occurs by chance inside other words, so it is masked only where it stands alone. */
const SUBSTRING_VALUE_LENGTH = 8

/**
 * @typedef {import('./background-job.mjs').StageProgress} StageProgress
 * @typedef {import('./background-job.mjs').JobProgress} JobProgress
 * @typedef {{ image: string | null, dockerfile: string | null, services: string[] }} BuildSubject what is built: the
 *   image name the lab file gives it (null: it gives none), its Dockerfile in the repo (null: inline or not a repo
 *   path) and the services that run it
 * @typedef {{ step: string | null, output: string | null }} BuildActivity the build step at work (`builder 2/9`, or
 *   {@link SAVING_STEP}) and
 *   the last line it printed, masked
 * @typedef {BuildSubject & BuildActivity} BuildStatus
 * @typedef {{ kind: 'unread' } | { kind: 'arriving' } | { kind: 'none' }
 *   | { kind: 'silent', open: number, hosts: string[], ms: number }} Downloads what the build's egress gate saw: it could not
 *   be read; data came just now; no connection is open; or `open` connections to `hosts` have received nothing for `ms`
 * @typedef {(ms: number, tick: () => void) => () => void} Every runs `tick` every `ms` until the returned stop is called
 */

/** @type {Downloads} */
const UNREAD = { kind: 'unread' }

/** @type {Every} */
const realEvery = (ms, tick) => {
  const timer = setInterval(tick, ms)
  timer.unref?.()
  return () => clearInterval(timer)
}

/** The repo-relative path of a service's Dockerfile. @param {any} build @param {string} root @returns {string | null} */
function repoDockerfile(build, root) {
  if (typeof build?.context !== 'string' || build.dockerfile_inline) return null
  const api = /^[A-Za-z]:[\\/]/.test(root) ? win32 : posix
  if (!api.isAbsolute(build.context)) return null
  const rel = api.relative(root, api.resolve(build.context, build.dockerfile ?? 'Dockerfile'))
  return rel.startsWith('..') || api.isAbsolute(rel) ? null : rel.split(api.sep).join('/')
}

/**
 * What building service `name` builds. Services share an image by its name, else by the very same build definition.
 * @param {any} model normalized `docker compose config --format json` @param {string} name
 * @param {string} root the repo as the engine sees it @returns {BuildSubject}
 */
export function buildSubject(model, name, root) {
  const { image = null, build } = model.services[name]
  const definition = JSON.stringify(build)
  const shares = svc => (image === null ? !svc?.image && JSON.stringify(svc?.build) === definition : svc?.image === image)
  const services = Object.keys(model.services).filter(other => shares(model.services[other])).sort()
  return { image, dockerfile: repoDockerfile(build, root), services }
}

/** "building image shop-app for seed, web" @param {BuildSubject} subject */
export function buildLabel({ image, dockerfile, services }) {
  const what = image !== null ? `image ${image}` : dockerfile !== null ? `the image from ${dockerfile}` : 'the image'
  return `building ${what} for ${services.join(', ')}`
}

/** The fixed values of `NODE_ENV`. */
const NODE_ENVS = ['production', 'development', 'test']
/** Whether a value cannot be a secret. Any doubt is a no: the same word under another name may be a password. */
const isPlain = (name, value) => value === 'true' || value === 'false' || (name === 'NODE_ENV' && NODE_ENVS.includes(value))

/**
 * Every build arg and env value of the lab's services that may be a secret. It cannot tell a value that came from
 * `.kovo/.env`: the caller masks those on top.
 * @param {any} model @returns {string[]}
 */
export function labModelValues(model) {
  const given = Object.values(model.services ?? {}).flatMap(svc =>
    [svc?.build?.args, svc?.environment].flatMap(values => Object.entries(values ?? {})),
  )
  return given
    .filter(([, value]) => value !== null && value !== undefined)
    .map(([name, value]) => [name, String(value)])
    .filter(([name, value]) => !isPlain(name, value))
    .map(([, value]) => value)
}

/** One value as a pattern source. @param {string} value */
function valuePattern(value) {
  const literal = value.replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&')
  if (value.length >= SUBSTRING_VALUE_LENGTH) return literal
  // A number inside a version ("1" in "1.16.0") is not that value.
  const [before, after] = /^[0-9]+$/.test(value) ? ['(?<![0-9]\\.)', '(?!\\.[0-9])'] : ['', '']
  return `(?<![A-Za-z0-9])${before}${literal}(?![A-Za-z0-9])${after}`
}

/**
 * Masks `values` in one line of build output, longest first; a multi-line value is masked line by line.
 * @param {string[]} values @returns {(line: string) => string}
 */
export function valueMask(values) {
  const parts = new Set(values.flatMap(value => value.split(/\r?\n/)).map(part => part.trim()).filter(Boolean))
  if (parts.size === 0) return line => line
  const pattern = new RegExp([...parts].sort((a, b) => b.length - a.length).map(valuePattern).join('|'), 'g')
  return line => line.replace(pattern, MASK)
}

/**
 * Follows a build's plain progress line by line.
 * @param {(line: string) => string} mask
 * @returns {{ read: (line: string) => boolean, activity: () => BuildActivity }} `read` is true when the line started
 *   a step not seen before
 */
export function buildFollower(mask) {
  /** @type {Map<string, string>} */
  const steps = new Map()
  // Every step's first line is its header, BuildKit's own steps included.
  const seen = new Set()
  /** The id of each stage's last step, null until it starts. @type {Map<string, string | null>} */
  const lastSteps = new Map()
  const ended = new Set()
  const allStagesEnded = () => lastSteps.size > 0 && [...lastSteps.values()].every(id => id !== null && ended.has(id))
  let current = /** @type {string | null} */ (null)
  let output = /** @type {string | null} */ (null)
  const moveTo = id => {
    if (id !== current) output = null
    current = id
  }
  const read = raw => {
    const line = /^#(\d+) (.*)$/.exec(raw.replace(ANSI_ESCAPES, '').trimEnd())
    if (line === null) return false
    const [, id, rest] = line
    // Dockerfile steps are numbered (`builder 2/9`); `internal` ones are BuildKit's own bookkeeping.
    const numbered = /^\[([^\]]* )?(\d+)\/(\d+)\]/.exec(rest)
    const first = !seen.has(id)
    seen.add(id)
    if (numbered !== null) {
      const [, stage = '', at, total] = numbered
      lastSteps.set(stage, at === total ? id : (lastSteps.get(stage) ?? null))
    }
    if (/^(?:DONE \d|CACHED$)/.test(rest)) ended.add(id)
    const saving = first && !rest.startsWith('[') && allStagesEnded()
    const header = numbered?.[0].slice(1, -1) ?? (saving ? SAVING_STEP : null)
    if (header !== null) {
      const fresh = !steps.has(id)
      steps.set(id, header)
      moveTo(id)
      return fresh
    }
    const printed = /^\d+\.\d+ (.*)$/.exec(rest)?.[1].trim()
    if (printed && steps.has(id)) {
      moveTo(id)
      output = redactText(mask(printed))
    }
    return false
  }
  return { read, activity: () => ({ step: current === null ? null : (steps.get(current) ?? null), output }) }
}

/**
 * What a build step that prints nothing is doing, as far as its downloads tell.
 * @param {Downloads} downloads @returns {string}
 */
function quietReason(downloads) {
  switch (downloads.kind) {
    case 'unread':
      return ': installs can print nothing for several minutes, so waiting is right; ' +
        'only as a last resort, run `kovo lab down --json`, then boot again ' +
        '(the build cache is kept, so finished steps are not repeated)'
    case 'arriving':
      return ', but downloaded data arrived within the last minute, so waiting is right'
    case 'none':
      return ' and no download is open: the step is computing, so waiting is right'
    case 'silent': {
      const { open, hosts, ms } = downloads
      const minutes = Math.floor(ms / 60_000)
      const to = `${open} connection${open === 1 ? '' : 's'} to ${hosts.join(', ')}`
      if (minutes < STOPPED_MINUTES) {
        const time = minutes < 1 ? 'under a minute' : `${minutes} min`
        return `; ${to} ${open === 1 ? 'has' : 'have'} received nothing for ${time}, which a slow server can cause, so waiting is right`
      }
      const silent = open === 1 ? 'is open and has received nothing' : 'are open and none has received anything'
      // A client may keep an idle connection after its last download, and inside TLS the gate cannot tell the two apart.
      return `; ${to} ${silent} for ${minutes} min: the download has stopped, unless this step is past its downloads and ` +
        'compiles now. If it has stopped, waiting does not help: run `kovo lab down --json`, then `kovo lab boot --json` ' +
        '(finished steps are kept, only the running one starts over)'
    }
    default:
      throw new Error(`unexpected downloads ${JSON.stringify(downloads)}`)
  }
}

/**
 * The progress of a build step `elapsedMs` in.
 * @param {StageProgress} base @param {number} elapsedMs @param {boolean} emulate whether the service is an Emulate
 *   sidecar (`EmulateProbe.composeService`) @param {BuildSubject} subject @param {BuildActivity} activity
 * @param {number} quietMs how long the build has printed nothing @param {Downloads} [downloads] its host names masked
 * @returns {JobProgress}
 */
export function buildProgress(base, elapsedMs, emulate, subject, { step, output }, quietMs, downloads = UNREAD) {
  const minutes = Math.floor(elapsedMs / 60_000)
  const spent = minutes < 1 ? 'under a minute so far' : `${minutes} min so far`
  const waits = emulate
    ? '; it installs emulate@0.15.0 from the npm registry, so a long wait means the registry is slow or the sandbox ' +
      'cannot reach it'
    : ''
  const quietMinutes = Math.floor(quietMs / 60_000)
  const quiet = quietMinutes < 1
    ? ''
    : step === SAVING_STEP
      ? `; no new build output for ${quietMinutes} min: the build steps are done and a large image takes minutes to save, ` +
        'so let it finish'
      : `; no new build output for ${quietMinutes} min${quietReason(downloads)}`
  const at = step === null ? '' : `; build step: ${step}`
  const printed = output === null ? '' : `; last output: ${output}`
  return { ...base, label: `${base.label} (${spent}${waits}${at}${printed}${quiet})`, build: { ...subject, step, output } }
}

/**
 * Run one build step, republishing its progress every {@link BUILD_HEARTBEAT_MS}, and as BuildKit starts each step,
 * until it ends. A heartbeat of a quiet build asks for its downloads first; one that finds the read before still running does
 * not wait for it.
 * @template T
 * @param {{ report: (progress: JobProgress) => void, base: StageProgress, emulate: boolean, now: () => number,
 *   subject: BuildSubject, mask: (line: string) => string, every?: Every,
 *   readDownloads?: (() => Promise<Downloads>) | null }} opts `readDownloads`: null when no gate serves the build
 * @param {(onLine: (line: string) => void) => Promise<T>} run hands each output line to `onLine` @returns {Promise<T>}
 */
export async function withBuildHeartbeat(opts, run) {
  const { report, base, emulate, now, subject, mask, every = realEvery, readDownloads = null } = opts
  const started = now()
  const follower = buildFollower(mask)
  let printedAt = started
  let reading = false
  let ended = false
  /** @param {Downloads} [downloads] */
  const publish = downloads =>
    report(buildProgress(base, now() - started, emulate, subject, follower.activity(), now() - printedAt, downloads))
  /** @param {Downloads} read */
  const publishRead = read => {
    reading = false
    // The boot is at its next step by now.
    if (ended) return
    publish(read.kind === 'silent' ? { ...read, hosts: read.hosts.map(host => redactText(mask(host))) } : read)
  }
  const stop = every(BUILD_HEARTBEAT_MS, () => {
    if (readDownloads === null || reading || now() - printedAt < 60_000) return publish()
    reading = true
    readDownloads().then(publishRead, () => publishRead(UNREAD))
  })
  try {
    return await run(line => {
      printedAt = now()
      if (follower.read(line)) publish()
    })
  } finally {
    ended = true
    stop()
  }
}
