// Base images outside the sealed build. Kovo's lab builder (`lab-build.mjs`) has no route out but its build gate, so
// before the builds Kovo gets every image the lab's Dockerfiles build on through the engine, on its normal network
// (so any registry, mirror or engine login works), and hands each one to the sealed build as a named build context:
//
//   read     each built service's Dockerfile (or `dockerfile_inline`) from the host repo: `FROM`, `COPY --from=<image>`
//            and `RUN --mount=...,from=<image>` references, after `ARG` / compose `build.args` substitution; stage
//            names, `scratch`, the lab's own named contexts and images another lab service builds are not pulled.
//            Only the stages the build runs count (`build.target`, else the last one, and what those build on), and the
//            platform variables BuildKit fills in by itself (`TARGETARCH`) have the values it gives them.
//            A reference must resolve from the Dockerfile text or a non-secret build arg: one using a build arg whose
//            value holds a `.kovo/.env` value, or an image context that does, is refused, since the boot output lists
//            what was pulled. A Dockerfile the repo does not hold (a remote context, a missing file) pulls nothing: its build reports the problem
//   get      an image the engine has is used as it is, like `docker build` does: pulling it again could move the user's tag
//            to a newer image and leave the old one without a name. Only a missing one is pulled (`docker pull <ref>`), and
//            only that is recorded as Kovo's (`stack-files.mjs` `pulled-images`). One that is there but cannot be used
//            (another processor type, damaged) fails the boot with what to do; Kovo never replaces it. Only an image Kovo
//            pulled itself is pulled again, when the engine has it for another platform than the `FROM` needs. A listed name
//            does not show that: the user may have had the image, or given the name to another one since. So each pull also
//            keeps what the name stood for after it (`pulled-image-ids`), and only that same image is Kovo's to replace
//            `FROM --platform=<os/arch>` is pulled and exported for that platform; one written with a variable is left to
//            the engine's own choice (`$BUILDPLATFORM` is this engine), never passed on
//   export   `docker save` into `<kovo home>/lab-images/<project>/`, unpacked into an OCI layout (the engine's images are
//            not the builder's: the docker-container driver keeps its own store)
//   build    `compose build` gets an override on stdin naming each layout as the build's `additional_contexts` entry for
//            that reference (`oci-layout://`, the image name BuildKit looks a named context up by), so BuildKit reads
//            the base image from the layout and never asks a registry; the layouts are removed after the builds
//
// The layout paths are relative to the Kovo home, the working directory of every lab compose command (`stack-engine.mjs`
// `runCompose`), so they name the same files where the compose client runs (the host, or the `kovo` WSL distro
// through `/mnt`).
import { existsSync, mkdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { join, posix, win32 } from 'node:path'
import { extractPlainTar } from './extract-tgz.mjs'
import { boundedLogTail, lastLine, output } from './lab-network.mjs'
import { GATE_IMAGE } from './node-image.mjs'
import { pulledImages, writeAtomic } from './stack-files.mjs'
import { printedCommand } from './user-command.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-repo-config.mjs').LabSecret} LabSecret
 * @typedef {{ key: string, ref: string, platform?: string }} BaseImageUse `ref`: what Kovo pulls; `key`: the named build
 *   context BuildKit looks up for it (the image's short name without `:latest`, or the lab's own context name);
 *   `platform`: the one its `FROM --platform` names, absent when it names none
 * @typedef {{ kind: 'planned', uses: Record<string, BaseImageUse[]>, refs: string[], registries: string[] }
 *   | { kind: 'refused', reason: string }} BaseImagePlan `uses` per built service; `refs`: every image to pull, once;
 *   `registries`: the registries they come from
 * @typedef {{ kind: 'platform_needed' }} PlatformNeeded a Dockerfile names a variable that holds the engine's platform
 * @typedef {{ build: string, target: string }} BuildPlatforms `os/arch[/variant]` of the builder, and of what it builds
 * @typedef {{ kind: 'staged', dir: string, override: string | null }
 *   | { kind: 'failed', fixBy: 'compose_file' | 'this_computer' | 'kovo', reason: string, logTail: string[] }} BaseImageStage
 *   `fixBy`: `compose_file` when a pull failed (`kovo`: of Kovo's own image), `this_computer` when an image
 *   that is there cannot be used; `override`: the `compose build` override
 *   (JSON, fed on stdin) naming each layout; null when nothing was pulled. `dir`: the layouts, removed after the builds
 * @typedef {{ kind: 'present', id: string | null, platform: string | null } | { kind: 'missing' }
 *   | { kind: 'unreadable', reason: string, logTail: string[] }} EngineImage what the engine has under a reference; `id`:
 *   null when the engine names none; `platform`: `os/arch[/variant]`, null when the image names none
 * @typedef {{ name: string, from: 'dockerfile' | 'build_args' | 'builder', value: string, via: UsedArg[] }} UsedArg a variable a
 *   reference used (`builder`: one BuildKit fills in);
 *   `via`: the variables a Dockerfile default expanded from (`ARG IMAGE=${REG}/app` carries `REG`)
 * @typedef {{ ref: string, line: number, args: UsedArg[], platform?: string }} DockerfileImage
 * @typedef {{ kind: 'unresolved', line: number, reason: string }} UnresolvedImage
 * @typedef {{ kind: 'images', images: DockerfileImage[] } | UnresolvedImage} DockerfileImages
 * @typedef {{ name: string, needs: number[], uses: ({ kind: 'image', image: DockerfileImage } | UnresolvedImage)[] }} Stage
 *   `needs`: the earlier stages it builds on or copies from; `uses`: the images it does, in the order of the file
 */

/** Where the layouts go, under the Kovo home (compose's working directory). */
const LAB_IMAGES_DIR = 'lab-images'
const DOCKER_HUB = 'docker.io'
const SCRATCH = 'scratch'
/** Named contexts the lab file gives that are images (`additional_contexts: { name: docker-image://<ref> }`). */
const DOCKER_IMAGE_CONTEXT = 'docker-image://'
/** Image reference grammar pieces (distribution `reference`): host[:port], path components, tag, digest. */
const DOMAIN = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]+)?$/
const PATH_COMPONENT = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/
const TAG = /^[\w][\w.-]{0,127}$/
const DIGEST = /^[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,}$/
/** A platform as Docker reads one: `os`, `arch`, `os/arch` or `os/arch/variant`; never text that starts like an option. */
const PLATFORM = /^\w[\w.-]*(?:\/\w[\w.-]*){0,2}$/
/** Marks a manifest `docker save --platform` lists beside the image it is about (its attestation). */
const ABOUT_MANIFEST = 'io.containerd.manifest.subject'
/** A parser directive line at the top of a Dockerfile (`# escape=`, `# syntax=`). */
const DIRECTIVE = /^\s*#\s*([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.*?)\s*$/
/** A heredoc opener in a RUN / COPY / ADD line: `<<EOF`, `<<-EOF`, `<<"EOF"`. */
const HEREDOC = /<<(-?)(["']?)([A-Za-z_][A-Za-z0-9_]*)\2/g
const VARIABLE = /^[A-Za-z_][A-Za-z0-9_]*/
/** The variables BuildKit defines in every Dockerfile, which one can use in a `FROM` line without an `ARG`. */
const PLATFORM_VARIABLE = /^(?:TARGET|BUILD)(?:PLATFORM|OS|ARCH|VARIANT)$/
/** Other names of a processor type, as BuildKit reads them (containerd `platforms`): `arch` or `arch/variant`. */
const ARCH_ALIASES = Object.freeze({
  x86_64: 'amd64', 'x86-64': 'amd64', i386: '386', aarch64: 'arm64', armhf: 'arm/v7', armel: 'arm/v6',
})
/** `image inspect` of a reference the engine does not have (Docker, Podman); any other failure is not "missing". */
const NO_SUCH_IMAGE = /no such image|image not known/i

/**
 * A pullable image reference: its registry and the short name BuildKit looks named contexts up by
 * (`reference.FamiliarString`, `:latest` trimmed); null for text that is not one.
 * @param {string} ref @returns {{ registry: string, key: string } | null}
 */
function parseImageRef(ref) {
  const at = ref.indexOf('@')
  const digest = at === -1 ? null : ref.slice(at + 1)
  const named = at === -1 ? ref : ref.slice(0, at)
  const slash = named.lastIndexOf('/')
  const colon = named.lastIndexOf(':')
  const tag = colon > slash ? named.slice(colon + 1) : null
  const name = colon > slash ? named.slice(0, colon) : named
  const first = name.split('/')[0]
  const domained = name.includes('/') && (first.includes('.') || first.includes(':') || first === 'localhost')
  const path = domained ? name.slice(first.length + 1) : name
  if (domained && !DOMAIN.test(first)) return null
  if (!path.split('/').every(c => PATH_COMPONENT.test(c))) return null
  if ((tag !== null && !TAG.test(tag)) || (digest !== null && !DIGEST.test(digest))) return null
  const registry = !domained || first === 'index.docker.io' ? DOCKER_HUB : first
  const short =
    registry === DOCKER_HUB ? (/^library\/[^/]+$/.test(path) ? path.slice('library/'.length) : path) : `${first}/${path}`
  const full = `${short}${tag === null ? '' : `:${tag}`}${digest === null ? '' : `@${digest}`}`
  return { registry, key: digest === null && tag === 'latest' ? short : full }
}

/**
 * The reference to ask a registry itself about an image: Docker Hub answers at another host than the one in its names. Null for one
 * with a digest, or that Kovo cannot read. @param {string} ref @returns {string | null}
 */
export function registryRef(ref) {
  const parsed = parseImageRef(ref)
  if (parsed === null || parsed.key.includes('@')) return null
  const { registry, key } = parsed
  const tagged = key.slice(key.lastIndexOf('/') + 1).includes(':') ? key : `${key}:latest`
  return registry === DOCKER_HUB ? `registry-1.docker.io/${key.includes('/') ? '' : 'library/'}${tagged}` : tagged
}

/** One name for every spelling of an image reference (`app` is `docker.io/library/app:latest`). @param {string} ref */
export const imageKey = ref => parseImageRef(ref)?.key ?? ref

/**
 * The logical instructions of a Dockerfile: parser directives read, comments and blank lines dropped, continuation
 * lines joined (`\` or the `# escape=` character), heredoc bodies skipped.
 * @param {string} text @returns {{ keyword: string, rest: string, line: number }[]}
 */
function dockerfileInstructions(text) {
  const lines = text.split(/\r?\n/)
  let escape = '\\'
  let i = 0
  for (; i < lines.length; i++) {
    const directive = DIRECTIVE.exec(lines[i])
    if (directive === null) break
    if (directive[1].toLowerCase() === 'escape' && (directive[2] === '`' || directive[2] === '\\')) escape = directive[2]
  }
  const out = []
  /** @type {string | null} */
  let buffer = null
  let start = 0
  for (; i < lines.length; i++) {
    const raw = lines[i]
    if (/^\s*#/.test(raw) || raw.trim() === '') continue
    const trimmed = raw.replace(/\s+$/, '')
    const continued = trimmed.endsWith(escape)
    const piece = continued ? trimmed.slice(0, -1) : trimmed
    if (buffer === null) start = i + 1
    buffer = (buffer ?? '') + piece
    if (continued && i < lines.length - 1) continue
    const [, keyword = '', rest = ''] = /^\s*(\S+)\s*(.*)$/.exec(buffer) ?? []
    buffer = null
    out.push({ keyword: keyword.toUpperCase(), rest, line: start })
    if (!['RUN', 'COPY', 'ADD'].includes(keyword.toUpperCase())) continue
    for (const [, strip, , word] of rest.matchAll(HEREDOC)) {
      for (i++; i < lines.length; i++) if ((strip === '-' ? lines[i].replace(/^\t+/, '') : lines[i]) === word) break
    }
  }
  return out
}

/**
 * The index of the `}` closing a `${` whose body starts at `from`, counting nested `${...}` (`${A:-${B}}`); -1 if none.
 * @param {string} word @param {number} from @returns {number}
 */
function closingBrace(word, from) {
  let depth = 0
  for (let i = from; i < word.length; i++) {
    if (word[i] === '\\' && word[i + 1] === '$') i++
    else if (word[i] === '$' && word[i + 1] === '{') {
      depth++
      i++
    } else if (word[i] === '}') {
      if (depth === 0) return i
      depth--
    }
  }
  return -1
}

/**
 * The words of an instruction's arguments: split on whitespace outside single / double quotes, quotes kept in the word
 * (`ARG NAME="a b"` is one word; `unquote` strips them).
 * @param {string} rest @returns {string[]}
 */
function instructionWords(rest) {
  const words = []
  let word = ''
  /** @type {string | null} */
  let quote = null
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i]
    if (quote === null && /\s/.test(c)) {
      if (word !== '') words.push(word)
      word = ''
      continue
    }
    if (c === '\\' && quote !== "'" && i + 1 < rest.length) {
      // An escaped character (`\ `, `\"`) never splits or closes the word.
      word += c + rest[++i]
      continue
    }
    if (quote === null && (c === '"' || c === "'")) quote = c
    else if (c === quote) quote = null
    word += c
  }
  if (word !== '') words.push(word)
  return words
}

/**
 * Substitute `$NAME`, `${NAME}`, `${NAME:-word}` and `${NAME:+word}` (an escaped `$` stays literal).
 * @param {string} word @param {(name: string) => UsedArg | undefined} lookup
 * @returns {{ kind: 'ok', value: string, args: UsedArg[] } | { kind: 'unresolved', name: string }}
 */
function expand(word, lookup) {
  let value = ''
  /** @type {UsedArg[]} */
  const args = []
  for (let i = 0; i < word.length; i++) {
    const c = word[i]
    if (c === '\\' && word[i + 1] === '$') {
      value += '$'
      i++
      continue
    }
    if (c !== '$') {
      value += c
      continue
    }
    const braced = word[i + 1] === '{'
    const close = braced ? closingBrace(word, i + 2) : -1
    const body = braced ? word.slice(i + 2, close) : (VARIABLE.exec(word.slice(i + 1))?.[0] ?? '')
    if (body === '' || (braced && close === -1)) return { kind: 'unresolved', name: word.slice(i) }
    const [, name = '', op = '', alt = ''] = /^([A-Za-z_][A-Za-z0-9_]*)(?:(:[-+])(.*))?$/.exec(body) ?? []
    if (name === '') return { kind: 'unresolved', name: body }
    const arg = lookup(name)
    const set = arg !== undefined && arg.value !== ''
    if (op === ':+' || (op === ':-' && !set)) {
      const inner = set || op === ':-' ? expand(alt, lookup) : { kind: 'ok', value: '', args: [] }
      if (inner.kind === 'unresolved') return inner
      value += inner.value
      args.push(...inner.args, ...(op === ':+' && arg !== undefined ? [arg] : []))
    } else if (arg === undefined) return { kind: 'unresolved', name }
    else {
      value += arg.value
      args.push(arg)
    }
    i += braced ? body.length + 2 : body.length
  }
  return { kind: 'ok', value, args }
}

/**
 * A platform in the parts and the spelling BuildKit gives its variables.
 * @param {string} platform @returns {{ os: string, arch: string, variant: string }}
 */
function platformParts(platform) {
  const [os, ...rest] = platform.toLowerCase().split('/')
  const [arch = '', variant = ''] = (ARCH_ALIASES[rest[0]] === undefined ? rest : [...ARCH_ALIASES[rest[0]].split('/'), ...rest.slice(1)])
  const numbered = /^\d$/.test(variant) ? `v${variant}` : variant
  // The variant every processor of the type has goes without saying; 32-bit ARM is the one that always says it.
  if (arch === 'arm') return { os, arch, variant: numbered === '' ? 'v7' : numbered }
  const plain = (arch === 'arm64' && numbered === 'v8') || (arch === 'amd64' && numbered === 'v1')
  return { os, arch, variant: plain ? '' : numbered }
}

/** What BuildKit fills in by itself. @param {BuildPlatforms} platforms @returns {[name: string, value: string][]} */
function platformVariables({ build, target }) {
  return Object.entries({ BUILD: build, TARGET: target }).flatMap(([prefix, platform]) => {
    const { os, arch, variant } = platformParts(platform)
    const whole = [os, arch, variant].filter(Boolean).join('/')
    return Object.entries({ PLATFORM: whole, OS: os, ARCH: arch, VARIANT: variant }).map(([part, value]) => [prefix + part, value])
  })
}

/**
 * Every image a build of a Dockerfile uses (`FROM`, `COPY --from`, `RUN --mount=...,from=`), each resolved from the
 * Dockerfile's `ARG`s, the compose `build.args` and what the builder fills in; stage names and `scratch` are left out, and so is
 * whatever only a stage names that this build does not run.
 * @param {string} text @param {Record<string, unknown>} buildArgs compose `build.args` (null: no value)
 * @param {{ target: string | null, platforms: BuildPlatforms | null }} build `target`: the stage to build, null for the last one;
 *   `platforms`: null when Kovo does not know the engine's own
 * @returns {DockerfileImages & { asksPlatform: boolean }} `asksPlatform`: a reference used a platform variable Kovo has no value for
 */
function dockerfileBaseImages(text, buildArgs, { target, platforms }) {
  /**
   * @param {string} name @param {{ value: string, via: UsedArg[] } | undefined} fallback the Dockerfile default and
   *   the variables it expanded from @returns {UsedArg | undefined}
   */
  const declare = (name, fallback) => {
    const given = buildArgs[name]
    if (typeof given === 'string') return { name, from: 'build_args', value: given, via: [] }
    return fallback === undefined ? undefined : { name, from: 'dockerfile', value: fallback.value, via: fallback.via }
  }
  /** @type {Map<string, UsedArg | undefined>} */
  const globals = new Map()
  for (const [name, value] of platforms === null ? [] : platformVariables(platforms))
    globals.set(name, declare(name, undefined) ?? { name, from: 'builder', value, via: [] })
  /** @type {Map<string, UsedArg | undefined>} the ARGs of the current stage, of the whole file before the first FROM */
  let scope = globals
  let asksPlatform = false
  /** @param {string} name */
  const lookup = name => {
    const arg = scope.get(name)
    if (arg === undefined && platforms === null && PLATFORM_VARIABLE.test(name)) asksPlatform = true
    return arg
  }
  /** @type {Stage[]} */
  const stages = []
  /** @param {string} raw @param {number} line @param {Stage} stage @param {string} [platform] */
  const reference = (raw, line, stage, platform) => {
    const expanded = expand(raw, lookup)
    if (expanded.kind === 'unresolved') {
      const reason = `the image reference ${raw} uses ${expanded.name}, which has no value from an ARG or build arg`
      stage.uses.push({ kind: 'unresolved', line, reason })
      return
    }
    const ref = expanded.value
    const index = /^\d+$/.test(ref) ? Number(ref) : stages.findLastIndex(s => s.name === ref.toLowerCase())
    if (index >= 0) stage.needs.push(index)
    else if (ref.toLowerCase() !== SCRATCH)
      stage.uses.push({ kind: 'image', image: { ref, line, args: expanded.args, ...(platform === undefined ? {} : { platform }) } })
  }
  /** @type {Stage | null} */
  let current = null
  for (const { keyword, rest, line } of dockerfileInstructions(text)) {
    const words = instructionWords(rest)
    const flags = words.filter(w => w.startsWith('--'))
    if (keyword === 'ARG') {
      for (const word of words) {
        const eq = word.indexOf('=')
        const name = eq === -1 ? word : word.slice(0, eq)
        // `ARG NAME` in a stage takes the global value, and before the first one leaves it; a default may use earlier ARGs.
        const raw = eq === -1 ? undefined : unquote(word.slice(eq + 1))
        const expanded = raw === undefined ? null : expand(raw, lookup)
        const global = globals.get(name)
        const inherited = global === undefined ? undefined : { value: global.value, via: [global] }
        const defaulted = expanded?.kind === 'ok' ? { value: expanded.value, via: expanded.args } : undefined
        scope.set(name, declare(name, expanded === null ? inherited : defaulted))
      }
    } else if (keyword === 'FROM') {
      const [image, as, name] = words.filter(w => !w.startsWith('--'))
      if (image === undefined) return { kind: 'unresolved', line, reason: 'a FROM line names no image', asksPlatform }
      const asked = unquote(flags.find(f => f.startsWith('--platform='))?.slice('--platform='.length) ?? '')
      // A platform written with a variable is not a literal one: the engine chooses, as with no platform.
      const platform = asked === '' || asked.includes('$') ? undefined : asked
      const named = as?.toLowerCase() === 'as' && name !== undefined
      current = { name: named ? name.toLowerCase() : `\u0000${stages.length}`, needs: [], uses: [] }
      scope = globals
      if (platform !== undefined && !PLATFORM.test(platform)) {
        const reason = `the platform ${platform} is not an os/arch platform like linux/amd64`
        current.uses.push({ kind: 'unresolved', line, reason })
      } else reference(image, line, current, platform)
      stages.push(current)
      scope = new Map()
    } else if (keyword === 'COPY' && current !== null) {
      const from = flags.find(f => f.startsWith('--from='))
      if (from !== undefined) reference(unquote(from.slice('--from='.length)), line, current)
    } else if (keyword === 'RUN' && current !== null) {
      for (const mount of flags.filter(f => f.startsWith('--mount='))) {
        const from = unquote(mount.slice('--mount='.length))
          .split(',')
          .find(o => o.startsWith('from='))
        if (from !== undefined) reference(from.slice('from='.length), line, current)
      }
    }
  }
  const uses = builtStages(stages, target).flatMap(stage => stage.uses)
  const unresolved = uses.find(use => use.kind === 'unresolved')
  if (unresolved !== undefined) return { ...unresolved, asksPlatform }
  return { kind: 'images', asksPlatform, images: uses.flatMap(use => (use.kind === 'image' ? [use.image] : [])) }
}

/**
 * The stages a build runs, in the order of the file: the one asked for, by its name or number, and all it builds on. None when
 * there is no such stage: then the build itself says so.
 * @param {Stage[]} stages @param {string | null} target @returns {Stage[]}
 */
function builtStages(stages, target) {
  const named = target === null ? stages.length - 1 : stages.findLastIndex(s => s.name === target.toLowerCase())
  const built = new Set()
  /** @param {number} at */
  const visit = at => {
    if (built.has(at) || stages[at] === undefined) return
    built.add(at)
    stages[at].needs.forEach(visit)
  }
  visit(named === -1 && target !== null && /^\d+$/.test(target) ? Number(target) : named)
  return stages.filter((_, at) => built.has(at))
}

/** @param {string} s */
const unquote = s => (/^(["']).*\1$/.test(s) ? s.slice(1, -1) : s)

/**
 * The base images of every built lab service, read from the host repo. Refused (never guessed) when a reference cannot
 * be resolved or uses a build arg whose value comes from `.kovo/.env`.
 * @param {any} model normalized compose model
 * @param {{ root: string, hostRoot: string, secrets: LabSecret[], platform?: string | null }} where `root`: the repo as the engine
 *   sees it; `hostRoot`: the same repo on the host; `secrets`: the `.kovo/.env` entries; `platform`: the engine's own, null when it
 *   does not say, absent when nobody asked it yet
 * @returns {BaseImagePlan | PlatformNeeded} `platform_needed`: only when `platform` is absent
 */
export function planBaseImages(model, { root, hostRoot, secrets, platform }) {
  const api = /^[A-Za-z]:[\\/]/.test(root) ? win32 : posix
  /** @param {string} path engine-view path @returns {string | null} host path, null outside the repo */
  const onHost = path => {
    const rel = api.relative(api.resolve(root), api.resolve(path))
    if (rel.startsWith('..') || api.isAbsolute(rel)) return null
    return join(hostRoot, ...rel.split(api.sep).filter(Boolean))
  }
  const services = model?.services ?? {}
  const built = Object.keys(services)
    .sort()
    .filter(name => services[name]?.build)
  // An image another lab service builds is never pulled.
  const labImages = new Set(built.map(name => services[name].image).filter(i => typeof i === 'string').map(imageKey))
  /** @type {Record<string, BaseImageUse[]>} */
  const uses = {}
  const registries = new Set()
  for (const name of built) {
    const build = services[name].build
    const contexts = /** @type {Record<string, unknown>} */ (build.additional_contexts ?? {})
    const dockerfile = typeof build.dockerfile === 'string' && build.dockerfile !== '' ? build.dockerfile : 'Dockerfile'
    const context = typeof build.context === 'string' ? build.context : ''
    const file = typeof build.dockerfile_inline === 'string' ? null : api.isAbsolute(context) ? onHost(api.resolve(context, dockerfile)) : null
    const shown = typeof build.dockerfile_inline === 'string' ? `the inline Dockerfile of ${name}` : `${name}'s ${dockerfile}`
    const text = typeof build.dockerfile_inline === 'string' ? build.dockerfile_inline : file !== null && isFile(file) ? readFileSync(file, 'utf8') : null
    // No Dockerfile in the repo (a remote context, or a missing file): nothing to pull, and the build reports it.
    if (text === null) {
      uses[name] = []
      continue
    }
    // An image context the lab file names is pulled and its registry listed in the boot output: none may carry a secret.
    for (const named of Object.values(contexts)) {
      if (typeof named !== 'string' || !named.startsWith(DOCKER_IMAGE_CONTEXT)) continue
      const secret = secrets.find(s => s.value !== '' && named.includes(s.value))
      if (secret !== undefined)
        return refuse(
          `${name}'s \`build.additional_contexts\` names a docker-image:// reference holding the value of ${secret.name} ` +
            'from .kovo/.env. Kovo pulls base images before the sealed build and lists their registries in the boot output, ' +
            'so an image context may not use a secret: give the image reference in the lab file directly',
        )
    }
    /** @type {(string | null)[]} what Compose builds for: the platforms of the build, else the one of the service, else the engine's */
    const targets = build.platforms?.length > 0 ? build.platforms : [services[name].platform ?? platform ?? null]
    const images = []
    for (const target of targets) {
      const found = dockerfileBaseImages(text, /** @type {Record<string, unknown>} */ (build.args ?? {}), {
        target: typeof build.target === 'string' && build.target !== '' ? build.target : null,
        platforms: platform && target !== null ? { build: platform, target } : null,
      })
      if (found.asksPlatform && platform === undefined) return { kind: 'platform_needed' }
      if (found.kind === 'unresolved')
        return refuse(`${shown} line ${found.line}: ${found.reason}. Give it a value in the Dockerfile or in the lab file's \`build.args\``)
      images.push(...found.images.filter(image => !images.some(i => i.line === image.line && i.ref === image.ref)))
    }
    /** @type {BaseImageUse[]} */
    const own = []
    for (const image of images) {
      // A secret reaches the reference directly, interpolated into a longer build arg value (`REG=https://${TOKEN}@reg`),
      // or through ARG defaults (`ARG IMAGE=${REG}/app`, `FROM ${IMAGE}`).
      const leaked = image.args.flatMap(lineage).find(a => a.from === 'build_args' && secrets.some(s => s.value !== '' && a.value.includes(s.value)))
      if (leaked !== undefined)
        return refuse(
          `${shown} line ${image.line}: the image reference uses the build arg ${leaked.name}, whose value comes from ` +
            '.kovo/.env. Kovo pulls base images before the sealed build and lists their registries in the boot output, ' +
            'so a reference may only use the Dockerfile text or a build arg that is not secret: set the value in the ' +
            "lab file's `build.args` or the Dockerfile",
        )
      // A named context the lab file gives replaces the reference: Kovo pulls it only when it names an image.
      const named = contexts[image.ref]
      const namedImage = typeof named === 'string' && named.startsWith(DOCKER_IMAGE_CONTEXT)
      const ref = namedImage ? named.slice(DOCKER_IMAGE_CONTEXT.length) : image.ref
      if ((named !== undefined && !namedImage) || labImages.has(imageKey(ref))) continue
      const parsed = parseImageRef(ref)
      if (parsed === null) return refuse(`${shown} line ${image.line}: ${ref} is not a valid image reference`)
      registries.add(parsed.registry)
      const pin = image.platform === undefined ? {} : { platform: image.platform }
      own.push({ key: named === undefined ? parsed.key : image.ref, ref, ...pin })
    }
    uses[name] = own
  }
  const refs = [...new Set(Object.values(uses).flatMap(u => u.map(x => x.ref)))].sort()
  return { kind: 'planned', uses, refs, registries: [...registries].sort() }
}

/**
 * {@link planBaseImages}, with the engine's own platform when a Dockerfile names one of the variables that hold it.
 * @param {LabEngine} engine @param {any} model @param {{ root: string, hostRoot: string, secrets: LabSecret[] }} where
 * @returns {Promise<BaseImagePlan>}
 */
export async function planLabBaseImages(engine, model, where) {
  const plan = planBaseImages(model, where)
  if (plan.kind !== 'platform_needed') return plan
  const own = await enginePlatform(engine)
  const platform = own !== null && /^\w+\/\w+$/.test(own) ? own : null
  return /** @type {BaseImagePlan} */ (planBaseImages(model, { ...where, platform }))
}

/** @param {UsedArg} arg @returns {UsedArg[]} the arg and every variable its value expanded from */
const lineage = arg => [arg, ...arg.via.flatMap(lineage)]
/** @param {string} why */
const refuse = why => ({ kind: /** @type {const} */ ('refused'), reason: `${why}. Then retry \`kovo lab boot --json\`.` })
/** @param {string} path */
const isFile = path => existsSync(path) && statSync(path).isFile()

/** @param {LabEngine} engine @param {string} ref @returns {Promise<EngineImage>} */
export async function engineImage(engine, ref) {
  const res = await engine.docker(['image', 'inspect', '--format', '{{json .}}', ref])
  if (res.code !== 0) {
    if (NO_SUCH_IMAGE.test(output(res))) return { kind: 'missing' }
    return { kind: 'unreadable', reason: lastLine(res), logTail: boundedLogTail(output(res)) }
  }
  try {
    const { Id: id, Os: os, Architecture: arch, Variant: variant } = JSON.parse(res.stdout)
    return { kind: 'present', id: id || null, platform: os && arch ? [os, arch, variant].filter(Boolean).join('/') : null }
  } catch (error) {
    return { kind: 'unreadable', reason: error instanceof Error ? error.message : String(error), logTail: [] }
  }
}

/** @param {string} home */
const pulledIdsFile = home => join(home, 'pulled-image-ids')

/**
 * What each name stood for right after Kovo last pulled it for a build: `imageKey` to `imageStamp`, one pair per line.
 * @param {string} home @returns {Map<string, string>}
 */
function pulledIds(home) {
  const file = pulledIdsFile(home)
  const lines = existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : []
  return new Map(lines.map(line => [line.slice(0, line.indexOf(' ')), line.slice(line.indexOf(' ') + 1)]))
}

/**
 * One image for one platform: Docker's containerd store gives a tag the same id for every platform. Null when the engine
 * names no id: then nothing can show that the image is Kovo's.
 * @param {EngineImage} image @returns {string | null}
 */
const imageStamp = image => (image.kind === 'present' && image.id !== null ? `${image.id} ${image.platform ?? '-'}` : null)

/** `os/arch` of a platform. @param {string} platform */
const osArch = platform => platform.split('/').slice(0, 2).join('/')

/**
 * Whether an image of `platform` is what `asked` names (`linux/arm64/v8` is `linux/arm64`).
 * @param {string} platform @param {string} asked
 */
const covers = (platform, asked) => asked.split('/').every(part => platform.split('/').includes(part))

/** The engine's own `os/arch`, null when it does not say. @param {LabEngine} engine @returns {Promise<string | null>} */
async function enginePlatform(engine) {
  const version = await engine.docker(['version', '--format', '{{.Server.Os}}/{{.Server.Arch}}'])
  return version.code === 0 ? version.stdout.trim() : null
}

/**
 * The engine's own platform when it is known that it cannot run an image of `platform`, else null: an engine that emulates
 * the other processor type (Docker Desktop, binfmt) runs it, and then `docker build` accepts the image too.
 * @param {LabEngine} engine @param {string} platform @returns {Promise<string | null>}
 */
async function cannotRun(engine, platform) {
  const own = await enginePlatform(engine)
  if (own === null || own === osArch(platform)) return null
  // The engine's own builder has the name of the Docker context, and lists the emulated platforms too.
  const context = await engine.docker(['context', 'show'])
  if (context.code !== 0) return null
  const builder = await engine.docker(['buildx', 'inspect', context.stdout.trim()])
  const runs = /^Platforms:\s*(.+)$/m.exec(builder.stdout)?.[1].split(',').map(p => osArch(p.trim().replace(/\*$/, '')))
  return builder.code !== 0 || runs === undefined || runs.includes(osArch(platform)) ? null : own
}

/**
 * Export an image for the sealed build: the first of `platforms` that works (null: the engine's choice), else the first
 * failure. @param {LabEngine} engine @param {string} archive @param {string} ref @param {[string | null, ...(string | null)[]]} platforms
 */
async function saveImage(engine, archive, ref, [platform, ...others]) {
  const saved = await engine.docker(['save', ...platformArgs(platform), '-o', archive, ref])
  if (saved.code === 0 || others.length === 0) return saved
  const other = await saveImage(engine, archive, ref, /** @type {[string | null]} */ (others))
  return other.code === 0 ? other : saved
}

/** @param {string | null | undefined} platform @returns {string[]} */
const platformArgs = platform => (platform ? ['--platform', platform] : [])

/**
 * What the boot's progress says while the base images are read. @param {string[]} all @param {string[]} missing the ones to pull
 */
export function baseImagesLabel(all, missing) {
  if (missing.length === 0) return `reading ${all.length} base image(s) that Docker already has`
  const registries = [...new Set(missing.map(ref => parseImageRef(ref)?.registry ?? DOCKER_HUB))].sort()
  return `pulling ${missing.length} base image(s) from ${registries.join(', ')}`
}

const RETRY = 'then retry `kovo lab boot --json`.'
/** @param {string} ref @param {string} platform @param {string} own the engine's platform */
const otherProcessor = (ref, platform, own) =>
  `The base image ${ref} in your Docker is for ${platform}, but this Docker runs ${own} and cannot run it. Kovo does not ` +
  `replace an image you already have. Get the right one with \`${printedCommand('docker', ['pull', '--platform', own, ref])}\` (to keep ` +
  `the old one, first give it another name with \`docker tag\`), or name an image for ${own} in the Dockerfile, ${RETRY}`
/** @param {string} ref @param {string} platform @param {string} asked the platform its FROM line names */
const otherThanAsked = (ref, platform, asked) =>
  `The base image ${ref} in your Docker is for ${platform}, but the Dockerfile asks for ${asked}. Kovo does not replace an ` +
  `image you already have. Get the right one with \`${printedCommand('docker', ['pull', '--platform', asked, ref])}\` (to keep the ` +
  `old one, first give it another name with \`docker tag\`), ${RETRY}`
/** @param {string} ref @param {string} why @param {string} [asked] the platform its FROM line names */
const unusable = (ref, why, asked) =>
  `Kovo could not read the base image ${ref} from your Docker: ${why}. Kovo does not replace an image you already have. If ` +
  `Docker works and the disk is not full, the image is damaged: download it again with ` +
  `\`${printedCommand('docker', ['pull', ...platformArgs(asked), ref])}\`, ${RETRY}`

/**
 * Export every planned image as an OCI layout for the sealed build, pulling through the engine (its normal network) only
 * the ones it does not have, or that an earlier pull of Kovo's got for another platform. On failure the partial layouts
 * are removed.
 * @param {LabEngine} engine @param {{ home: string, project: string, plan: Extract<BaseImagePlan, { kind: 'planned' }> }}
 *   where `home`: the Kovo home (the lab compose working directory)
 * @param {(missing: string[]) => void} onRead called with the images to pull, once Kovo knows what the engine has
 * @returns {Promise<BaseImageStage>}
 */
export async function stageBaseImages(engine, { home, project, plan }, onRead = () => {}) {
  const dir = join(home, LAB_IMAGES_DIR, project)
  rmSync(dir, { recursive: true, force: true })
  if (plan.refs.length === 0) return { kind: 'staged', dir, override: null }
  mkdirSync(dir, { recursive: true })
  /** @param {string} reason @param {string[]} logTail @param {'compose_file' | 'this_computer' | 'kovo'} fixBy */
  const fail = (reason, logTail, fixBy = 'this_computer') => {
    rmSync(dir, { recursive: true, force: true })
    return { kind: /** @type {const} */ ('failed'), fixBy, reason, logTail }
  }
  // One build context stands for every FROM line of an image, so a build cannot have the image for two platforms.
  for (const own of Object.values(plan.uses)) {
    for (const use of own) {
      const other = own.find(o => o.key === use.key && o.platform !== use.platform)
      if (use.platform === undefined || other === undefined) continue
      const asked = other.platform ?? (await enginePlatform(engine))
      if (asked === null || covers(asked, use.platform) || covers(use.platform, asked)) continue
      const why = `A Dockerfile builds on ${use.ref} for both ${use.platform} and ${asked}, and Kovo's sealed build can `
      return fail(`${why}have it for only one. Use one platform for it in the Dockerfile, ${RETRY}`, [], 'compose_file')
    }
  }
  const every = Object.values(plan.uses).flat()
  const wanted = plan.refs.flatMap(ref =>
    [...new Set(every.filter(u => u.ref === ref).map(u => u.platform))].map(asked => ({ ref, asked })),
  )
  const listed = new Set(pulledImages(home).map(imageKey))
  const ids = pulledIds(home)
  /**
   * Whether the image is the very one Kovo pulled under this name, in an earlier boot or this one: only that is replaced.
   * @param {string} ref @param {EngineImage} image
   */
  const isKovos = (ref, image) => {
    const stamp = imageStamp(image)
    return stamp !== null && ids.get(imageKey(ref)) === stamp
  }
  /**
   * Whether Kovo may have pulled the image: a name listed without an id cannot tell, so that image is used as it is.
   * @param {string} ref @param {EngineImage} image
   */
  const maybeKovos = (ref, image) => (ids.has(imageKey(ref)) ? isKovos(ref, image) : listed.has(imageKey(ref)))
  /**
   * Whether a FROM line without a platform needs Kovo's own image pulled again: it is not for this engine's processor.
   * @param {string} ref @param {EngineImage} image
   */
  const isForOther = async (ref, image) => {
    if (image.kind !== 'present' || image.platform === null || !isKovos(ref, image)) return false
    const own = await enginePlatform(engine)
    return own !== null && osArch(own) !== osArch(image.platform)
  }
  /** @type {{ ref: string, asked: string | undefined, image: Exclude<EngineImage, { kind: 'unreadable' }>, again: boolean }[]} */
  const images = []
  for (const { ref, asked } of wanted) {
    const image = await engineImage(engine, ref)
    if (image.kind === 'unreadable') return fail(unusable(ref, image.reason, asked), image.logTail)
    const platform = image.kind === 'present' ? image.platform : null
    // A platform the Dockerfile names is the user's choice, and the export below finds whether the engine has it.
    if (asked === undefined && platform !== null && !maybeKovos(ref, image)) {
      const own = await cannotRun(engine, platform)
      if (own !== null) return fail(otherProcessor(ref, platform, own), [])
    }
    images.push({ ref, asked, image, again: asked === undefined && (await isForOther(ref, image)) })
  }
  onRead([...new Set(images.filter(({ image, again }) => again || image.kind === 'missing').map(({ ref }) => ref))])
  /** The images this boot pulled: their tag may name another platform's image than the one read above. */
  const moved = new Set()
  /** Pull, and keep which image the name stands for now (`now`). @param {string} ref @param {string | undefined} asked */
  const pull = async (ref, asked) => {
    const res = await engine.docker(['pull', ...platformArgs(asked), ref])
    if (res.code !== 0) return { kind: /** @type {const} */ ('failed'), res }
    const key = imageKey(ref)
    moved.add(key)
    const now = await engineImage(engine, ref)
    const stamp = imageStamp(now)
    if (stamp !== null) {
      ids.set(key, stamp)
      // Read again: another lab's boot may have written its own pulls since.
      const lines = [...pulledIds(home).set(key, stamp)].map(pair => `${pair.join(' ')}\n`)
      writeAtomic(pulledIdsFile(home), lines.join(''), 0o600)
    }
    return { kind: /** @type {const} */ ('pulled'), now }
  }
  /** @param {string} ref @param {string | undefined} asked @param {import('./lab-network.mjs').RunResult} res */
  const pullFailed = (ref, asked, res) => {
    const tail = boundedLogTail(output(res))
    const what = asked === undefined ? ref : `${ref} for ${asked}`
    const why = `Kovo could not pull the base image ${what} through the sandbox engine: ${tail.at(-1) ?? `exit ${res.code}`}. `
    const fix = ref === GATE_IMAGE
      ? "It is the base of Kovo's own fake vendor container, so the lab file is not wrong: check that this computer can " +
        `download from Docker Hub, ${RETRY}`
      : `Check the image name${asked === undefined ? ' and tag' : ', tag and platform'} in the Dockerfile (a private image ` +
        `needs the engine signed in to its registry), ${RETRY}`
    return fail(why + fix, tail, ref === GATE_IMAGE ? 'kovo' : 'compose_file')
  }
  /** @type {{ ref: string, asked: string | undefined, layout: string }[]} */
  const layouts = []
  for (const [i, { ref, asked, image: read, again }] of images.entries()) {
    const stale = read.kind === 'present' && moved.has(imageKey(ref))
    const image = stale ? await engineImage(engine, ref) : read
    if (image.kind === 'unreadable') return fail(unusable(ref, image.reason, asked), image.logTail)
    let platform = image.kind === 'present' ? image.platform : null
    const refit = stale ? asked === undefined && (await isForOther(ref, image)) : again
    let fresh = image.kind === 'missing' || refit
    if (fresh) {
      const pulled = await pull(ref, asked)
      if (pulled.kind === 'failed') {
        // Without the registry, an image this engine emulates still builds, unless another FROM line's platform is why it is there.
        const shared = wanted.some(w => imageKey(w.ref) === imageKey(ref) && w.asked !== undefined)
        if (!refit || shared || platform === null || (await cannotRun(engine, platform)) !== null)
          return pullFailed(ref, asked, pulled.res)
        fresh = false
      } else if (refit) {
        // What the engine has now: the export below may name this platform, never the one that was replaced.
        platform = pulled.now.kind === 'present' ? pulled.now.platform : null
      }
    }
    const archive = join(dir, `${i}.tar`)
    // Docker's containerd image store exports a multi-platform image that is there for another processor type only when
    // that platform is named. A Docker before 28 cannot name one, and has only the image that was pulled.
    const isAsked = asked !== undefined && (fresh || (platform !== null && covers(platform, asked)))
    let saved = await saveImage(
      engine, archive, ref,
      asked === undefined ? [null, ...(platform === null ? [] : [platform])] : [asked, ...(isAsked ? [null] : [])],
    )
    // The engine has only another platform of it. The user's own image stays; Kovo's own is pulled for this one.
    if (saved.code !== 0 && asked !== undefined && platform !== null && !isAsked) {
      if (!isKovos(ref, image)) return fail(otherThanAsked(ref, platform, asked), boundedLogTail(output(saved)))
      const pulled = await pull(ref, asked)
      if (pulled.kind === 'failed') return pullFailed(ref, asked, pulled.res)
      fresh = true
      saved = await saveImage(engine, archive, ref, [asked, null])
    }
    if (saved.code !== 0) {
      const tail = boundedLogTail(output(saved))
      if (!fresh) return fail(unusable(ref, lastLine(saved), asked), tail)
      return fail(`Kovo could not export the base image ${ref} for its sealed build: ${tail.at(-1) ?? `exit ${saved.code}`}`, tail)
    }
    const layout = join(dir, String(i))
    mkdirSync(layout)
    const digest = await unpackLayout(archive, layout)
    rmSync(archive, { force: true })
    if (digest.kind === 'failed') {
      const pulledBad = `Kovo could not read the exported base image ${ref}: ${digest.reason}`
      return fail(fresh ? pulledBad : unusable(ref, digest.reason, asked), [])
    }
    layouts.push({ ref, asked, layout: `oci-layout://${LAB_IMAGES_DIR}/${project}/${i}@${digest.digest}` })
  }
  /** @param {BaseImageUse} use */
  const layoutOf = use => /** @type {string} */ (layouts.find(l => l.ref === use.ref && l.asked === use.platform)?.layout)
  const services = Object.fromEntries(
    Object.entries(plan.uses)
      .filter(([, own]) => own.length > 0)
      .map(([name, own]) => [
        name,
        { build: { additional_contexts: Object.fromEntries(own.map(u => [u.key, layoutOf(u)])) } },
      ]),
  )
  return { kind: 'staged', dir, override: JSON.stringify({ services }) }
}

/**
 * Unpack `docker save` output into an OCI layout and name its one image manifest.
 * @param {string} archive @param {string} layout
 * @returns {Promise<{ kind: 'unpacked', digest: string } | { kind: 'failed', reason: string }>}
 */
async function unpackLayout(archive, layout) {
  try {
    await extractPlainTar(archive, layout)
    const index = JSON.parse(readFileSync(join(layout, 'index.json'), 'utf8'))
    const listed = Array.isArray(index?.manifests) ? index.manifests : []
    const manifests = listed.filter(m => m?.annotations?.[ABOUT_MANIFEST] === undefined)
    const digest = manifests.length === 1 ? manifests[0]?.digest : undefined
    if (typeof digest !== 'string' || !DIGEST.test(digest))
      return { kind: 'failed', reason: `its OCI index lists ${manifests.length} images, not one` }
    return { kind: 'unpacked', digest }
  } catch (error) {
    return { kind: 'failed', reason: error instanceof Error ? error.message : String(error) }
  }
}
