// The images a build of a Dockerfile uses, read from its text as BuildKit reads it: instructions, `ARG` substitution, the platform
// variables the builder fills in, and the stages the build runs. `lab-base-images.mjs` decides which of them Kovo gets.

/**
 * @typedef {{ build: string, target: string }} BuildPlatforms `os/arch[/variant]` of the builder, and of what it builds
 * @typedef {{ name: string, from: 'dockerfile' | 'build_args' | 'builder', value: string, via: UsedArg[] }} UsedArg a variable a
 *   reference used (`builder`: one BuildKit fills in);
 *   `via`: the variables a Dockerfile default expanded from (`ARG IMAGE=${REG}/app` carries `REG`)
 * @typedef {{ ref: string, line: number, args: UsedArg[], platform?: string }} DockerfileImage
 * @typedef {{ kind: 'unresolved', line: number, reason: string }} UnresolvedImage
 * @typedef {{ kind: 'images', images: DockerfileImage[] } | UnresolvedImage} DockerfileImages
 * @typedef {{ name: string, needs: number[], uses: ({ kind: 'image', image: DockerfileImage } | UnresolvedImage)[] }} Stage
 *   `needs`: the earlier stages it builds on or copies from; `uses`: the images it does, in the order of the file
 */

const SCRATCH = 'scratch'
/** A platform as Docker reads one: `os`, `arch`, `os/arch` or `os/arch/variant`; never text that starts like an option. */
const PLATFORM = /^\w[\w.-]*(?:\/\w[\w.-]*){0,2}$/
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
export function dockerfileBaseImages(text, buildArgs, { target, platforms }) {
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
