// Fail-closed policy for the agent-written lab compose file, applied to the engine's own normalized model
// (`docker compose config --format json`), never to raw YAML. The host CLI boots the lab on the user's sandbox
// engine, so every way a compose file can reach past its own project (host namespaces, extra capabilities, the
// Docker socket, devices, host paths outside the repo, other projects' volumes/networks, non-loopback published
// ports) is refused before anything is built or started. Repo paths are checked twice: as text in the engine's
// namespace, then in the host repo with every symlink followed, since the runtime follows committed symlinks.
import { join, posix, win32 } from 'node:path'
import { fileEntryProblems, mountProblems, tmpfsProblems, volumeProblems } from './lab-mount-policy.mjs'
import { containment } from './path-containment.mjs'

/**
 * @typedef {{ service: string | null, path: string, problem: string, fix: string, line: number | null }} LabViolation
 *   `service` is null for top-level `volumes` / `networks` / `secrets` / `configs` entries. `line` is the 1-based line
 *   of the original compose file the fix applies to, when it can be located.
 * @typedef {{ service: string, port: number }} LabEntryCandidate
 * @typedef {{ kind: 'entry', service: string, port: number }
 *   | { kind: 'probe', candidates: LabEntryCandidate[] }
 *   | { kind: 'ambiguous', reason: string, candidates: LabEntryCandidate[] }} LabEntryChoice `probe`: several ports
 *   match, so the booted lab decides (the one candidate answering HTTP, `lab-entry.mjs`)
 */

const HOST_NAMESPACE_KEYS = Object.freeze(['pid', 'ipc', 'uts', 'userns_mode', 'cgroup'])
const UNCONFINED_SECURITY_OPTS = Object.freeze([
  'seccomp=unconfined',
  'seccomp:unconfined',
  'apparmor=unconfined',
  'apparmor:unconfined',
  'label=disable',
  'label:disable',
  'systempaths=unconfined',
])
/** The only `security_opt` values: they keep or add confinement. */
const SAFE_SECURITY_OPT = /^(?:no-new-privileges(?:[=:](?:true|false))?|seccomp[=:]builtin|apparmor[=:]docker-default)$/
/** The kernel settings that turn IPv6 on or off: on, a container could use the link-local address of the lab's bridge. */
const TURNS_IPV6 = /^net\.ipv6\.conf\..+\.disable_ipv6$/
const LOOPBACK_BIND = '127.0.0.1'
/**
 * Suffixes of the DNS names reserved for private use (RFC 6761 `.test` and `.localhost`, ICANN `.internal`): a dotted
 * lab name must end in one of them. Any other dotted name has a public DNS shape (`api.stripe.com`, `github.com`), and
 * Kovo's own server joins the lab network, so a lab alias would re-point that public name inside Kovo too.
 */
const LAB_ONLY_DNS_SUFFIXES = Object.freeze(['.test', '.internal', '.localhost'])
/** @param {string} name */
export const isPublicDnsShape = name => {
  const n = name.toLowerCase().replace(/\.$/, '')
  return n.includes('.') && !LAB_ONLY_DNS_SUFFIXES.some(suffix => n.endsWith(suffix))
}
/**
 * The only `build` keys a lab may set. Everything else (`network`, `ssh`, `extra_hosts`, `privileged`, `entitlements`,
 * `ulimits`, `shm_size`, `cache_from` / `cache_to`, and any key a newer Compose adds) can reach the host during
 * `compose build`, so it is refused. `context`, `dockerfile`, `additional_contexts` and `secrets` are path-checked.
 */
const SAFE_BUILD_KEYS = Object.freeze(
  new Set([
    'context',
    'dockerfile',
    'dockerfile_inline',
    'args',
    'target',
    'labels',
    'tags',
    'platforms',
    'no_cache',
    'pull',
    'additional_contexts',
    'secrets',
  ]),
)
/**
 * The only service keys a lab may set. Everything else is refused by name, so a key a newer Compose adds is refused until
 * someone checks it: `use_api_socket` (the engine socket), `provider` (runs a program on the host), `runtime`,
 * `cgroup_parent`, `gpus`, `logging` and the like reach past the lab's own containers.
 */
const SAFE_SERVICE_KEYS = Object.freeze(
  new Set([
    ...['attach', 'build', 'cap_drop', 'command', 'configs', 'container_name', 'depends_on', 'domainname', 'entrypoint'],
    ...['env_file', 'environment', 'expose', 'healthcheck', 'hostname', 'image', 'init', 'labels', 'links', 'networks'],
    ...['platform', 'ports', 'profiles', 'pull_policy', 'read_only', 'restart', 'secrets', 'shm_size', 'stdin_open'],
    ...['stop_grace_period', 'stop_signal', 'tmpfs', 'tty', 'user', 'volumes', 'working_dir'],
    // Kovo's egress override replaces it with the gate's address.
    'dns',
    // Limits on the container itself.
    ...['cpus', 'mem_limit', 'mem_reservation', 'memswap_limit', 'pids_limit'],
  ]),
)
/** Service keys whose values have a check of their own in `labComposeViolations`, which names the exact problem. */
const CHECKED_SERVICE_KEYS = Object.freeze(
  new Set([
    ...HOST_NAMESPACE_KEYS,
    ...['privileged', 'network_mode', 'cap_add', 'security_opt', 'devices', 'device_cgroup_rules', 'sysctls'],
    ...['volumes_from', 'post_start', 'pre_stop', 'deploy'],
  ]),
)
/** Of `deploy`, only plain resource limits: `reservations.devices` gives GPUs, and the rest is for clusters. */
const SAFE_DEPLOY_PATHS = Object.freeze(
  new Set([
    ...['deploy.resources.limits.cpus', 'deploy.resources.limits.memory', 'deploy.resources.limits.pids'],
    ...['deploy.resources.reservations.cpus', 'deploy.resources.reservations.memory'],
  ]),
)
const LIFECYCLE_HOOKS = Object.freeze(['post_start', 'pre_stop'])
/** The only keys of one lifecycle hook. `privileged` is known too, but only when it is off. */
const SAFE_LIFECYCLE_HOOK_KEYS = Object.freeze(new Set(['command', 'working_dir', 'environment', 'user']))
/** The only top-level keys: `models` runs a model on the host's engine, and a newer key is refused until checked. */
const SAFE_TOP_LEVEL_KEYS = Object.freeze(
  new Set(['version', 'name', 'services', 'networks', 'volumes', 'configs', 'secrets']),
)
/** Compose ignores `x-` keys on a service and at the top level: they only hold YAML anchors and notes. */
const isExtensionKey = key => key.startsWith('x-')
/** A key the normalizer emits with no effect (`false`, null, `[]`, `{}`) is the same as an absent key. */
const isUnset = v =>
  v === false ||
  v === null ||
  v === undefined ||
  (Array.isArray(v) && v.length === 0) ||
  (typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0)

/** No value at all. Unlike `isUnset`, `false` counts as set: for a key Kovo does not know, off may be the unsafe choice. */
const isEmpty = v => v === null || v === undefined || (typeof v === 'object' && Object.keys(v).length === 0)
const isPlainObject = v => typeof v === 'object' && v !== null && !Array.isArray(v)

/** The keys of `config` that hold a value and are not in `allowed`, sorted. @param {any} config @param {ReadonlySet<string>} allowed */
const unknownKeys = (config, allowed) =>
  Object.keys(config ?? {})
    .filter(key => !allowed.has(key) && !isEmpty(config[key]))
    .sort()

/** Paths below `deploy` that hold a value and are not a plain resource limit. @returns {string[]} */
function refusedDeployPaths(value, path = 'deploy') {
  if (isEmpty(value) || SAFE_DEPLOY_PATHS.has(path)) return []
  const holdsSafe = [...SAFE_DEPLOY_PATHS].some(safe => safe.startsWith(`${path}.`))
  if (!holdsSafe || !isPlainObject(value)) return [path]
  return Object.keys(value)
    .sort()
    .flatMap(key => refusedDeployPaths(value[key], `${path}.${key}`))
}

/**
 * What is wrong with one service's `post_start` or `pre_stop`: a hook may only run an ordinary command in its container.
 * @param {string} hook @param {unknown} value
 * @returns {{ path: string, problem: string, fix: string, tokens: string[] }[]}
 */
function lifecycleHookProblems(hook, value) {
  if (value === null || value === undefined) return []
  const shape = path => ({
    path,
    problem: `has a ${hook} hook Kovo cannot read`,
    fix: `Write \`${hook}\` as a list of hooks, each with a \`command\`.`,
    tokens: [hook],
  })
  if (!Array.isArray(value)) return [shape(hook)]
  return value.flatMap((entry, i) => {
    const path = `${hook}[${i}]`
    if (!isPlainObject(entry)) return [shape(path)]
    const { privileged, ...rest } = entry
    const problems = unknownKeys(rest, SAFE_LIFECYCLE_HOOK_KEYS).map(key => ({
      path: `${path}.${key}`,
      problem: `sets \`${key}\` on a ${hook} hook, which Kovo does not know to be safe`,
      fix: `Remove \`${key}\` from the hook (allowed: ${[...SAFE_LIFECYCLE_HOOK_KEYS].join(', ')}).`,
      tokens: [key, hook],
    }))
    if (!isUnset(privileged))
      problems.unshift({
        path: `${path}.privileged`,
        problem: `runs a privileged ${hook} hook`,
        fix: 'Remove `privileged` from the hook.',
        tokens: ['privileged', hook],
      })
    return problems
  })
}

const always = () => true
/**
 * The only settings of a lab network a lab file may give, with the values that are fine. Kovo owns the rest: it seals the
 * network on a fixed subnet, and the wall that keeps labs off the engine's machine (`runtime/lab-wall.mjs`) knows it by
 * the bridge name Docker makes. So another driver, any `driver_opts` (bridge name, `enable_icc`, `gateway_mode_*`), IPv6
 * and any key a newer Compose adds are refused. `external` / `name` have their own check below, `ipam.config` one in
 * `egressViolations`.
 * @type {ReadonlyMap<string, (value: unknown) => boolean>}
 */
const LAB_NETWORK_SETTINGS = new Map([
  ['name', always],
  ['external', always],
  ['internal', always],
  ['attachable', always],
  ['labels', always],
  ['driver', v => v === 'bridge'],
  ['enable_ipv4', v => v === true],
  ['enable_ipv6', v => v === false],
  ['ipam.config', always],
  ['ipam.driver', v => v === 'default'],
])
/** The same for how one service joins a lab network: no address of its own (the gate has a fixed one), no driver options. */
const LAB_ENDPOINT_SETTINGS = new Map(
  ['aliases', 'priority', 'gw_priority', 'interface_name', 'mac_address'].map(key => [key, always]),
)
/** Settings that hold settings: each key inside is judged, and named, on its own. */
const NESTED_NETWORK_SETTINGS = Object.freeze(['driver_opts', 'ipam'])

/**
 * The settings in `config` that `allowed` does not list, as `{ path, key, value }` (`key`: the last name in `path`).
 * @param {any} config a normalized network, or a service's entry for one @param {typeof LAB_NETWORK_SETTINGS} allowed
 */
function refusedNetworkSettings(config, allowed) {
  const settings = Object.entries(config ?? {}).flatMap(([key, value]) =>
    NESTED_NETWORK_SETTINGS.includes(key) && value !== null && typeof value === 'object'
      ? Object.entries(value).map(([inner, v]) => ({ path: `${key}.${inner}`, key: inner, value: v }))
      : [{ path: key, key, value }],
  )
  return settings.filter(({ path, value }) => {
    // Not `isUnset`: `false` is a choice here (`enable_ipv4: false`).
    return !isEmpty(value) && allowed.get(path)?.(value) !== true
  })
}
const KOVO_SETS_NETWORKS = 'but Kovo sets up the lab networks itself'
/** @param {unknown} value */
const shownSetting = value => (typeof value === 'object' ? '' : `: ${value}`)

/** Engine paths are POSIX, except Windows drive paths from Docker Desktop. */
const pathApi = p => (/^[A-Za-z]:[\\/]/.test(p) ? win32 : posix)

/**
 * `child` is `root` or below it, in the engine's path namespace.
 * @param {string} root @param {string} child
 */
export function isInsideRoot(root, child) {
  if (typeof child !== 'string' || child === '') return false
  const api = pathApi(root)
  if (pathApi(child) !== api) return false
  const fold = api === win32 ? s => s.toLowerCase() : s => s
  const rel = api.relative(fold(api.resolve(root)), fold(api.resolve(child)))
  return rel === '' || (!rel.startsWith('..') && !api.isAbsolute(rel))
}

const isSocketPath = p => typeof p === 'string' && /(^|[\\/])docker\.sock$/.test(p)
const isHostMode = v => typeof v === 'string' && (v === 'host' || v.startsWith('container:'))
const list = v => (Array.isArray(v) ? v : [])

/**
 * A service's `network_mode` keeps it inside the sealed lab: unset (the lab networks), `none`, or another lab
 * service's namespace (`service:<name>`). Anything else (`bridge`, `host`, `container:*`, an outside network) gives it
 * a route the egress gate never sees.
 * @param {Record<string, unknown>} services the normalized model's services @param {unknown} mode
 */
export function labNetworkModeAllowed(services, mode) {
  if (mode === undefined || mode === null || mode === 'none') return true
  if (typeof mode !== 'string' || !mode.startsWith('service:')) return false
  return Object.hasOwn(services, mode.slice('service:'.length))
}

/**
 * 1-based line of the first token found inside `section`'s block of the original YAML (a service, or a top-level
 * key such as `volumes`). Purely a pointer for the person fixing the file; validation never reads raw YAML.
 * @param {string} text @param {string[]} section path such as ['services', 'web'] or ['volumes']
 * @param {string[]} tokens tried in order
 * @returns {number | null}
 */
export function locateLine(text, section, tokens) {
  const lines = String(text).split(/\r?\n/)
  const indentOf = line => /^\s*/.exec(line)[0].length
  const content = line => line.trim() !== '' && !line.trim().startsWith('#')
  let start = 0
  let end = lines.length
  let childIndent = 0
  for (const key of section) {
    const at = lines.slice(start, end).findIndex(line => {
      const m = /^(\s*)(["']?)([^"'#:]+)\2\s*:/.exec(line)
      return m !== null && m[1].length === childIndent && m[3].trim() === key
    })
    if (at === -1) return null
    start += at
    const indent = indentOf(lines[start])
    const next = lines
      .slice(start + 1, end)
      .findIndex(line => content(line) && indentOf(line) <= indent)
    end = next === -1 ? end : start + 1 + next
    const firstChild = lines.slice(start + 1, end).find(content)
    childIndent = firstChild === undefined ? indent + 1 : indentOf(firstChild)
  }
  for (const token of tokens) {
    const at = lines.slice(start, end).findIndex(line => line.includes(token))
    if (at !== -1) return start + at + 1
  }
  return start + 1
}

/**
 * Why engine path `p` is not a repo path, or null when it is: `p` must be under `root` as text, and the same path
 * under `hostRoot` (the host copy of the repo) must stay inside it with every symlink followed. Dangling or
 * unreadable links fail closed.
 * @param {string} root @param {string} hostRoot @param {string} p @returns {string | null}
 */
export function repoEscape(root, hostRoot, p) {
  // Compose makes the paths it knows absolute. Any other one is read from a folder Kovo does not know.
  if (!isLocalPath(p)) return 'not an absolute path, so Kovo cannot tell that it is inside the repo'
  if (!isInsideRoot(root, p)) return 'outside the repo'
  const api = pathApi(root)
  const rel = api.relative(api.resolve(root), api.resolve(p))
  const where = containment(hostRoot, join(hostRoot, ...rel.split(api.sep).filter(Boolean)), process.platform)
  switch (where.kind) {
    case 'inside':
      return null
    case 'outside':
      return `which follows a symlink to ${where.real}, outside the repo`
    case 'unresolvable':
      return `which cannot be resolved inside the repo (${where.reason}: ${where.path})`
    default:
      throw new Error(`unexpected containment ${JSON.stringify(where)}`)
  }
}

/**
 * Every policy violation in a normalized compose model, in a stable order (services by name, then top level).
 * @param {any} model output of `docker compose -p <project> config --format json`
 * @param {{ root: string, hostRoot: string, project: string, text: string }} opts `root` is the repo as the
 *   engine sees it, `hostRoot` the same repo on the host (symlinks are resolved there), `project` the lab compose
 *   project name, `text` the original file (for line pointers only)
 * @returns {LabViolation[]}
 */
export function labComposeViolations(model, { root, hostRoot, project, text }) {
  /** @type {LabViolation[]} */
  const out = []
  const add = (service, path, problem, fix, tokens) => {
    const section = service === null ? [path.split('.')[0]] : ['services', service]
    out.push({ service, path, problem, fix, line: locateLine(text, section, tokens) })
  }
  const escape = p => repoEscape(root, hostRoot, p)
  /** Report what `lab-mount-policy.mjs` found at `where`. @param {string | null} service @param {string} where */
  const settings = (service, where, problems, more = []) => {
    const place = service === null ? where : `services.${service}.${where}`
    for (const { path, problem, fix, tokens } of problems)
      add(service, path === '' ? place : `${place}.${path}`, problem, fix, [...tokens, ...more])
  }
  /** @type {string | null} why the path last passed to `escape` is not a repo path */
  let why = null
  const services =
    model && typeof model.services === 'object' && model.services !== null ? model.services : {}
  for (const name of Object.keys(services).sort()) {
    const svc = services[name] ?? {}
    const at = key => `services.${name}.${key}`
    if (!isUnset(svc.privileged))
      add(name, at('privileged'), 'runs privileged', 'Remove `privileged: true`.', ['privileged'])
    if (!labNetworkModeAllowed(services, svc.network_mode)) {
      add(
        name,
        at('network_mode'),
        `uses network_mode: ${svc.network_mode}, which sits outside the lab networks the egress gate seals`,
        'Remove `network_mode` (lab services share their own project network); only `none` or `service:<lab service>` may stay.',
        ['network_mode'],
      )
    }
    for (const key of HOST_NAMESPACE_KEYS) {
      if (isHostMode(svc[key]))
        add(name, at(key), `shares the ${key} namespace (${svc[key]})`, `Remove \`${key}\`.`, [key])
    }
    if (list(svc.cap_add).length)
      add(
        name,
        at('cap_add'),
        `adds capabilities (${list(svc.cap_add).join(', ')})`,
        'Remove `cap_add`.',
        ['cap_add'],
      )
    for (const opt of list(svc.security_opt)) {
      if (UNCONFINED_SECURITY_OPTS.includes(String(opt).replaceAll(' ', ''))) {
        add(
          name,
          at('security_opt'),
          `weakens confinement (${opt})`,
          `Remove \`${opt}\` from \`security_opt\`.`,
          [String(opt), 'security_opt'],
        )
      } else if (!SAFE_SECURITY_OPT.test(String(opt).replaceAll(' ', ''))) {
        add(
          name,
          at('security_opt'),
          `sets the security option ${opt}, which Kovo does not know to be safe`,
          `Remove it from \`security_opt\` (\`no-new-privileges:true\` may stay).`,
          [String(opt), 'security_opt'],
        )
      }
    }
    if (list(svc.devices).length)
      add(name, at('devices'), 'maps host devices', 'Remove `devices`.', ['devices'])
    if (list(svc.device_cgroup_rules).length) {
      add(
        name,
        at('device_cgroup_rules'),
        'grants device access',
        'Remove `device_cgroup_rules`.',
        ['device_cgroup_rules'],
      )
    }
    for (const [sysctl, value] of Object.entries(svc.sysctls ?? {})) {
      if (!TURNS_IPV6.test(sysctl.replaceAll('/', '.')) || String(value) === '1') continue
      add(
        name,
        at('sysctls'),
        `turns IPv6 on (${sysctl}), which lab networks do not have`,
        `Remove \`${sysctl}\` from \`sysctls\`.`,
        [sysctl, 'sysctls'],
      )
    }
    for (const ref of list(svc.volumes_from)) {
      if (String(ref).startsWith('container:')) {
        add(
          name,
          at('volumes_from'),
          `mounts another container's volumes (${ref})`,
          'Remove that `volumes_from` entry.',
          [String(ref), 'volumes_from'],
        )
      }
    }
    for (const vol of list(svc.volumes)) {
      const source = typeof vol?.source === 'string' ? vol.source : ''
      if (isSocketPath(source) || isSocketPath(vol?.target)) {
        add(
          name,
          at('volumes'),
          `mounts the Docker socket (${source || vol?.target})`,
          'Remove the docker.sock mount.',
          ['docker.sock', 'volumes'],
        )
      } else if (vol?.type === 'npipe') {
        add(
          name,
          at('volumes'),
          `mounts a host named pipe (${source})`,
          'Remove the npipe mount.',
          [source, 'volumes'],
        )
      } else if (vol?.type === 'bind' && (why = escape(source)) !== null) {
        add(
          name,
          at('volumes'),
          `bind-mounts ${source}, ${why}`,
          `Mount a path inside ${root} instead (a relative path such as ../data).`,
          [lastSegment(source), 'volumes'],
        )
      } else {
        settings(name, 'volumes', mountProblems(vol))
      }
    }
    for (const entry of [svc.tmpfs ?? []].flat()) settings(name, 'tmpfs', tmpfsProblems(entry))
    for (const port of list(svc.ports)) {
      if (port?.host_ip !== LOOPBACK_BIND) {
        const published = port?.published ? String(port.published) : String(port?.target ?? '')
        add(
          name,
          at('ports'),
          `publishes port ${published || '?'} on ${port?.host_ip || 'every interface'}`,
          `Bind it to loopback: "${LOOPBACK_BIND}:${published || port?.target}:${port?.target}".`,
          [published, 'ports'],
        )
      }
    }
    for (const { key, dns } of labDnsNames(name, svc)) {
      if (isPublicDnsShape(dns)) {
        add(
          name,
          key === null ? `services.${name}` : at(key),
          `gives a container the name ${dns} on the lab network, a public DNS name: Kovo's server joins that network ` +
            'and would resolve it to this container too',
          `Use a name without a dot (such as \`emulate\`) or one ending in ${LAB_ONLY_DNS_SUFFIXES.join(', ')}, and ` +
            "point the app at it through the app's own settings.",
          [dns],
        )
      }
    }
    for (const [net, joined] of Object.entries(svc.networks ?? {})) {
      for (const { path, key, value } of refusedNetworkSettings(joined, LAB_ENDPOINT_SETTINGS)) {
        add(
          name,
          at(`networks.${net}.${path}`),
          `sets \`${key}${shownSetting(value)}\` on network ${net}, ${KOVO_SETS_NETWORKS}`,
          `Remove \`${key}\` (allowed here: ${[...LAB_ENDPOINT_SETTINGS.keys()].join(', ')}).`,
          [key, 'networks'],
        )
      }
    }
    const build = svc.build
    if (build && typeof build === 'object') {
      for (const key of Object.keys(build).sort()) {
        if (SAFE_BUILD_KEYS.has(key) || isUnset(build[key])) continue
        add(
          name,
          at(`build.${key}`),
          `sets build.${key}, which can reach the host during the build`,
          `Remove \`${key}\` from \`build\` (allowed: ${[...SAFE_BUILD_KEYS].join(', ')}).`,
          [key, 'build'],
        )
      }
      if ((why = contextProblem(build.context, escape)) !== null) {
        add(
          name,
          at('build.context'),
          `builds from ${build.context}, ${why}`,
          `Use a build context inside ${root}.`,
          ['context', 'build'],
        )
      }
      const dockerfile = typeof build.dockerfile === 'string' ? build.dockerfile : ''
      const dockerfilePath = isLocalPath(dockerfile)
        ? dockerfile
        : dockerfile !== '' && isLocalPath(build.context)
          ? pathApi(build.context).join(build.context, dockerfile)
          : null
      why = dockerfile.includes('://') ? 'which is an address and not a path' : null
      if (why !== null || (dockerfilePath !== null && (why = escape(dockerfilePath)) !== null)) {
        add(
          name,
          at('build.dockerfile'),
          `builds with Dockerfile ${dockerfilePath ?? dockerfile}, ${why}`,
          `Use a Dockerfile inside ${root}, relative to the build context.`,
          ['dockerfile', 'build'],
        )
      }
      for (const [ctxName, ctxPath] of Object.entries(build.additional_contexts ?? {})) {
        if ((why = contextProblem(ctxPath, escape)) !== null) {
          add(
            name,
            at(`build.additional_contexts.${ctxName}`),
            `reads build context ${ctxPath}, ${why}`,
            `Use a context inside ${root}.`,
            [ctxName, 'additional_contexts'],
          )
        }
      }
    }
    for (const entry of list(svc.env_file)) {
      const file = typeof entry === 'string' ? entry : entry?.path
      if (typeof file === 'string' && (why = escape(file)) !== null) {
        add(
          name,
          at('env_file'),
          `reads env file ${file}, ${why}`,
          `Use an env file inside ${root}.`,
          [lastSegment(file), 'env_file'],
        )
      }
    }
    for (const hook of LIFECYCLE_HOOKS)
      for (const { path, problem, fix, tokens } of lifecycleHookProblems(hook, svc[hook]))
        add(name, at(path), problem, fix, tokens)
    for (const path of refusedDeployPaths(svc.deploy)) {
      add(
        name,
        at(path),
        `sets ${path}, which is not a plain resource limit`,
        `Remove it (allowed: ${[...SAFE_DEPLOY_PATHS].join(', ')}).`,
        [path.split('.').at(-1), 'deploy'],
      )
    }
    for (const key of unknownKeys(svc, SAFE_SERVICE_KEYS)) {
      if (CHECKED_SERVICE_KEYS.has(key) || isExtensionKey(key)) continue
      add(
        name,
        at(key),
        `sets \`${key}\`, a service setting Kovo does not know to be safe in a lab`,
        `Remove \`${key}\` (allowed: ${[...SAFE_SERVICE_KEYS].join(', ')}).`,
        [key],
      )
    }
  }
  for (const key of unknownKeys(model, SAFE_TOP_LEVEL_KEYS)) {
    if (isExtensionKey(key)) continue
    add(
      null,
      key,
      `sets top-level \`${key}\`, which Kovo does not know to be safe in a lab`,
      `Remove \`${key}\` (allowed: ${[...SAFE_TOP_LEVEL_KEYS].join(', ')}).`,
      [key],
    )
  }
  for (const [key, vol] of Object.entries(model?.volumes ?? {})) {
    if (
      vol?.external === true ||
      (typeof vol?.name === 'string' && !vol.name.startsWith(`${project}_`))
    ) {
      add(
        null,
        `volumes.${key}`,
        `uses volume ${vol?.name ?? key} owned outside this lab`,
        'Remove `external` / `name` so the volume belongs to the lab project.',
        [key],
      )
    }
    settings(null, `volumes.${key}`, volumeProblems(vol, escape), [key])
  }
  for (const [key, net] of Object.entries(model?.networks ?? {})) {
    if (
      net?.external === true ||
      (typeof net?.name === 'string' && !net.name.startsWith(`${project}_`))
    ) {
      add(
        null,
        `networks.${key}`,
        `joins network ${net?.name ?? key} owned outside this lab`,
        'Remove `external` / `name` so the network belongs to the lab project.',
        [key],
      )
    }
    for (const { path, key: setting, value } of refusedNetworkSettings(net, LAB_NETWORK_SETTINGS)) {
      add(
        null,
        `networks.${key}.${path}`,
        `sets \`${setting}${shownSetting(value)}\`, ${KOVO_SETS_NETWORKS}`,
        `Remove \`${setting}\`; a plain \`${key}:\` under \`networks\` is enough.`,
        [setting, key],
      )
    }
  }
  for (const section of ['secrets', 'configs']) {
    for (const [key, item] of Object.entries(model?.[section] ?? {})) {
      settings(null, `${section}.${key}`, fileEntryProblems(item), [key])
      if (typeof item?.file === 'string' && (why = escape(item.file)) !== null) {
        add(
          null,
          `${section}.${key}`,
          `reads ${item.file}, ${why}`,
          `Use a file inside ${root}.`,
          [key],
        )
      }
    }
  }
  return out
}

/**
 * Every name the lab network's DNS can answer for a service: its compose name (`key` null), `container_name`,
 * `hostname` (with `domainname` when set) and each network alias.
 * @param {string} name @param {any} svc @returns {{ key: string | null, dns: string }[]}
 */
export function labDnsNames(name, svc) {
  const out = [{ key: null, dns: name }]
  const text = v => typeof v === 'string' && v !== ''
  if (text(svc.container_name)) out.push({ key: 'container_name', dns: svc.container_name })
  if (text(svc.hostname)) out.push({ key: 'hostname', dns: svc.hostname })
  if (text(svc.domainname))
    out.push({ key: 'domainname', dns: text(svc.hostname) ? `${svc.hostname}.${svc.domainname}` : svc.domainname })
  const nets = svc.networks && typeof svc.networks === 'object' ? svc.networks : {}
  for (const [net, cfg] of Object.entries(nets))
    for (const alias of list(cfg?.aliases)) if (text(alias)) out.push({ key: `networks.${net}.aliases`, dns: alias })
  return out
}

const isLocalPath = p => typeof p === 'string' && (p.startsWith('/') || /^[A-Za-z]:[\\/]/.test(p))
/** How a build folder that is no path starts: an image, another service of the lab, or a public address. */
const REMOTE_CONTEXTS = ['docker-image://', 'service:', 'https://', 'http://', 'git://', 'ssh://', 'git@', 'github.com/']
/**
 * Why a build may not read `context`, or null when it may. Compose makes local build folders absolute.
 * @param {unknown} context @param {(path: string) => string | null} escape
 */
function contextProblem(context, escape) {
  if (typeof context !== 'string' || context === '') return null
  if (isLocalPath(context)) return escape(context)
  return REMOTE_CONTEXTS.some(start => context.startsWith(start)) ? null : 'a kind of build folder Kovo does not know to be safe'
}
const lastSegment = p => String(p).split(/[\\/]/).filter(Boolean).pop() ?? String(p)

/**
 * `(service, port)` pairs a service publishes or exposes, deduplicated, services by name.
 * @param {any} model @returns {LabEntryCandidate[]}
 */
export function labEntryCandidates(model) {
  /** @type {LabEntryCandidate[]} */
  const out = []
  const services = model?.services ?? {}
  for (const name of Object.keys(services).sort()) {
    const ports = new Set()
    for (const port of list(services[name]?.ports)) {
      const target = Number(port?.target)
      if (Number.isInteger(target) && target > 0) ports.add(target)
    }
    for (const exposed of list(services[name]?.expose)) {
      const target = Number(String(exposed).split('/')[0])
      if (Number.isInteger(target) && target > 0) ports.add(target)
    }
    for (const port of [...ports].sort((a, b) => a - b)) out.push({ service: name, port })
  }
  return out
}

/**
 * Which service + port Kovo tests. Explicit `--service` / `--port` win; otherwise the single published or exposed
 * port; several matching ports are probed once the lab runs. No matching port is a question for the agent.
 * @param {any} model @param {{ service: string | null, port: number | null }} wanted
 * @returns {LabEntryChoice}
 */
export function chooseLabEntry(model, wanted) {
  const all = labEntryCandidates(model)
  const services = Object.keys(model?.services ?? {})
  if (wanted.service !== null && !services.includes(wanted.service)) {
    return {
      kind: 'ambiguous',
      reason: `The lab has no service named ${wanted.service} (services: ${services.join(', ') || 'none'}).`,
      candidates: all,
    }
  }
  if (wanted.service !== null && wanted.port !== null)
    return { kind: 'entry', service: wanted.service, port: wanted.port }
  const matching = all.filter(
    c =>
      (wanted.service === null || c.service === wanted.service) &&
      (wanted.port === null || c.port === wanted.port),
  )
  if (matching.length === 1) return { kind: 'entry', ...matching[0] }
  if (matching.length > 1) return { kind: 'probe', candidates: matching }
  const scope =
    wanted.service !== null
      ? `Service ${wanted.service}`
      : wanted.port !== null
        ? `Port ${wanted.port}`
        : 'The lab'
  const reason = `${scope} publishes or exposes no matching HTTP port. Say which service and port Kovo should test.`
  return { kind: 'ambiguous', reason, candidates: all }
}
