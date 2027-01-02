/**
 * `kovo.repoExec` locked policy (`REPOEXEC-NETWORK-POLICY: a+`): hardened `docker run` argument builders, the
 * public-registry egress allowlist, the lockfile-only Phase-1 staging set, and lockfile-hash cache keying.
 *
 * Pure host primitives: no Docker or network I/O happens here (see `repo-exec.ts`, which hosts the shared
 * `runtime/sandbox/public-egress-proxy.ts` for Phase 1).
 * Every mount goes through `resolveDoodMountArg`, so a DooD (Compose) server emits volume-subpath / host-translated
 * sources instead of container-local paths the sibling daemon cannot bind (`exit 125`).
 * App source and secrets never reach Phase 1: staging copies ONLY the selected toolchain's manifest + lockfile
 * through the no-follow, H-39-filtered reader shared with the patch workflow.
 */
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, writeFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { isSecretWorkspacePath } from '../core/fs/secret-workspace-path.ts'
import { REPO_EXEC_BUDGETS } from '../core/budgets/run-safety-budgets-repo-exec.ts'
import { assertNever } from '../run-status.ts'
import { resolveDoodMountArg } from '../runtime/sandbox/worker-backend.ts'
import { readRegularFileNoFollow } from './patch-workflow-git.ts'

/** Non-root uid:gid every repo-exec container runs as. */
const REPO_EXEC_CONTAINER_USER = '10001:10001'
const CONTAINER_WORKDIR = '/work'

/**
 * A lockfile-driven dependency installer (wire codec for the package manager CLI, not a content heuristic).
 * `stageFiles` is the COMPLETE set of repo-root files Phase 1 may see; `depsDir` is what Phase 1 produces and Phase 2
 * mounts back offline; `rebuild` re-runs native builds offline in Phase 2 (install scripts are skipped in Phase 1).
 */
export interface RepoExecToolchain {
  readonly id: string
  readonly lockfile: string
  readonly stageFiles: readonly string[]
  readonly depsDir: string
  readonly install: readonly string[]
  readonly rebuild: readonly string[] | null
  /** Public registry hosts the installer's default config resolves packages from (allowlisted for Phase 1). */
  readonly registryHosts: readonly string[]
}

/** Every supported lockfile-driven installer, in selection-priority order (lockfile wire codecs). */
export const REPO_EXEC_TOOLCHAINS: readonly RepoExecToolchain[] = Object.freeze([
  {
    id: 'npm',
    lockfile: 'package-lock.json',
    stageFiles: ['package.json', 'package-lock.json'],
    depsDir: 'node_modules',
    install: ['npm', 'ci', '--ignore-scripts', '--no-audit', '--no-fund'],
    rebuild: ['npm', 'rebuild'],
    registryHosts: ['registry.npmjs.org'],
  },
  {
    id: 'pnpm',
    lockfile: 'pnpm-lock.yaml',
    stageFiles: ['package.json', 'pnpm-lock.yaml'],
    depsDir: 'node_modules',
    install: ['pnpm', 'install', '--frozen-lockfile', '--ignore-scripts'],
    rebuild: ['pnpm', 'rebuild'],
    registryHosts: ['registry.npmjs.org'],
  },
  {
    id: 'yarn',
    lockfile: 'yarn.lock',
    stageFiles: ['package.json', 'yarn.lock'],
    depsDir: 'node_modules',
    install: ['yarn', 'install', '--frozen-lockfile', '--ignore-scripts', '--non-interactive'],
    rebuild: ['npm', 'rebuild'],
    // Yarn classic's default registry (`yarn.lock` `resolved` URLs point here, not at registry.npmjs.org).
    registryHosts: ['registry.yarnpkg.com'],
  },
  {
    id: 'uv',
    lockfile: 'uv.lock',
    stageFiles: ['pyproject.toml', 'uv.lock'],
    depsDir: '.venv',
    install: ['uv', 'sync', '--frozen', '--no-install-project'],
    rebuild: null,
    registryHosts: ['pypi.org', 'files.pythonhosted.org'],
  },
])

/**
 * Public package registries + official engine CDNs Phase 1 may reach (CONNECT :443 only, public IPs only): every
 * toolchain's own default registry hosts, plus the public module proxies / engine CDNs that installers fetch from.
 */
const ENGINE_CDN_HOSTS: Readonly<Record<string, string>> = {
  'proxy.golang.org': 'Go module proxy',
  'crates.io': 'Cargo registry index',
  'rubygems.org': 'RubyGems registry',
  'repo1.maven.org': 'Maven Central',
  'binaries.prisma.sh': 'Prisma engine CDN',
}
export const REPO_EXEC_REGISTRY_HOSTS: readonly string[] = Object.freeze([
  ...new Set(
    REPO_EXEC_TOOLCHAINS.flatMap(t => t.registryHosts).concat(Object.keys(ENGINE_CDN_HOSTS)),
  ),
])

/** Vendored-dependency directory convention (Go modules, Composer) beside each toolchain's own `depsDir`. */
const VENDORED_DEPS_DIR = 'vendor'
/** Installed-dependency directories copied verbatim (symlinks intact) into every repo-exec scratch tree. */
export const REPO_EXEC_PREINSTALLED_DEP_DIRS: readonly string[] = Object.freeze([
  ...new Set(REPO_EXEC_TOOLCHAINS.map(t => t.depsDir).concat(VENDORED_DEPS_DIR)),
])

/** Repo-root installed-dependency directories present as real (non-symlink) directories. */
export function presentDepDirs(repoDir: string): string[] {
  return REPO_EXEC_PREINSTALLED_DEP_DIRS.filter(name => {
    const full = join(repoDir, name)
    return existsSync(full) && lstatSync(full).isDirectory()
  })
}

/**
 * Tier-1 (offline, pre-installed) eligibility: when a lockfile selects a toolchain, ONLY that toolchain's own
 * `depsDir` counts (an unrelated `vendor/` never stands in for a missing `node_modules`); with no supported lockfile,
 * any present installed-dependency directory does (e.g. a vendored Go / Ruby tree).
 */
export function detectPreinstalledDeps(
  repoDir: string,
  toolchain: RepoExecToolchain | null = selectRepoExecToolchain(repoDir),
): string[] {
  const present = presentDepDirs(repoDir)
  return toolchain ? present.filter(dir => dir === toolchain.depsDir) : present
}

/** First toolchain whose lockfile sits at the repo root as a regular file, else `null`. */
export function selectRepoExecToolchain(repoDir: string): RepoExecToolchain | null {
  for (const toolchain of REPO_EXEC_TOOLCHAINS) {
    const full = join(repoDir, toolchain.lockfile)
    if (existsSync(full) && lstatSync(full).isFile()) return toolchain
  }
  return null
}

export interface StagedLockfile {
  readonly path: string
  readonly content: string
}

/**
 * Copy ONLY the toolchain's manifest/lockfile set from `repoDir` into the (empty) `stagingDir`. Missing optional
 * manifests are skipped; a missing lockfile, a symlinked/non-regular file, or an H-39 sensitive path fails closed.
 */
export function stageLockfilesOnly(
  repoDir: string,
  toolchain: RepoExecToolchain,
  stagingDir: string,
): StagedLockfile[] {
  const staged: StagedLockfile[] = []
  for (const rel of toolchain.stageFiles) {
    if (rel.includes('/') || isSecretWorkspacePath(rel)) {
      throw new Error(`repoExec Phase 1 refused to stage non-root or sensitive path "${rel}".`)
    }
    const read = readRegularFileNoFollow(join(repoDir, rel))
    if (!read.ok) {
      switch (read.error) {
        case 'absent':
          if (rel === toolchain.lockfile)
            throw new Error(`repoExec Phase 1 lockfile "${rel}" is missing.`)
          continue
        case 'not_regular':
          throw new Error(`repoExec Phase 1 refused non-regular file "${rel}".`)
        case 'unreadable':
          throw new Error(`repoExec Phase 1 could not read "${rel}".`)
        default:
          return assertNever(read.error, 'Unhandled RepoReadFailure in repoExec Phase 1')
      }
    }
    writeFileSync(join(stagingDir, rel), read.value, { mode: 0o644 })
    staged.push({ path: rel, content: read.value })
  }
  return staged
}

/** Cache key over toolchain + image + the exact staged manifest/lockfile bytes (order-independent). */
export function lockfileCacheKey(
  toolchain: RepoExecToolchain,
  image: string,
  files: readonly StagedLockfile[],
): string {
  const hash = createHash('sha256')
  hash.update(`repo-exec-v1\0${toolchain.id}\0${image}\0`)
  for (const file of [...files].sort((a, b) => a.path.localeCompare(b.path))) {
    hash.update(`${file.path}\0${Buffer.byteLength(file.content)}\0`)
    hash.update(file.content)
  }
  return hash.digest('hex')
}

function assertMountSource(path: string): void {
  if (!isAbsolute(path) || path.includes(',') || path.includes('\0')) {
    throw new Error('repoExec mount source must be a clean absolute path.')
  }
}

function hardenedRunPrefix(image: string, network: string, name: string): string[] {
  if (!image || image.startsWith('-') || /\s/.test(image)) {
    throw new Error(`repoExec refused unsafe image reference "${image}".`)
  }
  if (!/^kovo-repo-exec-[a-z0-9-]+$/.test(name))
    throw new Error(`repoExec refused container name "${name}".`)
  const memory = String(REPO_EXEC_BUDGETS.memoryBytes)
  return [
    'run',
    '--rm',
    '--pull=never',
    '--name',
    name,
    '--network',
    network,
    '--user',
    REPO_EXEC_CONTAINER_USER,
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--read-only',
    '--tmpfs',
    `/tmp:rw,nosuid,nodev,size=${REPO_EXEC_BUDGETS.tmpfsBytes}`,
    '--memory',
    memory,
    '--memory-swap',
    memory,
    '--pids-limit',
    String(REPO_EXEC_BUDGETS.pidsLimit),
    '--env',
    'HOME=/tmp',
    '--label',
    'kovo.repo-exec=1',
  ]
}

/**
 * Files the container creates stay host-removable (the uid differs from the host user): every container shell starts
 * with `umask 0000`. The scratch it writes into is a throwaway copy, so permissive modes never reach the checkout.
 */
const UMASK_PREFIX = 'umask 0000'

/** Tier 1 / Phase 2: `--network none`, no secrets, writable COW scratch copy mounted at `/work`. */
export function buildOfflineRunArgs(input: {
  image: string
  scratchDir: string
  command: string
  name: string
  env: NodeJS.ProcessEnv
}): string[] {
  assertMountSource(input.scratchDir)
  return [
    ...hardenedRunPrefix(input.image, 'none', input.name),
    '--mount',
    resolveDoodMountArg(input.scratchDir, CONTAINER_WORKDIR, { env: input.env }),
    '--workdir',
    CONTAINER_WORKDIR,
    '--entrypoint',
    'sh',
    '--',
    input.image,
    '-c',
    `${UMASK_PREFIX}\n${input.command}`,
  ]
}

/** Container path of the read-only egress socket dir; the host allowlist proxy listens on `proxy.sock` inside it. */
export const REPO_EXEC_EGRESS_SOCKET_NAME = 'proxy.sock'
const CONTAINER_EGRESS_DIR = '/kovo-egress'
const RELAY_PORT = 3128

/**
 * Policy-free in-container byte pipe: loopback TCP :3128 → the bind-mounted Unix socket of the host's shared
 * `PublicEgressProxy` (package managers only speak TCP proxies), then spawns the installer and exits with its code.
 * All allow/deny decisions (registry allowlist, ports, public-IP DNS pinning) stay on the host proxy.
 */
const EGRESS_RELAY_SCRIPT = [
  "const net=require('net'),cp=require('child_process');",
  'const srv=net.createServer(c=>{',
  `const u=net.connect(${JSON.stringify(`${CONTAINER_EGRESS_DIR}/${REPO_EXEC_EGRESS_SOCKET_NAME}`)});`,
  "c.pipe(u);u.pipe(c);c.on('error',()=>u.destroy());u.on('error',()=>c.destroy())});",
  `srv.listen(${RELAY_PORT},'127.0.0.1',()=>{const a=process.argv.slice(1);`,
  "const ch=cp.spawn(a[0],a.slice(1),{stdio:'inherit'});",
  "ch.on('error',e=>{console.error(e.message);process.exit(127)});",
  "ch.on('exit',code=>process.exit(code===null?1:code))});",
].join('')

/**
 * Phase 1: lockfile-only staging dir mounted at `/work` in a `--network none` container whose ONLY exit is the
 * host's shared public-registry allowlisting egress proxy reached through a read-only Unix-socket mount. Install scripts stay disabled;
 * no repo source, no credentials, no host env.
 */
export function buildDepInstallRunArgs(input: {
  image: string
  stagingDir: string
  egressSocketDir: string
  toolchain: RepoExecToolchain
  name: string
  env: NodeJS.ProcessEnv
}): string[] {
  assertMountSource(input.stagingDir)
  assertMountSource(input.egressSocketDir)
  const proxyOrigin = `http://127.0.0.1:${RELAY_PORT}`
  const proxyEnv = [
    'HTTPS_PROXY',
    'https_proxy',
    'HTTP_PROXY',
    'http_proxy',
    'npm_config_https_proxy',
    'npm_config_proxy',
  ].flatMap(name => ['--env', `${name}=${proxyOrigin}`])
  return [
    ...hardenedRunPrefix(input.image, 'none', input.name),
    ...proxyEnv,
    '--env',
    'npm_config_ignore_scripts=true',
    '--env',
    'npm_config_cache=/tmp/.npm',
    '--env',
    'UV_CACHE_DIR=/tmp/.uv',
    '--mount',
    resolveDoodMountArg(input.stagingDir, CONTAINER_WORKDIR, { env: input.env }),
    '--mount',
    resolveDoodMountArg(input.egressSocketDir, CONTAINER_EGRESS_DIR, {
      readonly: true,
      env: input.env,
    }),
    '--workdir',
    CONTAINER_WORKDIR,
    '--entrypoint',
    'sh',
    '--',
    input.image,
    '-c',
    `${UMASK_PREFIX} && exec node -e "$0" -- "$@"`,
    EGRESS_RELAY_SCRIPT,
    ...input.toolchain.install,
  ]
}

/** Phase 2 offline native rebuild command (install scripts were skipped in Phase 1), or `null` when none. */
export function phase2RebuildCommand(toolchain: RepoExecToolchain): string | null {
  return toolchain.rebuild ? toolchain.rebuild.join(' ') : null
}
