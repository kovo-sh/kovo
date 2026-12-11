/**
 * Docker-daemon cases split out of `tests/boundaries.test.ts` so the pure policy/lint cases there can
 * run in the fast merge-gate inventory. These cases drive a real `kovo-worker:local` container or a real
 * Playwright Chromium (the backend fast gate ships no browser).
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { test } from 'node:test'
import { promisify } from 'node:util'
import {
  cloneGithubRepos,
  listMountedRepos,
  projectReposDir,
  syncGithubRepos,
} from '../src/server/remediation/github-connector.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { withEnv } from './helpers/with-env.ts'

const exec = promisify(execFile)

async function httpFixture(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
  host = '127.0.0.1',
) {
  const server = createServer(handler)
  server.listen(0, host)
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Fixture has no address.')
  return {
    port: address.port,
    url: `http://${host}:${address.port}`,
    close() {
      server.closeAllConnections()
      return new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

const northstar = 'https://northstar.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

function makeGrant(overrides: Partial<Grant> = {}): Grant {
  return {
    origin: northstar,
    tier: 1,
    maxRpsPerOrigin: 20,
    canRead: origin => origin === northstar,
    audit: () => {},
    ...overrides,
  }
}

// ============================================================================
// 5. Persistent --network none Intent Container, Abort Kill & Orphan Cleanup
// ============================================================================

test(
  'enforces --network none intent container, NDJSON staging, instant abort kill, and orphan cleanup',
  { timeout: 30_000 },
  async t => {
    // Reject non-Unix DOCKER_HOST
    await withEnv({ DOCKER_HOST: 'tcp://docker.example:2376' }, () =>
      assert.rejects(
        new LinuxWorkerBackend().run(
          { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] },
          AbortSignal.timeout(5_000),
        ),
        /local Docker Unix socket/,
      ),
    )

    const wsDirA = mkdtempSync(join(tmpdir(), 'kovo-ws-a-'))
    const wsDirB = mkdtempSync(join(tmpdir(), 'kovo-ws-b-'))
    t.after(() => {
      rmSync(wsDirA, { recursive: true, force: true })
      rmSync(wsDirB, { recursive: true, force: true })
    })

    let backendA: LinuxWorkerBackend
    let session: Awaited<ReturnType<LinuxWorkerBackend['openSession']>>
    const assignmentId = randomUUID()
    const sessionAbort = new AbortController()
    {
      using _env = withEnv({ KOVO_WARM_WORKERS: '0' })
      backendA = new LinuxWorkerBackend({ workspace: { id: 'ws-a', directory: wsDirA } })
      session = await backendA.openSession(assignmentId, sessionAbort.signal)
    }
    t.after(() => session.close())

    // Verify container host config & zero network reachability to Docker bridge gateway
    const gateway = (
      await exec('docker', [
        'network',
        'inspect',
        'bridge',
        '--format',
        '{{(index .IPAM.Config 0).Gateway}}',
      ])
    ).stdout.trim()
    const hostFixture = await httpFixture((_req, res) => res.end('host-secret'), gateway)
    t.after(() => hostFixture.close())

    let containerId = ''
    for (let attempt = 0; attempt < 60 && !containerId; attempt += 1) {
      containerId = (
        await exec('docker', ['ps', '-q', '--filter', 'label=dev.kovo.assignment=' + assignmentId])
      ).stdout.trim()
      if (!containerId) await delay(50)
    }
    assert.ok(containerId, 'Persistent intent container must be running.')
    const hostConfig = JSON.parse(
      (await exec('docker', ['inspect', '--format', '{{json .HostConfig}}', containerId])).stdout,
    )
    assert.equal(hostConfig.NetworkMode, 'none')
    assert.equal(hostConfig.Privileged, false)
    assert.equal(hostConfig.ReadonlyRootfs, true)
    assert.ok(hostConfig.Memory >= 1 && hostConfig.Memory <= 1536 * 1024 * 1024)
    assert.ok(hostConfig.NanoCpus >= 1 && hostConfig.NanoCpus <= 2_000_000_000)
    assert.ok(hostConfig.PidsLimit >= 1 && hostConfig.PidsLimit <= 256)
    assert.match(hostConfig.Tmpfs['/tmp'], /size=128m/)
    assert.equal(hostConfig.Binds, null)

    const probe = [
      'if (process.getuid() !== 10001) process.exit(11)',
      "if (require('node:fs').existsSync('/var/run/docker.sock')) process.exit(12)",
      'if (process.env.OPENROUTER_API_KEY || process.env.KOVO_DATA_DIR) process.exit(13)',
      "fetch(process.argv[1], {signal: AbortSignal.timeout(700)}).then(() => process.exit(14), () => console.log('blocked'))",
    ].join('\n')
    const probeRes = await exec('docker', [
      'exec',
      containerId,
      'node',
      '-e',
      probe,
      hostFixture.url,
    ])
    assert.equal(probeRes.stdout.trim(), 'blocked')

    // NDJSON staging + just-bash exec + read-only /evidence
    const stagedPath = await session.stage(
      'bundle.js',
      [
        'fetch("/api/v2/admin/users");',
        'window.addEventListener("message", e => { document.body.innerHTML = e.data; });',
        'const k = "AKIAIOSFODNN7EXAMPLE";',
        '//# sourceMappingURL=bundle.js.map',
      ].join('\n'),
      AbortSignal.timeout(10_000),
    )
    assert.equal(stagedPath, '/evidence/bundle.js')

    const execRes = await session.exec(
      'rg -o "/api/v2/[a-z/]+" /evidence/bundle.js > /work/found.txt',
      ['found.txt'],
      AbortSignal.timeout(10_000),
    )
    assert.equal(execRes.exitCode, 0)
    assert.equal(execRes.outputs['found.txt'].trim(), '/api/v2/admin/users')

    // Read-only /evidence cannot be mutated
    await assert.rejects(
      session.exec("printf 'bad' > /evidence/bundle.js", [], AbortSignal.timeout(10_000)),
      /EROFS|read-only/i,
    )

    // Instant kill on sessionAbort
    sessionAbort.abort(new Error('scope revoked'))
    for (let i = 0; i < 40; i += 1) {
      const alive = (
        await exec('docker', ['ps', '-q', '--filter', 'id=' + containerId])
      ).stdout.trim()
      if (!alive) break
      await delay(100)
    }
    assert.equal(
      (await exec('docker', ['ps', '-q', '--filter', 'id=' + containerId])).stdout.trim(),
      '',
    )

    // Orphan cleanup removes abandoned container for ws-a while preserving ws-b's container
    const { createHash } = await import('node:crypto')
    const { realpathSync } = await import('node:fs')
    const ownerHash = (id: string, d: string) =>
      createHash('sha256').update(id).update('\0').update(realpathSync(d)).digest('hex')
    const orphanA = 'kovo-' + randomUUID()
    const foreignB = 'kovo-' + randomUUID()
    await exec('docker', [
      'container',
      'create',
      '--name',
      orphanA,
      '--network',
      'none',
      '--label',
      `dev.kovo.workspace=${ownerHash('ws-a', wsDirA)}`,
      'kovo-worker:local',
      '--session',
    ])
    await exec('docker', [
      'container',
      'create',
      '--name',
      foreignB,
      '--network',
      'none',
      '--label',
      `dev.kovo.workspace=${ownerHash('ws-b', wsDirB)}`,
      'kovo-worker:local',
      '--session',
    ])
    t.after(async () => {
      await exec('docker', ['container', 'rm', '--force', orphanA, foreignB]).catch(() => undefined)
    })
    await backendA.reclaimInactive()
    assert.equal(
      (await exec('docker', ['ps', '-a', '-q', '--filter', 'name=' + orphanA])).stdout.trim(),
      '',
    )
    assert.ok(
      (await exec('docker', ['ps', '-a', '-q', '--filter', 'name=' + foreignB])).stdout.trim(),
    )
  },
)

// ============================================================================
// 10. Read-Only Cloned GitHub Repos Mounted at /repos Inside Air-Gapped Worker
// ============================================================================

test(
  'clones full repos without .git/credentials, extracts deep lockfiles, and mounts /repos read-only without symlink escapes in Docker worker',
  { timeout: 45_000 },
  async t => {
    const workDir = mkdtempSync(join(tmpdir(), 'kovo-repos-test-'))
    t.after(() => rmSync(workDir, { recursive: true, force: true }))

    // 1. PAT 0600 permission check & invalid owner/repo validation
    const patPath = join(workDir, 'github.pat')
    const testPat = 'ghp_testSecretTokenValue1234567890'
    writeFileSync(patPath, testPat + '\n', { mode: 0o644 })
    chmodSync(patPath, 0o644)
    await assert.rejects(
      cloneGithubRepos(
        ['acme/demo-app'],
        join(workDir, 'data', 'repos', 'proj-1'),
        AbortSignal.timeout(10_000),
        { patPath },
      ),
      /0600 permissions/,
    )
    chmodSync(patPath, 0o600)

    await assert.rejects(
      cloneGithubRepos(
        ['../etc/passwd'],
        join(workDir, 'data', 'repos', 'proj-1'),
        AbortSignal.timeout(10_000),
        { patPath },
      ),
      /Invalid GitHub repository name/,
    )

    // 2. Verify HTTP clone authenticates via Authorization: Basic header (NEVER PAT in URL) and redacts PAT on failure
    let seenAuthHeader = ''
    let seenReqUrl = ''
    const authServer = await httpFixture((req, res) => {
      seenAuthHeader = String(req.headers.authorization ?? '')
      seenReqUrl = String(req.url ?? '')
      res.writeHead(403, { 'content-type': 'text/plain' }).end(`denied for ${testPat}`)
    })
    t.after(() => authServer.close())

    await assert.rejects(
      cloneGithubRepos(
        ['acme/private-repo'],
        join(workDir, 'data', 'repos', 'proj-auth'),
        AbortSignal.timeout(10_000),
        {
          patPath,
          gitBaseUrl: authServer.url,
        },
      ),
      err => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.ok(!msg.includes(testPat), 'Raw PAT must never appear in git error messages.')
        return /git (?:clone|-c) failed/.test(msg)
      },
    )
    const expectedBasic =
      'Basic ' + Buffer.from(`x-access-token:${testPat}`, 'utf8').toString('base64')
    assert.equal(seenAuthHeader, expectedBasic)
    assert.ok(!seenReqUrl.includes(testPat), 'PAT must never be embedded in remote URL.')

    // 3. Create a real local bare Git repo with >45 files and nested multi-ecosystem manifests/lockfiles
    const gitOriginParent = join(workDir, 'git-origin')
    const srcRepo = join(workDir, 'src-repo')
    const bareRepo = join(gitOriginParent, 'acme', 'demo-app.git')
    mkdirSync(srcRepo, { recursive: true })
    mkdirSync(join(gitOriginParent, 'acme'), { recursive: true })

    await exec('git', ['init', '-b', 'main', srcRepo])
    await exec('git', ['-C', srcRepo, 'config', 'user.email', 'test@kovo.local'])
    await exec('git', ['-C', srcRepo, 'config', 'user.name', 'Kovo Test'])

    // Create >45 filler files so we prove no 40-file cap applies to full clone / dependency walk
    mkdirSync(join(srcRepo, 'src', 'routes'), { recursive: true })
    for (let i = 0; i < 45; i += 1) {
      writeFileSync(
        join(srcRepo, 'src', 'routes', `route-${String(i).padStart(2, '0')}.ts`),
        `export const routeId = ${i}\n`,
      )
    }
    mkdirSync(join(srcRepo, 'apps', 'admin', 'api'), { recursive: true })
    writeFileSync(
      join(srcRepo, 'apps', 'admin', 'api', 'auth.ts'),
      'export function checkAdminHeader(req: Request) { return req.headers.get("x-internal-bypass") === "1" }\n',
    )
    writeFileSync(
      join(srcRepo, 'package.json'),
      JSON.stringify(
        { name: 'demo-app', dependencies: { next: '^14.2.0', express: '^4.19.0' } },
        null,
        2,
      ),
    )
    mkdirSync(join(srcRepo, 'packages', 'web'), { recursive: true })
    writeFileSync(
      join(srcRepo, 'packages', 'web', 'pnpm-lock.yaml'),
      "lockfileVersion: '9.0'\npackages:\n  'next@14.2.20':\n    resolution: {integrity: sha512-x}\n",
    )
    mkdirSync(join(srcRepo, 'services', 'yarn-svc'), { recursive: true })
    writeFileSync(
      join(srcRepo, 'services', 'yarn-svc', 'yarn.lock'),
      '"fastify@^4.28.0":\n  version "4.28.1"\n',
    )
    mkdirSync(join(srcRepo, 'services', 'py-svc'), { recursive: true })
    writeFileSync(
      join(srcRepo, 'services', 'py-svc', 'pyproject.toml'),
      '[project]\nname = "py-svc"\ndependencies = [\n  "fastapi>=0.115.0",\n  "django==5.1.2",\n]\n',
    )
    mkdirSync(join(srcRepo, 'services', 'poetry-svc'), { recursive: true })
    writeFileSync(
      join(srcRepo, 'services', 'poetry-svc', 'poetry.lock'),
      '[[package]]\nname = "requests"\nversion = "2.32.3"\n',
    )
    mkdirSync(join(srcRepo, 'services', 'go-svc'), { recursive: true })
    writeFileSync(
      join(srcRepo, 'services', 'go-svc', 'go.mod'),
      'module example.com/go-svc\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n',
    )

    await exec('git', ['-C', srcRepo, 'add', '.'])
    await exec('git', ['-C', srcRepo, 'commit', '-m', 'initial commit'])
    await exec('git', ['clone', '--bare', srcRepo, bareRepo])

    // 4. Full shallow read-only clone via syncGithubRepos(..., { cloneDir })
    const dataDir = join(workDir, 'workspace-data')
    const projectId = 'proj-greybox-1'
    const reposDir = projectReposDir(dataDir, projectId)
    const synced = await syncGithubRepos(['acme/demo-app'], AbortSignal.timeout(20_000), {
      patPath,
      cloneDir: reposDir,
      gitBaseUrl: `file://${gitOriginParent}`,
      allowLocalFileProtocol: true,
      stripGitMetadata: true,
    })

    assert.equal(synced.length, 1)
    const repo = synced[0]
    assert.equal(repo.fullName, 'acme/demo-app')
    assert.equal(repo.defaultBranch, 'main')
    assert.equal(repo.mountPath, '/repos/acme/demo-app')
    assert.ok(repo.treeCount >= 52, `Expected all >=52 files in full clone, got ${repo.treeCount}`)
    assert.equal(
      existsSync(join(reposDir, 'acme', 'demo-app', '.git')),
      false,
      '.git must be stripped after checkout.',
    )
    assert.deepEqual(listMountedRepos(reposDir), ['/repos/acme/demo-app'])

    // Verify ALL lockfiles/manifests across the full tree were parsed (no 40-file cap)
    const hasDep = (eco: string, pkg: string, ver: string) =>
      repo.dependencies.some(d => d.ecosystem === eco && d.package === pkg && d.version === ver)
    assert.equal(
      hasDep('npm', 'next', '14.2.20'),
      true,
      'Lockfile next@14.2.20 should override package.json range.',
    )
    assert.equal(hasDep('npm', 'fastify', '4.28.1'), true, 'yarn.lock fastify should be extracted.')
    assert.equal(
      repo.dependencies.some(d => d.package === 'fastapi'),
      false,
      'pyproject.toml fastapi>= range is not a pinned version (SCA parser semantics).',
    )
    assert.equal(
      hasDep('PyPI', 'django', '5.1.2'),
      true,
      'pyproject.toml django should be extracted.',
    )
    assert.equal(
      hasDep('PyPI', 'requests', '2.32.3'),
      true,
      'poetry.lock requests should be extracted.',
    )
    assert.equal(
      hasDep('Go', 'github.com/gin-gonic/gin', 'v1.10.0'),
      true,
      'go.mod gin should be extracted.',
    )

    // Verify compact inventory spec emitted instead of 512 KB routes blob
    const inventorySpec = repo.specs.find(s => s.name === 'acme/demo-app:inventory')
    assert.ok(inventorySpec, 'Expected compact inventory spec.')
    assert.match(inventorySpec.content, /\/repos\/acme\/demo-app/)
    assert.match(inventorySpec.content, /Branch: main/)
    assert.equal(
      repo.specs.some(s => s.name.endsWith(':routes-and-handlers')),
      false,
      'Clone mode must not cram routes into a text blob.',
    )

    // Plant an out-of-tree symlink on host to verify Docker OverlayFs allowSymlinks: false blocks reading it
    symlinkSync('/etc/passwd', join(reposDir, 'acme', 'demo-app', 'escape-link'))

    // 5. Mount /repos read-only inside real kovo-worker:local Docker container
    const backend = new LinuxWorkerBackend()

    // Reject invalid reposDir containing commas
    await assert.rejects(
      backend.openSession(randomUUID(), AbortSignal.timeout(5_000), {
        reposDir: join(workDir, 'bad,dir'),
      }),
      /Invalid repository mount path/,
    )

    const assignmentId = randomUUID()
    const session = await backend.openSession(assignmentId, AbortSignal.timeout(15_000), {
      reposDir,
    })
    t.after(() => session.close())

    // Inspect Docker container HostConfig to verify readonly bind mount + --network none
    let containerId = ''
    for (let attempt = 0; attempt < 60 && !containerId; attempt += 1) {
      containerId = (
        await exec('docker', ['ps', '-q', '--filter', 'label=dev.kovo.assignment=' + assignmentId])
      ).stdout.trim()
      if (!containerId) await delay(50)
    }
    assert.ok(containerId, 'Worker container with /repos mount must be running.')
    const inspectData = JSON.parse(
      (await exec('docker', ['inspect', '--format', '{{json .}}', containerId])).stdout,
    )
    assert.equal(inspectData.HostConfig.NetworkMode, 'none')
    assert.equal(inspectData.HostConfig.ReadonlyRootfs, true)
    const repoMount = (
      inspectData.Mounts as Array<{ Destination: string; RW: boolean; Type: string }>
    ).find(m => m.Destination === '/repos')
    assert.ok(repoMount, '/repos mount must exist in container.')
    assert.equal(repoMount.Type, 'bind')
    assert.equal(repoMount.RW, false, '/repos mount MUST be read-only.')

    // Explore full cloned tree using standard bash tools (find, grep, cat, jq)
    const findRes = await session.exec(
      'find /repos/acme/demo-app -type f | wc -l > /work/count.txt && grep -rn "x-internal-bypass" /repos/acme/demo-app > /work/hit.txt && jq -r .dependencies.express /repos/acme/demo-app/package.json > /work/express.txt',
      ['count.txt', 'hit.txt', 'express.txt'],
      AbortSignal.timeout(10_000),
    )
    assert.equal(findRes.exitCode, 0, `find/grep/jq failed: ${findRes.stderr}`)
    assert.ok(Number(findRes.outputs['count.txt'].trim()) >= 52)
    assert.match(findRes.outputs['hit.txt'], /apps\/admin\/api\/auth\.ts:1:.*x-internal-bypass/)
    assert.equal(findRes.outputs['express.txt'].trim(), '^4.19.0')

    // Verify cat works on nested source files
    const catRes = await session.exec(
      'cat /repos/acme/demo-app/apps/admin/api/auth.ts',
      [],
      AbortSignal.timeout(10_000),
    )
    assert.equal(catRes.exitCode, 0)
    assert.match(catRes.stdout, /checkAdminHeader/)

    // Verify writes to /repos are strictly rejected (read-only enforced)
    const touchRes = await session.exec('touch /repos/evil', [], AbortSignal.timeout(10_000))
    assert.notEqual(touchRes.exitCode, 0, 'touch /repos/evil must fail.')
    assert.match(touchRes.stderr, /EROFS|read-only/i)

    await assert.rejects(
      session.exec('echo x > /repos/acme/demo-app/evil.txt', [], AbortSignal.timeout(10_000)),
      /EROFS|read-only/i,
    )
    assert.equal(existsSync(join(reposDir, 'evil')), false)
    assert.equal(existsSync(join(reposDir, 'acme', 'demo-app', 'evil.txt')), false)

    // Verify out-of-tree symlink cannot be read (allowSymlinks: false)
    const symRes = await session.exec(
      'cat /repos/acme/demo-app/escape-link',
      [],
      AbortSignal.timeout(10_000),
    )
    assert.notEqual(symRes.exitCode, 0, 'Symlink pointing outside /repos must not be readable.')
    assert.ok(
      !symRes.stdout.includes('root:x:0:0'),
      'Host /etc/passwd must never be readable via symlink.',
    )

    // Verify one-shot backend.run also mounts /repos read-only
    const oneShot = await backend.run(
      {
        assignmentId: randomUUID(),
        files: [],
        command: 'grep -rn "checkAdminHeader" /repos/acme/demo-app > /work/out.txt',
        outputs: ['out.txt'],
      },
      AbortSignal.timeout(15_000),
      { reposDir },
    )
    assert.equal(oneShot.exitCode, 0)
    assert.match(oneShot.outputs['out.txt'], /apps\/admin\/api\/auth\.ts/)
  },
)

// ============================================================================
// 7. Brokered Playwright abort (real Chromium half of the retired-legacy-kinds case in boundaries.test.ts)
// ============================================================================

test('ScopedBrowser enforces 100%-brokered third-party abort', { timeout: 30_000 }, async t => {
  // Real Playwright Chromium + 100% RequestBroker routing + third-party trap server via ScopedBrowser
  let thirdPartyHits = 0
  const thirdPartyServer = await httpFixture((_req, res) => {
    thirdPartyHits += 1
    res
      .writeHead(200, { 'content-type': 'application/javascript' })
      .end('window.__thirdPartyRan = true;')
  })
  t.after(() => thirdPartyServer.close())

  const brokeredPaths: string[] = []
  const browserBroker = new RequestBroker({
    resolve: async () => [publicAddr],
    transport: async url => {
      brokeredPaths.push(url.pathname)
      if (url.pathname === '/api/profile') {
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: '{"user":"alice"}',
        }
      }
      return {
        status: 200,
        headers: { 'content-type': 'text/html; charset=utf-8' },
        body: `<!doctype html><html><head><title>PostMessage Sink</title></head><body>
          <script src="${thirdPartyServer.url}/tracker.js"></script>
          <a href="/account">Account</a>
          <script>
            localStorage.setItem('auth_token_key', ['secret', 'storage', 'value', '123'].join('-'));
            fetch('/api/profile');
            window.addEventListener('message', function(ev) {
              document.body.dataset.lastMsg = JSON.stringify(ev.data);
            });
          </script>
        </body></html>`,
      }
    },
  })
  const scopedBrowser = new ScopedBrowser(browserBroker)
  t.after(() => scopedBrowser.close())
  const visit = await scopedBrowser.visitPage(
    {
      origin: northstar,
      pathAndQuery: '/vulnerable',
      checkKind: 'postmessage',
    },
    makeGrant(),
    AbortSignal.timeout(25_000),
  )
  assert.equal(visit.postMessageListeners.canaryHandledWithoutOriginCheck, true)
  assert.equal(
    thirdPartyHits,
    0,
    'Unapproved third-party subresource MUST NEVER receive a direct socket connection!',
  )
  assert.ok(brokeredPaths.includes('/vulnerable'))
  assert.ok(brokeredPaths.includes('/api/profile'))
  // Storage value must NOT leak; only key name captured
  assert.ok(visit.localStorageKeys.includes('auth_token_key'))
  assert.ok(!JSON.stringify(visit).includes('secret-storage-value-123'))
  assert.ok(visit.blockedOrigins.some(o => o.startsWith('http://127.0.0.1:')))
})
