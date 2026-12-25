/**
 * Lab Docker verbs vs the compose `docker-proxy` allowlist (SL2-07 F3).
 *
 * The allowlist is read statically from `docker-compose.yml` (no Docker needed). The local lab needs
 * Docker API sections the README topology denies, so:
 *   1. `assertLabRunnerAllowed` (container-launching lab paths) must fail fast with
 *      `LAB_REQUIRES_HOST_DOCKER` for the compose `DOCKER_HOST` (any non-`unix:///` endpoint), even with `KOVO_ALLOW_LOCAL_LAB=1`,
 *      while `assertLocalLabAllowed` (local-lab origin scans, no lab containers) stays allowed there;
 *   2. lab recovery must surface proxy HTTP 403 denials distinctly instead of reporting "0 removed".
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildLabNetworkCreateArgs } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import {
  LabRequiresHostDockerError,
  assertLabRunnerAllowed,
  assertLocalLabAllowed,
} from '../src/server/runtime/lab/lab-runner-base.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { isDockerProxyDeniedError } from '../src/server/runtime/sandbox/container-supervisor-proxy-denial.ts'

/** Minimal static reader for `services.<name>.environment` scalar maps in the repo compose file. */
function composeServiceEnv(service: string): Record<string, string> {
  const lines = readFileSync(join(import.meta.dirname, '..', 'docker-compose.yml'), 'utf8').split(
    '\n',
  )
  const start = lines.findIndex(line => line === `  ${service}:`)
  assert.ok(start >= 0, `docker-compose.yml declares service ${service}`)
  const env: Record<string, string> = {}
  let inEnv = false
  for (const line of lines.slice(start + 1)) {
    if (/^ {2}\S/.test(line) || /^\S/.test(line)) break
    if (/^ {4}\S/.test(line)) {
      inEnv = line.trim() === 'environment:'
      continue
    }
    if (!inEnv) continue
    const m = line.match(/^ {6}([A-Z0-9_]+):\s*"?([^"#]*?)"?\s*(?:#.*)?$/)
    if (m) env[m[1]] = m[2]
  }
  return env
}

/** Docker API sections (docker-socket-proxy env names) the local lab drives, keyed by CLI verb. */
const LAB_VERB_SECTIONS: ReadonlyArray<{ verb: string; section: string }> = [
  { verb: buildLabNetworkCreateArgs('run-x', 'kovo-lab-net-x')[0], section: 'NETWORKS' },
  { verb: 'volume', section: 'VOLUMES' },
  { verb: 'exec', section: 'EXEC' },
  { verb: 'build', section: 'BUILD' },
]

function withEnv<T>(patch: Record<string, string | undefined>, fn: () => T): T {
  const prev = Object.fromEntries(Object.keys(patch).map(k => [k, process.env[k]]))
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  try {
    return fn()
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

describe('docker-proxy verb allowlist vs local lab', () => {
  const proxyEnv = composeServiceEnv('docker-proxy')
  const kovoEnv = composeServiceEnv('kovo')

  test('compose proxy keeps worker verbs and denies the sections the lab needs', () => {
    for (const section of ['CONTAINERS', 'IMAGES', 'POST'])
      assert.equal(proxyEnv[section], '1', section)
    const denied = LAB_VERB_SECTIONS.filter(v => proxyEnv[v.section] !== '1')
    assert.ok(
      denied.length > 0,
      'if the proxy ever allows every lab verb, revisit LAB_REQUIRES_HOST_DOCKER',
    )
    assert.deepEqual(denied.map(v => v.verb).sort(), ['build', 'exec', 'network', 'volume'])
  })

  test('lab fails fast with LAB_REQUIRES_HOST_DOCKER on the compose DOCKER_HOST, even when opted in', () => {
    withEnv({ DOCKER_HOST: kovoEnv.DOCKER_HOST, KOVO_ALLOW_LOCAL_LAB: '1' }, () => {
      assert.throws(
        () => assertLabRunnerAllowed('local-lab'),
        (err: unknown) =>
          err instanceof LabRequiresHostDockerError && err.code === 'LAB_REQUIRES_HOST_DOCKER',
      )
    })
    // Refused before the opt-in: the operator learns the topology is wrong, not just the missing flag.
    withEnv({ DOCKER_HOST: kovoEnv.DOCKER_HOST, KOVO_ALLOW_LOCAL_LAB: undefined }, () => {
      assert.throws(
        () => assertLabRunnerAllowed('local-lab'),
        (err: unknown) => err instanceof LabRequiresHostDockerError,
      )
    })
    // Only the host daemon socket is allowed: every TCP endpoint is refused, whatever its host name.
    for (const host of [undefined, 'unix:///var/run/docker.sock']) {
      withEnv({ DOCKER_HOST: host, KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
        assert.doesNotThrow(() => assertLabRunnerAllowed('local-lab')),
      )
    }
    for (const host of ['tcp://127.0.0.1:2375', 'tcp://docker-proxy.example:2375']) {
      withEnv({ DOCKER_HOST: host, KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
        assert.throws(() => assertLabRunnerAllowed('local-lab'), LabRequiresHostDockerError),
      )
    }
    // Non-lab projects keep their own error.
    withEnv({ DOCKER_HOST: kovoEnv.DOCKER_HOST, KOVO_ALLOW_LOCAL_LAB: '1' }, () => {
      for (const gate of [assertLabRunnerAllowed, assertLocalLabAllowed]) {
        assert.throws(
          () => gate('public'),
          (err: unknown) => !(err instanceof LabRequiresHostDockerError),
        )
      }
    })
  })

  test('local-lab origin scans (no lab containers) stay allowed on the compose DOCKER_HOST', () => {
    // `kovo scan --local-lab --origin ...` inside the compose kovo container never boots a lab stack.
    withEnv({ DOCKER_HOST: kovoEnv.DOCKER_HOST, KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
      assert.doesNotThrow(() => assertLocalLabAllowed('local-lab')),
    )
    withEnv({ DOCKER_HOST: kovoEnv.DOCKER_HOST, KOVO_ALLOW_LOCAL_LAB: undefined }, () =>
      assert.throws(() => assertLocalLabAllowed('local-lab'), /KOVO_ALLOW_LOCAL_LAB=1/),
    )
  })

  test('recovery surfaces proxy 403 denials distinctly instead of "0 removed"', async t => {
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-proxy-allowlist-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const forbidden = (args: string[]) =>
      new Error(
        `Docker command failed (${args.slice(0, 3).join(' ')}): ` +
          'Error response from daemon: <html><body><h1>403 Forbidden</h1></body></html>',
      )
    const warnings: string[] = []
    const origWarn = console.warn
    console.warn = (...parts: unknown[]) => {
      warnings.push(parts.join(' '))
    }
    t.after(() => {
      console.warn = origWarn
    })

    const proxied = new ContainerSupervisor({
      stateDir,
      env: {},
      ownerPid: 4242,
      docker: async args => {
        if (args[0] === 'ps') return ''
        if (args[0] === 'network' && args[1] === 'ls') return 'kovo-lab-net-a\n'
        if (args[0] === 'network' || args[0] === 'volume') throw forbidden(args)
        return ''
      },
    })
    const denied = await proxied.recover('run-proxy-a')
    assert.equal(denied.networksRemoved, 0)
    // The pre-`rm` endpoint detach reads the network first: that refusal is reported too.
    assert.deepEqual(denied.proxyDenied, ['network inspect', 'network rm', 'volume ls'])
    assert.ok(
      warnings.some(w => w.includes('docker-proxy denied network inspect, network rm, volume ls')),
    )

    // A host daemon that simply has nothing to reap reports no denial.
    const host = new ContainerSupervisor({
      stateDir,
      env: {},
      ownerPid: 4242,
      docker: async () => '',
    })
    const clean = await host.recover('run-proxy-b')
    assert.equal(clean.proxyDenied, undefined)

    assert.equal(isDockerProxyDeniedError(forbidden(['network', 'rm'])), true)
    assert.equal(
      isDockerProxyDeniedError(new Error('Error: No such network: kovo-lab-net-a')),
      false,
    )
  })
})
