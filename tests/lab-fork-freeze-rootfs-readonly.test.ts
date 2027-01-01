/**
 * The freeze commits a root file system only when the container changed it. Podman lists `C /etc` for every container,
 * `--read-only` ones too, and a host-planted read sentinel shows up in `diff` with the directories above it: a commit for
 * those alone copies a whole image once per replica. A file the app itself wrote is still committed (CA-S1).
 *
 * The real freeze runs over a scripted engine: an app and one sibling, each with the same `diff`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { dropOpaqueS0, freezeStackS0 } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import type { FreezeIo } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { SCRIPTED_HOST, freezableEngine } from './helpers/whole-inspect.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const [WEB, CACHE] = ['a'.repeat(64), 'b'.repeat(64)]

function tempRoot(t: TestContext): string {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, 'freeze-rootfs-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Freeze an app and its sibling, both of whose `diff` is `lines`; answers the containers the freeze committed. */
async function committedBy(
  t: TestContext,
  on: { readonly readonlyRootfs: boolean; readonly lines: readonly string[] },
): Promise<string[]> {
  const docOf = (Id: string, name: string) => ({
    ...{ Id, Name: `/${name}`, Image: `sha256:${Id}`, Mounts: [] },
    Config: { Image: `${name}:1`, Hostname: name, Labels: {}, Env: [], Cmd: [] },
    HostConfig: { NetworkMode: 'app', ReadonlyRootfs: on.readonlyRootfs },
    NetworkSettings: { Networks: { app: { NetworkID: 'net-app', Aliases: [name] } } },
  })
  const docs = new Map([
    [WEB, docOf(WEB, 'web')],
    [CACHE, docOf(CACHE, 'cache')],
  ])
  const committed: string[] = []
  const docker = freezableEngine(async argv => {
    const [verb] = argv
    if (verb === 'ps') return `${[...docs.keys()].join('\n')}\n`
    if (verb === 'diff') return on.lines.map(line => `${line}\n`).join('')
    if (verb === 'commit') {
      committed.push(...argv.filter(arg => docs.has(arg)))
      return `sha256:${'c'.repeat(64)}\n`
    }
    const found = argv.flatMap(arg => docs.get(arg) ?? [])
    if (verb !== 'inspect' || found.length === 0) return ''
    return argv.includes('--format') ? JSON.stringify(found[0]) : JSON.stringify(found)
  })
  const exec: FreezeIo['exec'] = {
    run: (argv, signal) => docker([...argv], signal),
    ...{ listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir: tempRoot(t), env: {} })
  const io: FreezeIo = { docker, exec, supervisor }
  const runId = `run-freeze-rootfs-${randomBytes(4).toString('hex')}`
  const attested = {
    ...{ runId, primary: { id: WEB, name: 'web' }, hostOwnedMounts: [], signal: t.signal },
    ...{ serverIds: new Set<string>(), externalBridgePeerIds: new Set<string>() },
    mountCache: new LabForkMountCache(),
  }
  const closure = await closeStack(exec, attested)
  assert.ok(closure.kind !== 'unsettled', JSON.stringify(closure))
  const outcome = await freezeStackS0(io, {
    ...{ ...attested, stack: closure.stack, host: SCRIPTED_HOST, helperImage: 'helper:1' },
    app: { primaryUser: { kind: 'non_root', user: '1000:1000' }, mounts: [] },
    databases: [],
  })
  assert.ok(outcome.kind === 'frozen', JSON.stringify(outcome))
  const { s0 } = outcome
  const [sibling] = s0.siblings
  assert.ok(sibling !== undefined && s0.siblings.length === 1)
  // What a fork launches from says the same as the engine's calls.
  assert.equal(s0.app.rootfs.kind === 'committed', committed.includes(WEB))
  assert.equal(sibling.image !== `sha256:${CACHE}`, committed.includes(CACHE))
  assert.equal(s0.held.images.length, committed.length)
  await dropOpaqueS0(io, runId, s0.held)
  return committed.sort()
}

/** A planted sentinel as a real `diff` lists it, at the path the host mints. */
function plantedSentinel(t: TestContext): string[] {
  const spec = mintLabFsSentinel({ baseDir: tempRoot(t) })
  t.after(() => removeLabFsSentinel(spec))
  const dir = spec.readPath.slice(0, spec.readPath.lastIndexOf('/'))
  return ['C /var', 'C /var/lib', `A ${dir}`, `A ${spec.readPath}`]
}

const ENGINE_ETC = ['C /etc', 'C /etc/hosts', 'C /etc/resolv.conf', 'C /etc/hostname']

test('a read-only rootfs is never committed', async t => {
  assert.deepEqual(await committedBy(t, { readonlyRootfs: true, lines: ['C /etc'] }), [])
})

test('a writable rootfs only the engine and the host touched is not committed', async t => {
  const sentinel = plantedSentinel(t)
  for (const lines of [['C /etc'], ENGINE_ETC, sentinel, [...ENGINE_ETC, ...sentinel]])
    assert.deepEqual(await committedBy(t, { readonlyRootfs: false, lines }), [], lines.join(', '))
})

test('a writable rootfs the container changed is committed, whatever else its diff lists', async t => {
  const noise = [...ENGINE_ETC, ...plantedSentinel(t)]
  const own = [
    ['C /app', 'C /app/config', 'A /app/config/installed.json'],
    ['C /etc/app-config.conf'],
    ['A /etc/hosts.allow'],
    ['D /etc/hostname'],
    ['A /var/lib/app/state.db'],
    ['A /var/lib/kovo-sentinel'],
  ]
  for (const lines of own)
    assert.deepEqual(
      await committedBy(t, { readonlyRootfs: false, lines: [...noise, ...lines] }),
      [WEB, CACHE],
      lines.join(', '),
    )
  // Without a sentinel below it, a changed `/var/lib` is the container's own.
  const bare = await committedBy(t, { readonlyRootfs: false, lines: ['C /var', 'C /var/lib'] })
  assert.deepEqual(bare, [WEB, CACHE])
})
