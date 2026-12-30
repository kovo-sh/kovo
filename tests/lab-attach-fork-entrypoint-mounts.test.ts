/**
 * An attach fork keeps its primary's cleared entrypoint and never loses one of its mounts: from the engine's own `inspect`
 * document, through the real `AttachLabForks`, to the fork's `docker run` argv or its refusal (scripted engine, no Docker).
 */
import assert from 'node:assert/strict'
import { describe, it, test } from 'node:test'
import type { TestContext } from 'node:test'
import { readAttachForkTemplate } from '../src/server/runtime/lab/lab-attach-fork-template.ts'
import {
  DATA_MOUNT,
  PRIMARY_IMAGE,
  attachedStack,
  isForkRun,
} from './helpers/attach-fork-primary-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'

const ORIGIN = 'http://127.0.0.1:18080'

interface PrimaryDoc {
  readonly config?: object
  readonly mounts?: unknown
  readonly host?: object
}

function read({ config = {}, mounts, host = {} }: PrimaryDoc) {
  const doc = {
    ...{ Id: 'a'.repeat(64), Name: '/app-a-web-1', Image: PRIMARY_IMAGE, Mounts: mounts },
    Config: { User: '1000:1000', ...config },
    HostConfig: host,
    NetworkSettings: { Ports: { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] } },
  }
  const exec = {
    run: async () => JSON.stringify(doc),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  return readAttachForkTemplate(exec, 'app-a-web-1', ORIGIN, new AbortController().signal)
}

async function templateOf(doc: PrimaryDoc) {
  const got = await read(doc)
  return got.kind === 'template' ? got.template : assert.fail(got.kind)
}

/** The outcome of one fork of a primary whose inspect document is overlaid with `config` and `mounts`, and its argv. */
async function forkOf(
  t: TestContext,
  config: object,
  mounts: readonly object[] = [DATA_MOUNT],
  requested: readonly object[] = [],
) {
  const h = await attachedStack(t, {
    user: '1000:1000',
    around: async (argv, answer) => {
      if (argv[0] !== 'inspect' || argv[4] !== '{{json .}}') return answer()
      const doc = JSON.parse(answer()) as { Config?: object; HostConfig?: object; Image?: unknown }
      if (doc.Image !== PRIMARY_IMAGE) return answer()
      const HostConfig = { ...doc.HostConfig, Mounts: requested }
      const Config = { ...doc.Config, ...config }
      return JSON.stringify({ ...doc, Config, HostConfig, Mounts: mounts })
    },
  })
  const outcome = await h.port.fork(new AbortController().signal, FRESH_STATE)
  return { outcome, run: h.calls.find(isForkRun) }
}

describe('entrypoint and command', () => {
  it('null, absent, [] and [""] are all no entrypoint; an argv keeps its head and arguments', async () => {
    for (const config of [{}, { Entrypoint: null }, { Entrypoint: [] }, { Entrypoint: [''] }])
      assert.deepEqual((await templateOf({ config })).entrypoint, { kind: 'none' })
    const { entrypoint, cmd } = await templateOf({
      config: { Entrypoint: ['/init', '--'], Cmd: ['serve', ''] },
    })
    assert.deepEqual(entrypoint, { kind: 'argv', head: '/init', args: ['--'] })
    assert.deepEqual(cmd, ['serve', ''])
  })

  it('any other shape throws, never reads as empty', async () => {
    for (const key of ['Entrypoint', 'Cmd', 'Env'])
      for (const value of ['/init', {}, 0, ['/init', 1], [null]])
        await assert.rejects(
          read({ config: { [key]: value } }),
          new RegExp(`Config\\.${key} is not a list of strings`),
        )
    await assert.rejects(read({ config: { Entrypoint: ['', 'x'] } }), /arguments but no executable/)
  })

  for (const [name, entrypoint, expected] of [
    ['cleared []', [], ['--entrypoint', '', PRIMARY_IMAGE, '/server']],
    ["cleared ['']", [''], ['--entrypoint', '', PRIMARY_IMAGE, '/server']],
    ['argv', ['/init', '--'], ['--entrypoint', '/init', PRIMARY_IMAGE, '--', '/server']],
  ] as const)
    test(`a launched fork overrides the image entrypoint: ${name}`, async t => {
      const { outcome, run = [] } = await forkOf(t, { Entrypoint: entrypoint })
      assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
      assert.deepEqual(run.slice(run.indexOf('--entrypoint')), expected)
    })
})

describe('mounts', () => {
  it('volume, bind and tmpfs are all carried', async () => {
    const { mounts, tmpfs } = await templateOf({
      mounts: [
        { Type: 'volume', Name: 'app-a_state', Destination: '/data', RW: true },
        { Type: 'bind', Source: '/srv/app-a', Destination: '/conf', RW: false },
        { Type: 'tmpfs', Source: '', Destination: '/run/app', RW: false },
      ],
      host: { Tmpfs: { '/tmp': 'size=64m' } },
    })
    assert.deepEqual(mounts, [
      { kind: 'volume', name: 'app-a_state', subpath: null, target: '/data', readOnly: false },
      { kind: 'bind', source: '/srv/app-a', target: '/conf', readOnly: true },
    ])
    assert.deepEqual(tmpfs, [
      { target: '/tmp', options: ['size=64m', 'nosuid', 'nodev'] },
      { target: '/run/app', options: ['ro', 'nosuid', 'nodev'] },
    ])
    for (const none of [null, undefined, []])
      assert.deepEqual((await templateOf({ mounts: none })).mounts, [])
  })

  it('a malformed document throws, never reads as unmounted', async () => {
    const volume = { Type: 'volume', Name: 'v', Destination: '/data', RW: true }
    for (const [mounts, why] of [
      [{}, /\.Mounts is not an array/],
      ['', /\.Mounts is not an array/],
      [[null], /no Type \/ Destination/],
      [[{ ...volume, Type: undefined }], /no Type \/ Destination/],
      [[{ ...volume, Destination: '' }], /no Type \/ Destination/],
      [[{ ...volume, RW: undefined }], /at \/data has no RW/],
      [[{ ...volume, Name: '' }], /volume mount at \/data names no source/],
      [[{ ...volume, Type: 'bind' }], /bind mount at \/data names no source/],
    ] as const)
      await assert.rejects(read({ mounts }), why)
    await assert.rejects(read({ host: { Tmpfs: ['/tmp'] } }), /HostConfig\.Tmpfs is not an object/)
    await assert.rejects(read({ host: { Tmpfs: { '/tmp': 1 } } }), /options of \/tmp are not/)
  })

  it("a volume's subpath is read off the requested mounts; one that leaves its volume throws", async () => {
    const mounts = [{ Type: 'volume', Name: 'app-a_state', Destination: '/data', RW: true }]
    const asked = (Subpath: unknown) => ({
      host: { Mounts: [{ Type: 'volume', Target: '/data/', VolumeOptions: { Subpath } }] },
    })
    for (const [subpath, expected] of [
      ['jobs/./in/', 'jobs/in'],
      ['', null],
      ['.', null],
    ]) {
      const [mount] = (await templateOf({ mounts, ...asked(subpath) })).mounts
      assert.equal(mount?.kind === 'volume' ? mount.subpath : mount, expected)
    }
    for (const subpath of ['../other', 'a/../../b', '/abs'])
      await assert.rejects(read({ mounts, ...asked(subpath) }), /leaves its volume/)
    await assert.rejects(read({ mounts, ...asked(1) }), /is no string/)
    await assert.rejects(
      read({ mounts, host: { Mounts: {} } }),
      /HostConfig\.Mounts is not an array/,
    )
  })

  test('a fork mounts the subpath its primary was given, out of its own clone of the volume', async t => {
    const uploads = { Type: 'volume', Name: 'app-a_uploads', Destination: '/in', RW: true }
    const requested = [{ Type: 'volume', Target: '/in', VolumeOptions: { Subpath: 'jobs' } }]
    const mountAt = (run: readonly string[] | undefined) => run?.find(a => a.includes('target=/in'))
    const { outcome, run } = await forkOf(t, {}, [DATA_MOUNT, uploads], requested)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    assert.match(mountAt(run) ?? '', /,target=\/in,volume-subpath=kovo-clone\/jobs$/)
    const whole = await forkOf(t, {}, [DATA_MOUNT, uploads])
    assert.match(mountAt(whole.run) ?? '', /,target=\/in,volume-subpath=kovo-clone$/)
  })

  test('a mount type no fork can own refuses the fork for good, and nothing launches', async t => {
    const image = { Type: 'image', Source: 'sha256:1', Destination: '/models', RW: false }
    const refused = await forkOf(t, {}, [DATA_MOUNT, image])
    assert.deepEqual(refused.outcome, { kind: 'unavailable', reason: 'engine_unforkable' })
    assert.equal(refused.run, undefined)
    const twin = await forkOf(t, {}, [DATA_MOUNT])
    assert.equal(twin.outcome.kind, 'forked', JSON.stringify(twin.outcome))
  })
})
