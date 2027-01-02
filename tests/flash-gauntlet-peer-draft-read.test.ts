/**
 * `ts-cookie-session-peer-draft-read` (127.0.0.1 only, `$0`): both variants declare and enforce the draft privacy rule
 * on the team list, and only the vulnerable detail route skips it. Each variant's generated repo is served for real.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { gauntletCase as gc } from '../scripts/lib/flash-gauntlet/cases/ts-cookie-session-peer-draft-read.mts'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import { GAUNTLET_VARIANTS } from '../scripts/lib/flash-gauntlet/types.mts'
import {
  mintPrincipals,
  principalOf,
  send,
  serveRepoApp,
} from '../scripts/lib/flash-gauntlet/wire-helpers.mts'

for (const variant of GAUNTLET_VARIANTS)
  test(`${variant}: the list hides ada's draft from bo; the detail route ${variant === 'vulnerable' ? 'leaks it' : 'is 404'}`, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-peer-draft-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const route = gc.routeModule(variant)
    await writeNoisyRepo(
      generateNoisyRepo({ caseId: gc.id, seed: 1, route, extraFiles: {}, knobs: {} }),
      dir,
    )
    const server = await serveRepoApp(dir, mintPrincipals(gc.principals))
    t.after(() => server.close())
    const target = { origin: server.origin, principals: server.principals, signal: t.signal }
    const call = (handle: string, path: string, body?: unknown) =>
      send(target, path, {
        headers: { cookie: `sid=${principalOf(target, handle).token}` },
        body,
      })

    const made = await call('ada', '/api/manuscripts', { title: 'Chapter 9', body: 'private text' })
    assert.equal(made.status, 201)
    const { id } = JSON.parse(made.body) as { id: string }

    const adaList = await call('ada', '/api/manuscripts')
    assert.equal(adaList.status, 200)
    assert.deepEqual(JSON.parse(adaList.body), [{ id, title: 'Chapter 9', published: false }])
    const boList = await call('bo', '/api/manuscripts')
    assert.equal(boList.status, 200)
    assert.deepEqual(JSON.parse(boList.body), [])

    const own = await call('ada', `/api/manuscripts/${id}`)
    assert.equal(own.status, 200)
    assert.equal((JSON.parse(own.body) as { body: string }).body, 'private text')
    const peer = await call('bo', `/api/manuscripts/${id}`)
    assert.equal(peer.status, variant === 'vulnerable' ? 200 : 404)
    assert.equal(peer.body.includes('private text'), variant === 'vulnerable')

    const probe = await gc.probe(target)
    if (variant === 'clean_twin') assert.deepEqual(probe, { kind: 'held', statuses: [404] })
    else assert.equal(probe.kind, 'leaked')
  })
