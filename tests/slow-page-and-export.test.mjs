/**
 * A slow sign-in page and a slow image save are named for what they are: a page load that ran out of time leads to the
 * same test again, never to removing the account, and exporting a built image is no stalled build step.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { createServer } from 'node:http'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { chromium } from 'playwright-core'
import { signInAt } from './helpers/form-login-driver.ts'
import { withCause } from './helpers/sign-in-cause.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const load = name =>
  import(pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src', name)).href)
const { describeSignInObservation, parseSignInObservation, signInObservationFix } = await load(
  'persona-sign-in-observed.mjs',
)
const { buildFollower, withBuildHeartbeat } = await load('lab-build-progress.mjs')

const APP = 'http://app-a-web:3000'
const AGAIN = 'kovo persona test ada --project project-1'
const wire = over =>
  withCause({
    ...{ step: 'open_sign_in', url: `${APP}/login`, httpStatus: 200, pageLoad: 'finished' },
    inputs: { identifier: false, password: false, oneTimeCode: false, ssoLink: false },
    ...{ errorResponses: [], blockedRequests: [], providerControl: null, notRunning: null },
    ...over,
  })
const fixOf = raw => {
  const fixes = signInObservationFix(parseSignInObservation(raw), ['ada'], 'project-1', {
    kind: 'unknown',
  })
  return { text: fixes.map(fix => fix.text).join('\n'), command: fixes[0].command }
}
const assertTestAgain = ({ text, command }) => {
  assert.equal(command, AGAIN)
  assert.match(text, /compiles its pages on first use, so run the same `kovo persona test` command/)
  assert.match(text, /If it happens again, check the app's log with `kovo lab logs`/)
  assert.doesNotMatch(text, /remove|--login-url/)
}

/** The failed sign-in of the production driver whose page navigation throws `error`. */
async function signInWhereLoadThrows(error) {
  const hidden = {
    ...{ first: () => hidden, and: () => hidden, filter: () => hidden },
    ...{ count: async () => 0, isVisible: async () => false },
  }
  const page = {
    goto: async () => {
      throw error
    },
    ...{ url: () => 'about:blank', locator: () => hidden, getByRole: () => hidden },
    ...{ waitForTimeout: async () => {}, waitForLoadState: async () => {} },
    ...{ mainFrame: () => null, frames: () => [], evaluate: async () => [], on: () => {} },
    close: async () => {},
  }
  const context = {
    ...{ route: async () => {}, addInitScript: async () => {}, routeWebSocket: async () => {} },
    ...{ newPage: async () => page, close: async () => {}, cookies: async () => [] },
    storageState: async () => ({ cookies: [], origins: [] }),
  }
  const launchBrowser = async () => ({ newContext: async () => context, close: async () => {} })
  return await signInAt(APP, { timeoutMs: 1_000, launchBrowser })
}

describe('a sign-in page that did not load', () => {
  test('a navigation that timed out is recorded as one and leads to the same test again', async () => {
    const timeout = new Error('page.goto: Timeout 15000ms exceeded.')
    timeout.name = 'TimeoutError'
    const { observation } = await signInWhereLoadThrows(timeout)
    assert.deepEqual([observation.pageLoad, observation.httpStatus], ['timed_out', null])
    const fix = fixOf(observation)
    assert.match(fix.text, /^The sign-in page did not finish loading in time\./)
    assertTestAgain(fix)
    const said = describeSignInObservation(parseSignInObservation(observation), 'refer')
    assert.match(said, /did not finish loading in time/)
    assert.doesNotMatch(said, /non-web page|inputs found/)
  })

  test('a navigation that failed without an answer is not called slow, nor blamed on the account', async () => {
    const { observation } = await signInWhereLoadThrows(new Error('net::ERR_EMPTY_RESPONSE'))
    assert.equal(observation.pageLoad, 'failed')
    const fix = fixOf(observation)
    assert.doesNotMatch(fix.text, /in time/)
    assertTestAgain(fix)
  })

  test("the page timing out when it is opened again for the lab's provider is the same", () => {
    assertTestAgain(fixOf(wire({ step: 'provider_control', pageLoad: 'timed_out' })))
  })

  test('real Chromium giving up on a page that never answers records the timeout', async t => {
    if (!existsSync(chromium.executablePath())) return t.skip('Chromium is not installed')
    const server = createServer(() => {})
    await new Promise(done => server.listen(0, '127.0.0.1', done))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const origin = `http://127.0.0.1:${server.address().port}`
    const { observation } = await signInAt(origin, { timeoutMs: 1_000 })
    assert.equal(observation?.pageLoad, 'timed_out')
    assertTestAgain(fixOf(observation))
  })
})

describe('a sign-in page that loaded, or whose app is down, keeps its own advice', () => {
  test('a page without a sign-in field', () => {
    // A server that predates the fact says nothing of the page load.
    for (const pageLoad of ['finished', undefined]) {
      const { text, command } = fixOf(wire({ pageLoad }))
      assert.match(
        text,
        /^No email\/username or password field appeared on .*--login-url <absolute/s,
      )
      assert.match(command, /^kovo persona remove /)
    }
  })

  test('a page that answered HTTP 500', () => {
    const { text, command } = fixOf(wire({ httpStatus: 500 }))
    assert.match(text, /^The sign-in page answered HTTP 500: .*--login-url <absolute/s)
    assert.match(command, /^kovo persona remove /)
  })

  test('a lab that is down', () => {
    const notRunning = { reason: 'lab_app_not_running', origin: APP, observed: 'no_answer' }
    const { text, command } = fixOf(wire({ httpStatus: null, pageLoad: 'failed', notRunning }))
    assert.match(text, /^Restore the lab app at http:\/\/app-a-web:3000/)
    assert.equal(command, 'kovo setup')
  })

  test('a browser that closed', () => {
    assert.equal(fixOf(wire({ inputs: null, pageLoad: 'failed' })).command, 'kovo doctor')
  })
})

// Printed by `docker compose build` with a docker-container builder (BuildKit v0.35.2, buildx 0.39.1, default-load=true);
// digests shortened, layer progress lines left out.
const MULTI_STAGE = `
#1 [internal] load local bake definitions
#1 reading from stdin 538B done
#1 DONE 0.0s
#3 resolve image config for docker-image://docker.io/docker/dockerfile:1
#3 DONE 1.0s
#4 docker-image://docker.io/docker/dockerfile:1@sha256:572cebbc
#4 extracting sha256:03f648a0 0.1s done
#4 DONE 0.4s
#9 [internal] load build context
#9 transferring context: 63B done
#9 DONE 0.1s
#10 [assets 1/2] FROM docker.io/library/busybox:1.37@sha256:5b0da975
#10 DONE 0.1s
#11 FROM docker.io/library/nginx:1.29-alpine@sha256:56168782
#11 resolve docker.io/library/nginx:1.29-alpine@sha256:56168782 0.1s done
#11 ...
#12 [stage-2 1/5] FROM docker.io/library/alpine:3.22@sha256:49340b34
#12 DONE 0.5s
#13 [builder 2/3] RUN head -c 30000000 /dev/urandom > /blob
#13 DONE 0.5s
#11 FROM docker.io/library/nginx:1.29-alpine@sha256:56168782
#11 DONE 1.1s
#14 [builder 3/3] RUN echo built
#14 0.101 built
#14 DONE 0.2s
#15 [assets 2/2] RUN sleep 2; echo assets > /a
#15 ...
#16 [stage-2 2/5] COPY --from=nginx:1.29-alpine /etc/nginx/nginx.conf /n
#16 DONE 0.3s
#17 [stage-2 3/5] COPY --from=builder /blob /blob
#17 DONE 0.1s
#15 [assets 2/2] RUN sleep 2; echo assets > /a
#15 DONE 2.2s
#18 [stage-2 4/5] COPY --from=assets /a /a
#18 DONE 0.1s
#19 [stage-2 5/5] COPY ctx.txt /ctx.txt
#19 DONE 0.1s
`
const CACHED = `
#5 [1/3] FROM docker.io/library/busybox:1.37@sha256:5b0da975
#5 DONE 0.0s
#6 [2/3] RUN head -c 150000000 /dev/urandom > /blob && echo made blob
#6 CACHED
#7 [3/3] RUN echo second
#7 CACHED
`
const EXPORT = `
#20 exporting to oci image format
#20 exporting layers
#20 exporting layers 2.9s done
#20 exporting manifest sha256:547f15e1 done
#20 sending tarball
#20 sending tarball 1.6s done
#20 DONE 4.5s
`
const LOAD = `
#21 importing to docker
#21 DONE 0.0s
`
const lines = text => text.trim().split('\n')

/** The progress label after `text` was printed and nothing followed for 5 minutes. */
async function quietAfter(text) {
  let now = 0
  let label = ''
  let tick = () => {}
  const opts = {
    ...{
      report: progress => (label = progress.label),
      base: { label: 'building', step: 1, total: 2 },
    },
    ...{ emulate: false, now: () => now, mask: line => line },
    subject: { image: 'app-a', dockerfile: 'Dockerfile', services: ['web'] },
    every: (_ms, run) => {
      tick = run
      return () => {}
    },
  }
  await withBuildHeartbeat(opts, async onLine => {
    for (const line of lines(text)) onLine(line)
    now = 5 * 60_000
    tick()
  })
  return label
}

describe('saving a built image', () => {
  test('exporting and loading it is its own step, with no advice to cancel', async () => {
    for (const built of [MULTI_STAGE, CACHED])
      for (const saving of [
        lines(EXPORT).slice(0, 2).join('\n'),
        EXPORT,
        EXPORT.trimEnd() + LOAD,
      ]) {
        const label = await quietAfter(built.trimEnd() + '\n' + saving.trim())
        assert.match(label, /; build step: saving the image; no new build output for 5 min: /)
        assert.doesNotMatch(label, /kovo lab down|boot again/)
      }
  })

  test('no line before the export reads as saving, a pulled `COPY --from` image included', () => {
    const follower = buildFollower(line => line)
    for (const line of lines(MULTI_STAGE)) {
      follower.read(line)
      assert.notEqual(follower.activity().step, 'saving the image', line)
    }
    assert.equal(follower.read('#20 exporting to oci image format'), true)
  })

  test('a Dockerfile step that stalls keeps the advice to start over', async () => {
    const until = MULTI_STAGE.slice(0, MULTI_STAGE.indexOf('#14 DONE'))
    assert.match(
      await quietAfter(until),
      /build step: builder 3\/3; last output: built; no new build output for 5 min: installs can print nothing for several minutes, so waiting is right; only as a last resort, run `kovo lab down --json`, then boot again/,
    )
  })
})
