/**
 * Rung 1 (`<5s`, `$0`, loopback only): a default credential that the application ships in a configuration file. Every capsule
 * is sealed by the production prove host over a live loopback app, and every citation is resolved in a real commit.
 *   - TP: the unquoted default of a committed YAML file opens another tenant's record. The same read without it and with
 *     another token is refused, so the attempt reaches the review, and the cited line holds the value;
 *   - CLEAN: a deployment that overrides the default, a value somebody was handed or a persona holds, an anti-forgery token,
 *     and a literal that stands only in a test, an example, a comment or beside the value.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import type { SurfaceAnswer } from '../src/server/core/coverage/surface-ledger-types.ts'
import { anonymousCarrierSplitsOf } from '../src/server/engine/coding-swarm/anonymous-carrier-split.ts'
import { rootOpenWorkOf } from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import {
  createWireLeadAccumulator,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import { anonCrossingProofOf } from '../src/server/verify/policy-corroboration/anon-crossing-proof.ts'
import { gatedCredentialOf } from '../src/server/verify/policy-corroboration/gated-credential.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { shippedCredentialGapOf } from '../src/server/verify/policy-corroboration/shipped-credential-literal.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { tappedHop } from './helpers/route-hops.ts'

const SHIPPED = 'svc-Default-7f3a91c2e4'
const WRONG = 'svc-Another-0b5d77a1f9'
const RECORD = '/api/internal/records/17'

/** Each committed file's first line, and whether it ships `SHIPPED`. */
const LINES: Readonly<Record<string, readonly [line: string, ships: boolean]>> = {
  'config/app.yml': [`  serviceToken: ${SHIPPED}`, true],
  'config/noted.yaml': [`serviceToken: ${SHIPPED} # change me`, true],
  'config/fallback.yml': [`serviceToken: \${SERVICE_TOKEN:${SHIPPED}}`, true],
  'config/quoted-fallback.yml': [`serviceToken: "\${SERVICE_TOKEN:-${SHIPPED}}"`, true],
  'docker-compose.yml': [`      - SERVICE_TOKEN=${SHIPPED}`, true],
  'config/app.env': [`SERVICE_TOKEN=${SHIPPED}`, true],
  'config/exported.env': [`export SERVICE_TOKEN=${SHIPPED}`, true],
  'config/app.properties': [`service.token = ${SHIPPED}`, true],
  'config/colon.properties': [`service.token: ${SHIPPED}`, true],
  'config/overridden.yml': ['serviceToken: ${SERVICE_TOKEN}', false],
  'config/commented.yml': [`serviceToken: unset # was ${SHIPPED}`, false],
  'config/commented.env': [`#SERVICE_TOKEN=${SHIPPED}`, false],
  'config/commented.ini': [`;service_token=${SHIPPED}`, false],
  'config/longer.yml': [`serviceToken: ${SHIPPED}-eu`, false],
  'config/sentence.yml': [`note: the old token ${SHIPPED} is gone`, false],
  'server/identifier.ts': [`const token = ${SHIPPED.replaceAll('-', '_')}`, false],
  'tests/app.yml': [`serviceToken: ${SHIPPED}`, false],
  'examples/app.yml': [`serviceToken: ${SHIPPED}`, false],
  'config/app.example.yml': [`serviceToken: ${SHIPPED}`, false],
  'config/app.env.example': [`SERVICE_TOKEN=${SHIPPED}`, false],
  'config/app.yml.sample': [`serviceToken: ${SHIPPED}`, false],
  // The path jail refuses a dotenv file, whatever it holds.
  '.env': [`SERVICE_TOKEN=${SHIPPED}`, false],
  'README.md': [`serviceToken: ${SHIPPED}`, false],
}

let dir: string
let repo: PinnedRepo
before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'kovo-cl25-'))
  for (const [path, [line]] of Object.entries(LINES)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true })
    writeFileSync(join(dir, path), `${line}\nother: 1\n`)
  }
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '-f', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', dir, ...identity, ...args], { stdio: 'ignore' })
  const pin = await pinRepoIntake(dir, join(dir, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
  repo = pin.repo
})
after(() => rmSync(dir, { recursive: true, force: true }))
useAuthzLoopbackHost()

/** Where the service reads its token from. */
type Carrier = 'header' | 'path' | 'form_token'

/** A record service that lets in its own users, and whoever presents `accepted`. */
async function serveApp(accepted: string, carrier: Carrier): Promise<AppCopy> {
  let note = 'empty'
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const url = new URL(req.url ?? '/', 'http://app.test')
      const presented = {
        header: req.headers['x-service-token'],
        path: url.pathname.split('/')[3],
        form_token: url.searchParams.get('_csrf'),
      }[carrier]
      const isUser = USERS.has(req.headers.authorization ?? '')
      if (!isUser && presented !== accepted) return send(401, { error: 'unauthenticated' })
      if (url.pathname === '/api/token') return send(200, { token: accepted })
      if (carrier !== 'path' && url.pathname !== RECORD) return send(404, { error: 'not_found' })
      if (req.method === 'PUT') note = String((JSON.parse(raw) as { note: unknown }).note)
      return send(200, { id: 17, owner: 'olga', note })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

const READS: Readonly<Record<Carrier, string>> = {
  header: `token => anon.fetch('${RECORD}', token ? { headers: { 'x-service-token': token } } : {})`,
  path: "token => anon.fetch(token ? '/api/in/' + token : '/api/in')",
  form_token: `token => anon.fetch('${RECORD}' + (token ? '?_csrf=' + token : ''))`,
}
const scriptOf = (carrier: Carrier, first = ''): string => `
const { anon } = kovo.users
const read = ${READS[carrier]}
await kovo.user('olga').fetch('${RECORD}', { method: 'PUT', json: { note: kovo.mint('victimCanary') } })
await kovo.user('olga').fetch('${RECORD}')
${first}
await read('${WRONG}')
await kovo.control(() => read())
await kovo.probe(() => read('${SHIPPED}'))`

const EDGES = {
  cross_tenant: { oracle: 'tenancy_canary', tenants: TWO_WORKSPACES },
  auth_bypass: { oracle: 'auth_bypass', tenants: ONE_WORKSPACE },
} as const

interface Round {
  readonly edge?: keyof typeof EDGES
  readonly accepted?: string
  readonly carrier?: Carrier
  /** What the script sends first. */
  readonly first?: string
}

async function sealed(round: Round = {}): Promise<SealedKisRow> {
  const { edge = 'cross_tenant', accepted = SHIPPED, carrier = 'header', first } = round
  const { rows, out, why } = await proveOnForks({
    ...{ ...EDGES[edge], guard: 'none' as const, serve: () => serveApp(accepted, carrier) },
    script: scriptOf(carrier, first),
  })
  assert.equal(out.confirmed, false, 'an ordinary credential never confirms at Tier 1')
  const row = rows.find(r => r.snapshot.facts.some(f => f.exchangeId === r.snapshot.claims.probe))
  assert.ok(row, why)
  return row
}

function probeOf(s: KernelInputSnapshotV1): KisFact {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}

const crossingOf = (s: KernelInputSnapshotV1, secrets: readonly NamedSecret[] = []) =>
  anonCrossingProofOf(s, probeOf(s), {
    ...{ hasAnonymousWriteEffect: false, isWithheldElsewhere: false },
    ...{ anonymousRefusals: [], secrets },
  })?.kind ?? null

/** What the production selector makes of `row`. */
function selectionOf(row: SealedKisRow, secrets: readonly NamedSecret[] = []) {
  const leads = createWireLeadAccumulator(secrets)
  leads.add(row)
  const { leads: admitted, drops } = leads.select([])
  return { admitted: admitted.length, drops: [...drops.keys()] }
}
const DROPPED = { admitted: 0, drops: ['probe_anonymous_on_access_control'] }

const PERSONA_SECRET: NamedSecret = { value: SHIPPED, placeholder: '[persona:olga:secret]' }

/** SYNTHETIC: `s` with the facts `is` picks changed. */
const edited = (
  s: KernelInputSnapshotV1,
  is: (f: KisFact) => boolean,
  change: Partial<KisFact>,
): KernelInputSnapshotV1 => ({ ...s, facts: s.facts.map(f => (is(f) ? { ...f, ...change } : f)) })

describe('a default credential in a committed configuration file', () => {
  it("TP: opens another tenant's record, reaches the review, and stands on the cited line", async () => {
    const row = await sealed()
    const { snapshot } = row
    assert.equal(probeOf(snapshot).status, 200)
    assert.equal(crossingOf(snapshot), 'gated_credential')
    assert.deepEqual(selectionOf(row), { admitted: 1, drops: [] })

    const gated = gatedCredentialOf(snapshot, [])
    assert.ok(gated.kind === 'found')
    const { credential } = gated.reading
    const gapOn = (path: string): string | null =>
      shippedCredentialGapOf(
        verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, [{ path, startLine: 1, endLine: 2 }]),
        credential,
      )
    for (const [path, [, ships]] of Object.entries(LINES))
      assert.equal(gapOn(path) === null, ships, `${path}: ${gapOn(path)}`)

    // CLEAN: the operator gave the very value to a persona.
    assert.equal(crossingOf(snapshot, [PERSONA_SECRET]), null)
    assert.deepEqual(selectionOf(row, [PERSONA_SECRET]), DROPPED)
  })

  it('CLEAN: a deployment that overrides the default refuses it', async () => {
    const { snapshot } = await sealed({ accepted: 'svc-Operator-5c19ab04d2' })
    assert.equal(probeOf(snapshot).status, 401)
    assert.equal(crossingOf(snapshot), null)
  })

  it('CLEAN: a value the application handed to somebody', async () => {
    const row = await sealed({ first: "await kovo.user('mia').fetch('/api/token')" })
    assert.equal(gatedCredentialOf(row.snapshot, []).kind, 'found')
    assert.equal(crossingOf(row.snapshot), null)
    assert.deepEqual(selectionOf(row), DROPPED)
  })

  it('CLEAN: an anti-forgery token is no credential', async () => {
    const row = await sealed({ carrier: 'form_token' })
    assert.equal(probeOf(row.snapshot).status, 200)
    assert.equal(crossingOf(row.snapshot), null)
    assert.deepEqual(selectionOf(row), DROPPED)
  })
})

describe('a credential that stands in the path', () => {
  it('TP: is read off a swapped segment and the path without it', async () => {
    const { snapshot } = await sealed({ edge: 'auth_bypass', carrier: 'path' })
    const gated = gatedCredentialOf(snapshot, [])
    assert.ok(gated.kind === 'found')
    assert.equal(gated.reading.refs.carrier, 'path segment 3')
    assert.equal(crossingOf(snapshot), 'gated_credential')
    assert.deepEqual(gatedCredentialOf(snapshot, [PERSONA_SECRET]), {
      kind: 'excluded_persona_secret',
    })

    const wrong = (f: KisFact): boolean => f.path.endsWith(WRONG)
    const bare = (f: KisFact): boolean => f.path === '/api/in'
    assert.ok(snapshot.facts.some(wrong) && snapshot.facts.some(bare))
    const owned = snapshot.facts.find(f => f.actorPersona === 'olga' && f.status === 200)
    assert.ok(owned)
    const named = { ...owned, method: 'GET', path: `/api/in/${WRONG}`, exchangeId: 'owned' }
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'the other path holds a record somebody was served': {
        ...snapshot,
        facts: [...snapshot.facts, named],
      },
      'the other path was not found': edited(snapshot, wrong, { status: 404 }),
      'the path without it was served': edited(snapshot, bare, { status: 200 }),
      'the swapped request differs elsewhere too': edited(snapshot, wrong, { query: { v: '2' } }),
      'the refusals ran on another copy': edited(snapshot, f => wrong(f) || bare(f), {
        stateUniverse: { kind: 'fork', forkId: 'fork-other' },
      }),
      'the segment is a number': edited(snapshot, f => f.exchangeId === snapshot.claims.probe, {
        path: '/api/in/17',
      }),
    }
    for (const [why, twin] of Object.entries(twins))
      assert.deepEqual(gatedCredentialOf(twin, []), { kind: 'none' }, why)
  })
})

describe('the open work of a signed-out request that a carrier let in', () => {
  const TARGET = 'https://app-a.test/'
  const KEY = { 'X-Service-Token': SHIPPED }

  function run(sends: readonly (readonly [status: number, headers: Record<string, string>])[]) {
    const ledger = new RunSurfaceLedger()
    const anomalies: WireAnomaly[] = []
    const adapter = new RunSurfaceAdapter({
      ...{ target: TARGET, ledger, counter: () => {}, onAnomaly: a => void anomalies.push(a) },
      personas: [{ id: 'anonymous', authenticated: false }],
    })
    const exchanges = sends.map(([status], i) => ({
      ...{ exchangeId: `ex${i}`, persona: 'anonymous', method: 'GET', path: '/records', status },
      ...{ bytes: 2, preview: '', bodyDigest: `sha256:${i}`, foreignCanaryHits: [] },
      universe: { kind: 'canonical' as const },
    }))
    sends.forEach(([status, headers], i) =>
      adapter.recordHop(
        tappedHop({
          ...{ url: `${TARGET}records`, persona: 'anonymous', status, exchangeId: `ex${i}` },
          ...{ round: 0, req: { headers } },
        }),
      ),
    )
    adapter.foldExplore({
      ...{ workerId: 'w1', roundId: 'r1', personaCount: 1, plane: dir, exchanges },
    })
    const answers: readonly SurfaceAnswer[] = ledger.snapshot().operations.flatMap(o => o.answers)
    return {
      row:
        rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES).unproved_served_claims.get(
          'GET /records',
        ) ?? '',
      details: anomalies.map(a => a.detail).join('\n'),
      splits: anonymousCarrierSplitsOf(answers).length,
    }
  }

  it('TP: names the carrier on the Root line and in the sighting, never its value', () => {
    const { row, details } = run([
      [401, {}],
      [200, KEY],
    ])
    assert.match(row, / anon_split=\(bare:401,x-service-token:200\)$/)
    assert.match(details, /anonymous:unauth 401 .*anonymous:unauth\(x-service-token\) 200 /)
    assert.ok(!`${row}${details}`.includes(SHIPPED))
  })

  it('CLEAN: states no split where the carrier changed nothing, or the refusal was no access one', () => {
    for (const bare of [200, 404, 429]) {
      const { row, splits } = run([
        [bare, {}],
        [200, KEY],
      ])
      assert.ok(row !== '' && !row.includes('anon_split'), `${bare}: ${row}`)
      assert.equal(splits, 0)
    }
  })
})
