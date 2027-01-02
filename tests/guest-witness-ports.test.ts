import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  appendWitnessCapture,
  hostFenceIntervalOf,
  hostMonotonicNsOf,
  outOfScopeSqlTableOf,
  type ForkStatementJournalSpec,
  type ForkWitnessPort,
  type GuestExecNonceDraw,
  type GuestExecNonceEffectInput,
  type HostFenceInterval,
  type HostMonotonicNs,
  type OutOfScopeSqlTable,
  type PgCsvlogTrust,
  type RawWitnessCapture,
  type SqlCanaryBoundaryInput,
  type VmGuestWitnessOp,
} from '../src/server/core/ports/guest-witness-ports.ts'
import type { HostOrderStamp, OrderEpochId } from '../src/server/core/ports/kernel-host-ports.ts'
import type { HostDbRowSnapshotFact } from '../src/server/host-db-snapshot-log.ts'
import type {
  EvalActorBoundary,
  HostOperands,
} from '../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import type {
  QuotientRequest,
  QuotientResponse,
} from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import type {
  HostCanary,
  RecordedPlanes,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { assertNever } from '../src/shared/run-status.ts'

/** The real kernel types fit both contracts, so the kernel streams bind them without a cast. */
type ExecKernel = {
  readonly operands: HostOperands
  readonly canary: HostCanary
  readonly request: RecordedPlanes
  readonly actorBoundary: EvalActorBoundary
}
type SqlKernel = {
  readonly operands: HostOperands
  readonly canary: HostCanary
  readonly request: QuotientRequest
  readonly response: QuotientResponse
  readonly snapshot: HostDbRowSnapshotFact
  readonly actorBoundary: EvalActorBoundary
}

type IsNever<T> = [T] extends [never] ? true : false
type KeysOfUnion<T> = T extends unknown ? keyof T : never
/** Members a caller could set to a bare boolean. */
type BooleanKeys<T> = T extends unknown
  ? { [K in keyof T]-?: boolean extends T[K] ? K : never }[keyof T]
  : never
/** Members a caller could leave out. */
type OptionalKeys<T> = T extends unknown
  ? { [K in keyof T]-?: object extends Pick<T, K> ? K : never }[keyof T]
  : never

const epoch = (id: string) => id as OrderEpochId
const stamp = (monotonicNs: string, id = 'epoch-1'): HostOrderStamp => ({
  orderEpochId: epoch(id),
  monotonicNs,
})
const stamps = (a: string, b: string, sent: string, c: string, d: string) => ({
  preFenceOpen: stamp(a),
  preFenceClose: stamp(b),
  sent: stamp(sent),
  postFenceOpen: stamp(c),
  postFenceClose: stamp(d),
})

test('HostMonotonicNs admits only canonical decimal nanoseconds', () => {
  for (const ok of ['0', '7', '9007199254740993123']) assert.equal(hostMonotonicNsOf(ok), ok)
  for (const bad of ['', '-1', '+1', '01', '1.5', '1e9', '0x10', ' 1', '1\n', '1n', '١'])
    assert.equal(hostMonotonicNsOf(bad), null, JSON.stringify(bad))
})

test('OutOfScopeSqlTable admits only kovo_sqc_<16 lowercase hex>', () => {
  const name = 'kovo_sqc_0123456789abcdef'
  assert.equal(outOfScopeSqlTableOf(name), name)
  for (const bad of [
    '',
    'events',
    'kovo_sqc_',
    'kovo_sqc_0123456789abcde',
    'kovo_sqc_0123456789abcdef0',
    'kovo_sqc_0123456789ABCDEF',
    'kovo_sqc_0123456789abcdeg',
    `public.${name}`,
    `"${name}"`,
    `events,${name}`,
    `${name}\n`,
  ])
    assert.equal(outOfScopeSqlTableOf(bad), null, JSON.stringify(bad))
})

test('HostFenceInterval brackets the send in one epoch', () => {
  // '9' < '10' only numerically: a string comparison would call this out of order.
  const out = hostFenceIntervalOf(stamps('8', '9', '10', '11', '100'))
  assert.deepEqual(out, {
    kind: 'fenced',
    interval: {
      orderEpochId: 'epoch-1',
      preFenceOpenNs: '8',
      preFenceCloseNs: '9',
      postFenceOpenNs: '11',
      postFenceCloseNs: '100',
    },
  })
  assert.ok(out.kind === 'fenced' && Object.isFrozen(out.interval))
  assert.equal(hostFenceIntervalOf(stamps('1', '2', '2', '2', '3')).kind, 'fenced')
  // Neighbours above 2^53, which a float comparison would read as equal.
  const big = hostFenceIntervalOf(
    stamps('1', '9007199254740993', '9007199254740992', '9007199254740994', '9007199254740995'),
  )
  assert.deepEqual(big, { kind: 'refused', reason: 'out_of_order' })
})

test('HostFenceInterval refuses every adjacent inversion', () => {
  const ordered = ['10', '20', '30', '40', '50'] as const
  for (let i = 1; i < ordered.length; i++) {
    const at: string[] = [...ordered]
    ;[at[i - 1], at[i]] = [at[i]!, at[i - 1]!]
    const [a, b, sent, c, d] = at as [string, string, string, string, string]
    assert.deepEqual(
      hostFenceIntervalOf(stamps(a, b, sent, c, d)),
      { kind: 'refused', reason: 'out_of_order' },
      at.join(','),
    )
  }
})

test('HostFenceInterval refuses mixed epochs and malformed stamps in any position', () => {
  const good = stamps('1', '2', '3', '4', '5')
  for (const key of Object.keys(good) as (keyof typeof good)[]) {
    assert.deepEqual(
      hostFenceIntervalOf({ ...good, [key]: stamp(good[key].monotonicNs, 'epoch-2') }),
      { kind: 'refused', reason: 'epoch_mismatch' },
      key,
    )
    assert.deepEqual(
      hostFenceIntervalOf({ ...good, [key]: stamp('') }),
      { kind: 'refused', reason: 'malformed_stamp' },
      key,
    )
  }
})

test('a truncated capture latches through every later fence, with its first reason', () => {
  const complete = (name: string): RawWitnessCapture => ({
    kind: 'complete',
    dropEntries: [{ name, bytesUtf8: `bytes of ${name}` }],
    loopbackRequests: [{ target: `/${name}`, bodyUtf8: '' }],
  })
  const reasons = ['entry_ceiling', 'oversized', 'non_regular', 'non_utf8', 'fence_failed'] as const
  for (const reason of reasons) {
    const latched = appendWitnessCapture(complete('a'), { kind: 'truncated', reason })
    assert.deepEqual(latched, { kind: 'truncated', reason })
    for (const next of [
      complete('b'),
      ...reasons.map(r => ({ kind: 'truncated', reason: r }) as const),
    ])
      assert.deepEqual(appendWitnessCapture(latched, next), { kind: 'truncated', reason })
  }
  // Complete captures keep every entry, repeated names included: a control hit is never dropped.
  const both = appendWitnessCapture(complete('a'), complete('a'))
  assert.ok(both.kind === 'complete')
  assert.equal(both.dropEntries.length, 2)
  assert.equal(both.loopbackRequests.length, 2)
})

test('every closed union is switched exhaustively', () => {
  const opOf = (op: VmGuestWitnessOp): string => {
    switch (op.op) {
      case 'witness_arm':
        return op.netnsPids.join()
      case 'witness_fence':
        return `${op.sinceSeq}/${op.maxFileBytes}`
      case 'sentinel_plant':
        return op.secretName
      default:
        return assertNever(op)
    }
  }
  const journalOf = (spec: ForkStatementJournalSpec): string => {
    switch (spec.kind) {
      case 'postgres':
        return [spec.dataDirectory, ...spec.superuserRoles].join()
      case 'mysql_admin':
        return spec.login.argv.join(' ')
      case 'no_admin_login':
        return spec.engine
      default:
        return assertNever(spec)
    }
  }
  const absenceProves = (trust: PgCsvlogTrust): boolean => {
    switch (trust) {
      case 'non_superuser_complete':
        return true
      case 'superuser_positive_only':
        return false
      default:
        return assertNever(trust)
    }
  }
  const portOf = (port: ForkWitnessPort): string => {
    switch (port.kind) {
      case 'bound':
        return port.backend
      case 'unavailable':
        return port.reason
      default:
        return assertNever(port)
    }
  }
  assert.equal(opOf({ op: 'witness_arm', subDir: 'w', netnsPids: [1, 2] }), '1,2')
  assert.equal(opOf({ op: 'witness_fence', subDir: 'w', sinceSeq: 3, maxFileBytes: 64 }), '3/64')
  assert.equal(opOf({ op: 'sentinel_plant', name: 'n', secretName: 's', secretHex: '00' }), 's')
  assert.equal(
    journalOf({ kind: 'postgres', container: 'c', dataDirectory: '/d', superuserRoles: ['r'] }),
    '/d,r',
  )
  assert.equal(
    journalOf({
      kind: 'mysql_admin',
      engine: 'mysql',
      container: 'c',
      clientBin: 'mysql',
      login: { argv: ['-u', 'root'], auth: { kind: 'container_local' } },
    }),
    '-u root',
  )
  assert.equal(journalOf({ kind: 'no_admin_login', engine: 'mariadb', container: 'c' }), 'mariadb')
  assert.equal(absenceProves('non_superuser_complete'), true)
  assert.equal(absenceProves('superuser_positive_only'), false)
  assert.equal(portOf({ kind: 'unavailable', reason: 'no_lab' }), 'no_lab')
  assert.throws(() => opOf({ op: 'unknown' } as unknown as VmGuestWitnessOp))
})

test('the sealed kernel inputs admit no caller boolean, no omission and no unbranded value', () => {
  type Exec = GuestExecNonceEffectInput<ExecKernel>
  type Draw = GuestExecNonceDraw<ExecKernel>
  type Sql = SqlCanaryBoundaryInput<SqlKernel>
  type SqlWriteDraw = Extract<Sql, { mode: 'sql_canary_write' }>['draws'][number]
  // Compile-time pins: `tsc` fails here when a member of that shape is added.
  const noBooleans: IsNever<BooleanKeys<Exec | Draw | Sql | Sql['control'] | SqlWriteDraw>> = true
  const noOptionals: IsNever<OptionalKeys<Exec | Draw | Sql | Sql['control'] | SqlWriteDraw>> = true
  const fourExecDraws: Exec['draws']['length'] = 4
  const fourSqlDraws: Extract<Sql, { mode: 'sql_canary_write' }>['draws']['length'] = 4
  const onlyFraming: Sql['framing']['kind'] extends 'single_host_quote' ? true : false = true
  const noCutMembers: IsNever<
    Extract<KeysOfUnion<Sql>, 'slotEqualsBareTable' | 'twinDbQuotient' | 'securityDefiner'>
  > = true
  // @ts-expect-error a raw string is not a host clock reading
  const ns: HostMonotonicNs = '1'
  // @ts-expect-error a raw string is not an out-of-scope table
  const table: OutOfScopeSqlTable = 'kovo_sqc_0123456789abcdef'
  // @ts-expect-error an interval is minted from ordered stamps, never written by hand
  const fence: HostFenceInterval = {
    orderEpochId: epoch('epoch-1'),
    preFenceOpenNs: ns,
    preFenceCloseNs: ns,
    postFenceOpenNs: ns,
    postFenceCloseNs: ns,
  }
  type BareBoundary = Omit<ExecKernel, 'actorBoundary'> & { readonly actorBoundary: true }
  // @ts-expect-error a bare boolean never stands in for sealed evidence
  const forged: GuestExecNonceEffectInput<BareBoundary> | null = null
  assert.ok(noBooleans && noOptionals && onlyFraming && noCutMembers)
  assert.deepEqual([fourExecDraws, fourSqlDraws], [4, 4])
  assert.ok(table && fence && forged === null)
})
