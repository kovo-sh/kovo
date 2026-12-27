/**
 * M4 test kit: moves a confirming `algebraic_eval` round (`algebraic-eval-round-kit.ts`) onto one response plane, each
 * observed response folded by the adapter's own `evalResponseOutcomeOf` from the status and headers a target would send.
 */
import { evalResponseOutcomeOf } from '../../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import {
  buildAlgebraicRound,
  observedId,
  type BuiltRound,
  type DraftArm,
  type RoundShape,
} from './algebraic-eval-round-kit.ts'

export interface PlaneReply {
  readonly status: number
  readonly location?: string
  readonly body?: string
}
/** Answers `arm` with `reply`, folded as the producer folds a recorded exchange. */
export function respond(arm: DraftArm, { status, location, body = '' }: PlaneReply): void {
  const responseHeaders: Record<string, string> = location === undefined ? {} : { location }
  const folded = evalResponseOutcomeOf({
    status,
    method: 'POST',
    pathAndQuery: '/api/v1/preview',
    requestBody: '{}',
    responseHeaders,
    responseBody: body,
  })
  arm.response = structuredClone({
    kind: 'whole' as const,
    ...folded,
    text: body,
  }) as DraftArm['response']
}

export type Plane = 'location_302' | 'location_303' | 'body_404'
export const PLANES: readonly Plane[] = ['location_302', 'location_303', 'body_404']
/** The reply that shows `value` on `plane` (a `Location` percent-encodes it, as a framework redirect helper does). */
export function shown(plane: Plane, value: string): PlaneReply {
  switch (plane) {
    case 'location_302':
      return { status: 302, location: `/search?q=${encodeURIComponent(value)}&page=1` }
    case 'location_303':
      return { status: 303, location: `/search?q=${encodeURIComponent(value)}&page=1` }
    case 'body_404':
      return { status: 404, body: `<h1>No page named ${value}</h1>` }
  }
}

export interface PlaneRound extends BuiltRound {
  readonly control: DraftArm
  /** Per challenge: its separator twin, malformed twin and evaluated arms. */
  readonly arms: readonly {
    readonly separator: DraftArm
    readonly malformed: DraftArm
    readonly hit: DraftArm
  }[]
}
/** A confirming round on `plane`: inert values reflected verbatim, malformed twins refused (`400`), products shown. */
export function planeRound(plane: Plane, shape: RoundShape = {}): PlaneRound {
  const b = buildAlgebraicRound(shape)
  const control = b.arm(observedId(b.round.control.delivery))
  respond(control, shown(plane, b.round.control.literal))
  const arms = b.round.challenges.map((c, k) => {
    const [sep, bad] = [c.separatorTwin, c.malformedTwin]
    if (sep.kind !== 'observed' || bad.kind !== 'observed') throw new Error('kit twin missing')
    const separator = b.arm(observedId(sep.delivery))
    const hit = b.arm(observedId(c.delivery))
    respond(separator, shown(plane, b.operands[k]!.join(c.separator)))
    respond(hit, shown(plane, b.answers[k]!))
    return { separator, malformed: b.arm(observedId(bad.delivery)), hit }
  })
  return { ...b, control, arms }
}
