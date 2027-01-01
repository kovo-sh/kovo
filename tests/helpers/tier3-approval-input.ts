/** A complete `evaluateTier3Approval` input from the few facts a test cares about, built as the run actor builds it. */
import { buildApprovalRequestFacts } from '../../src/server/boundary/transport/approval-judge.ts'
import type { Tier3ApprovalInput } from '../../src/server/boundary/transport/approval-judge.ts'
import { classifyRequestMutation } from '../../src/server/boundary/transport/request-admission.ts'

type Asked = Pick<Tier3ApprovalInput, 'policy' | 'origin' | 'environment'> &
  Partial<Tier3ApprovalInput>

export function tier3ApprovalInput(asked: Asked): Tier3ApprovalInput {
  const request = {
    origin: asked.origin,
    method: asked.method ?? 'POST',
    pathAndQuery: asked.pathAndQuery ?? '/api/items',
    headers: asked.headers,
  }
  const body = asked.bodyPreview ?? null
  const { kind, isStructuralMutation } = classifyRequestMutation({ ...request, body })
  const facts =
    asked.facts ??
    buildApprovalRequestFacts({
      ...request,
      ...{ bodyPreview: body, mutationKind: kind, isStructuralMutation },
      ...{ isRceProof: asked.isRceProof, isRaceBurst: asked.isRaceBurst },
    })
  return {
    ...request,
    facts,
    hasMultipart: facts.hasMultipart,
    hasCompressedBody: facts.hasCompressedBody,
    hostFloor: facts.hostFloor,
    isStructuralMutation: facts.isStructuralMutation,
    mutationKind: facts.mutationKind,
    isRceProof: facts.isRceProof,
    isRaceBurst: facts.isRaceBurst,
    scopeRevision: 1,
    personaHandle: null,
    rationale: 'test',
    bodyPreview: body,
    leaseAuthorizes: undefined,
    profiles: [],
    signal: new AbortController().signal,
    secrets: [],
    spend: {} as Tier3ApprovalInput['spend'],
    ...asked,
  }
}
