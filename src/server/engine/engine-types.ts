import type { FrontierStoreOptions } from '../storage/repos/frontier-store.ts'

export type SecurityInvariantKind =
  | 'tenant_isolation'
  | 'privilege_boundary'
  | 'credential_revocation'
  | 'state_conservation'
  | 'trust_boundary_forgery'
  | 'input_execution_safety'

export type AssetFrontierStoreOptions = FrontierStoreOptions
