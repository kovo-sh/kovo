/** The one probe-status table the tenancy and the RBAC settlements must both agree on (coverage outcome per status). */
export const PROBE_REFUSAL_DECIDES_NOTHING = [500, 502, 503, 429, 422, 401] as const
export const PROBE_REFUSAL_IS_DENIAL = [403] as const
