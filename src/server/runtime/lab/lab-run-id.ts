declare const labRunIdBrand: unique symbol

/**
 * The id a lab was booted under. A scan that adopted a lab has another id, so what is stored per lab takes only this
 * type, and a scan id becomes one only through `LabRunnerBase.labOf`, which knows the adoptions.
 */
export type LabRunId = string & { readonly [labRunIdBrand]: true }
