// G1 as an idiomatic but naive translation: no `has` guard. For a subject the PIP does not know, reading
// employment_status is an error, Cedar skips the policy, and any permit that does apply allows (S-8-05).
// Cedar's validator rejects this file against our schema (the attribute is optional): with a schema, the
// fail-open is caught before deployment; without one, it ships.
@id("g1-inactive-subject")
@tier("GUARDRAIL")
forbid (principal, action, resource)
when { principal.employment_status != "ACTIVE" };
