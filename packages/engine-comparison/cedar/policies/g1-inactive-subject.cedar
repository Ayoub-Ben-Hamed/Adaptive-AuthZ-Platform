// G1: deny every request of a subject whose employment status is not ACTIVE.
// Our condition: subject.employment_status neq ACTIVE. Missing status is UNKNOWN in a guardrail: we deny
// with INDETERMINATE (fail closed); the second policy is that third truth value, spelled out.
@id("g1-inactive-subject")
@tier("GUARDRAIL")
forbid (principal, action, resource)
when { principal has employment_status && principal.employment_status != "ACTIVE" };

@id("g1-inactive-subject#unknown")
@tier("GUARDRAIL")
forbid (principal, action, resource)
unless { principal has employment_status };
