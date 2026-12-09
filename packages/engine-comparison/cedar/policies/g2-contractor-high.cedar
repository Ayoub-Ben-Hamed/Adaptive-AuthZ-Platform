// G2: contractors never touch HIGH resources. Named condition is-contractor inlined.
// Our condition: all(is-contractor, resource.sensitivity eq HIGH).
@id("g2-contractor-high")
@tier("GUARDRAIL")
forbid (principal, action, resource)
when {
  principal has employment_type && principal.employment_type == "CONTRACTOR" &&
  resource has sensitivity && resource.sensitivity == "HIGH"
};

// UNKNOWN: neither true (above) nor false (a known non-contractor, or a known sensitivity other than HIGH).
@id("g2-contractor-high#unknown")
@tier("GUARDRAIL")
forbid (principal, action, resource)
unless {
  (principal has employment_type && principal.employment_type == "CONTRACTOR" &&
   resource has sensitivity && resource.sensitivity == "HIGH") ||
  (principal has employment_type && principal.employment_type != "CONTRACTOR") ||
  (resource has sensitivity && resource.sensitivity != "HIGH")
};
