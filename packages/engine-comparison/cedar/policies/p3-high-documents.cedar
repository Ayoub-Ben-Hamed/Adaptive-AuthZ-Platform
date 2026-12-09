// P3: HIGH documents of one's department with enough clearance, after a fresh MFA (step_up 900 s).
// Cedar has no ordered enums: clearance gte sensitivity compares the ranks the mapping computed.
@id("p3-high-documents")
@tier("STANDARD")
@step_up("900")
permit (principal, action == Action::"read", resource is Document)
when {
  resource has department && principal has department && resource.department == principal.department &&
  resource has sensitivity && resource.sensitivity == "HIGH" &&
  principal has clearance_rank && resource has sensitivity_rank &&
  principal.clearance_rank >= resource.sensitivity_rank
};
