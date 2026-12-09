// P2: LOW and MEDIUM documents of one's own department, not for service accounts.
// Named condition same-department inlined; our `in` list becomes a set literal's contains().
@id("p2-department-documents")
@tier("STANDARD")
permit (principal, action == Action::"read", resource is Document)
when {
  resource has department && principal has department && resource.department == principal.department &&
  resource has sensitivity && ["LOW", "MEDIUM"].contains(resource.sensitivity) &&
  principal has employment_type && principal.employment_type != "SERVICE"
};
