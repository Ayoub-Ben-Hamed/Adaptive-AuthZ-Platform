// P9: service accounts read LOW and MEDIUM documents of their department over the API from the data
// center. Named conditions same-department and is-datacenter-network inlined.
@id("p9-service-reporting")
@tier("STANDARD")
permit (principal, action == Action::"read", resource is Document)
when {
  principal has employment_type && principal.employment_type == "SERVICE" &&
  resource has department && principal has department && resource.department == principal.department &&
  resource has sensitivity && ["LOW", "MEDIUM"].contains(resource.sensitivity) &&
  context has channel && context.channel == "api" &&
  context has ip && context.ip.isInRange(ip("10.20.0.0/16"))
};
