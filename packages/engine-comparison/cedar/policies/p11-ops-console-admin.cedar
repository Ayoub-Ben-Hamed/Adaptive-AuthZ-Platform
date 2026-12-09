// P11: on-call SREs administer the ops console from the corporate network on a managed device, after an
// MFA in the last 300 s. Named conditions is-corporate-network and is-managed-device inlined. This Cedar
// (4.12 in cedarpy 4.12.2) has single-range isInRange only: our list of two CIDRs becomes an ||.
@id("p11-ops-console-admin")
@tier("STANDARD")
@step_up("300")
permit (principal, action == Action::"admin", resource is OpsConsole)
when {
  principal has groups && principal.groups.contains("sre-oncall") &&
  context has ip && (context.ip.isInRange(ip("198.51.100.0/26")) || context.ip.isInRange(ip("198.51.100.128/26"))) &&
  context has device_managed && context.device_managed == true
};
