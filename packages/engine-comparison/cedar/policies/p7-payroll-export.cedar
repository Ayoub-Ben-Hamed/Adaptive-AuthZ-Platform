// P7: payroll admins export payroll from a managed device in Paris business hours, after a fresh MFA.
// Named conditions is-managed-device and is-business-hours-paris inlined (see G5 for the time).
@id("p7-payroll-export")
@tier("STANDARD")
@step_up("900")
permit (principal, action == Action::"export", resource is PayrollExport)
when {
  principal has groups && principal.groups.contains("payroll-admins") &&
  context has device_managed && context.device_managed == true &&
  context has paris_weekday && context has paris_minute &&
  context.paris_weekday <= 4 && context.paris_minute >= 420 && context.paris_minute < 1200
};
