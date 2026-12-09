// B1: break-glass administration of the ops console with an incident ticket, after an MFA in the last
// 300 s, raising AUDIT_ALERT. Two things our language expresses and Cedar does not:
// 1. Tier order: B1 may apply only when the STANDARD tier did not (ADR-011). Cedar has no order, so the
//    `unless` repeats P11's condition, by hand. A test fails if the two drift apart.
// 2. The ticket pattern ^INC-[0-9]{1,10}$: Cedar has no regular expressions. `like "INC-*"` is weaker:
//    it accepts INC-abc and INC-12345678901 (fixture X-21).
@id("b1-ops-break-glass")
@tier("BREAK_GLASS")
@step_up("300")
@advice("AUDIT_ALERT")
permit (principal, action == Action::"admin", resource is OpsConsole)
when {
  context has break_glass && context.break_glass == true &&
  principal has break_glass_eligible && principal.break_glass_eligible == true &&
  context has ticket_id && context.ticket_id like "INC-*"
}
unless {
  principal has groups && principal.groups.contains("sre-oncall") &&
  context has ip && (context.ip.isInRange(ip("198.51.100.0/26")) || context.ip.isInRange(ip("198.51.100.128/26"))) &&
  context has device_managed && context.device_managed == true
};
