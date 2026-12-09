// P10: engineering reads the ops console.
@id("p10-ops-console-read")
@tier("STANDARD")
permit (principal, action == Action::"read", resource is OpsConsole)
when { principal has department && principal.department == "engineering" };
