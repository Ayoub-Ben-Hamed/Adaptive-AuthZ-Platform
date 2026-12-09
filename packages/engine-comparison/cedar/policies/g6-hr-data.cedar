// G6: HR documents and payroll exports stay inside HR.
// Our condition: all(resource.department eq hr, subject.department neq hr).
@id("g6-hr-data")
@tier("GUARDRAIL")
forbid (principal, action, resource)
when {
  (resource is Document || resource is PayrollExport) &&
  resource has department && resource.department == "hr" &&
  principal has department && principal.department != "hr"
};

@id("g6-hr-data#unknown")
@tier("GUARDRAIL")
forbid (principal, action, resource)
when { resource is Document || resource is PayrollExport }
unless {
  (resource has department && resource.department == "hr" &&
   principal has department && principal.department != "hr") ||
  (resource has department && resource.department != "hr") ||
  (principal has department && principal.department == "hr")
};
