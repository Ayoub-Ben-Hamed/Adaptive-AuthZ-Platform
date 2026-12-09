// P13: finance analysts read the expenses of their department. Named condition same-department inlined.
@id("p13-expense-read-analysts")
@tier("STANDARD")
permit (principal, action == Action::"read", resource is Expense)
when {
  principal has groups && principal.groups.contains("finance-analysts") &&
  resource has department && principal has department && resource.department == principal.department
};
