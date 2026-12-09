// P6: finance directors approve above 5000 EUR after a fresh MFA.
@id("p6-expense-approve-director")
@tier("STANDARD")
@step_up("900")
permit (principal, action == Action::"approve", resource is Expense)
when {
  principal has groups && principal.groups.contains("finance-directors") &&
  resource has amount && resource.amount.greaterThan(decimal("5000.00"))
};
