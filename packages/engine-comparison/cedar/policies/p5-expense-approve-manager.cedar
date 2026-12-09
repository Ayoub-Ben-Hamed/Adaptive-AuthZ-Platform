// P5: a manager approves the expenses of their reports up to 5000 EUR. Decimal compares by method.
@id("p5-expense-approve-manager")
@tier("STANDARD")
permit (principal, action == Action::"approve", resource is Expense)
when {
  resource has owner_manager && resource.owner_manager == principal &&
  resource has amount && resource.amount.lessThanOrEqual(decimal("5000.00"))
};
