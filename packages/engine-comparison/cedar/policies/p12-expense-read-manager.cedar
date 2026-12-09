// P12: managers read the expenses of their reports.
@id("p12-expense-read-manager")
@tier("STANDARD")
permit (principal, action == Action::"read", resource is Expense)
when { resource has owner_manager && resource.owner_manager == principal };
