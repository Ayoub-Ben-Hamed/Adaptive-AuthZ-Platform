// P4: create and update one's own expenses.
@id("p4-own-expense")
@tier("STANDARD")
permit (principal, action in [Action::"create", Action::"update"], resource is Expense)
when { resource has owner && resource.owner == principal };
