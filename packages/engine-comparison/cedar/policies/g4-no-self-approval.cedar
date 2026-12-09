// G4: nobody approves their own expense. Our attr_ref string equality (resource.owner_id eq subject.id)
// becomes entity equality: the owner is a reference to a User.
@id("g4-no-self-approval")
@tier("GUARDRAIL")
forbid (principal, action == Action::"approve", resource is Expense)
when { resource has owner && resource.owner == principal };

@id("g4-no-self-approval#unknown")
@tier("GUARDRAIL")
forbid (principal, action == Action::"approve", resource is Expense)
unless { resource has owner };
