// G3: nothing under legal hold is deleted. Target: any resource type, action delete.
@id("g3-legal-hold")
@tier("GUARDRAIL")
forbid (principal, action == Action::"delete", resource)
when { resource has tags && resource.tags.contains("legal-hold") };

@id("g3-legal-hold#unknown")
@tier("GUARDRAIL")
forbid (principal, action == Action::"delete", resource)
unless { resource has tags };
