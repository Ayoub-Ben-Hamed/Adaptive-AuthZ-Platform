// P8: owners update and delete their documents (G3 still forbids deleting under legal hold).
@id("p8-document-owner-write")
@tier("STANDARD")
permit (principal, action in [Action::"update", Action::"delete"], resource is Document)
when { resource has owner && resource.owner == principal };
