// P1: everyone reads company-wide documents.
@id("p1-company-documents")
@tier("STANDARD")
permit (principal, action == Action::"read", resource is Document)
when { resource has department && resource.department == "company" };
