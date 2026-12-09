// G5: contractors only work in Paris business hours. Named conditions is-contractor and
// is-business-hours-paris inlined. Cedar has no named time zones: business hours read the weekday and
// minute the mapping computed in Europe/Paris (Mon to Fri = 0 to 4, [07:00, 20:00) = [420, 1200)).
// Our condition: all(is-contractor, not(is-business-hours-paris)).
@id("g5-contractor-hours")
@tier("GUARDRAIL")
forbid (principal, action, resource)
when {
  principal has employment_type && principal.employment_type == "CONTRACTOR" &&
  context has paris_weekday && context has paris_minute &&
  !(context.paris_weekday <= 4 && context.paris_minute >= 420 && context.paris_minute < 1200)
};

// False when a known non-contractor, or a known time inside business hours.
@id("g5-contractor-hours#unknown")
@tier("GUARDRAIL")
forbid (principal, action, resource)
unless {
  (principal has employment_type && principal.employment_type == "CONTRACTOR" &&
   context has paris_weekday && context has paris_minute &&
   !(context.paris_weekday <= 4 && context.paris_minute >= 420 && context.paris_minute < 1200)) ||
  (principal has employment_type && principal.employment_type != "CONTRACTOR") ||
  (context has paris_weekday && context has paris_minute &&
   context.paris_weekday <= 4 && context.paris_minute >= 420 && context.paris_minute < 1200)
};
