-- MFA_SUCCESS, STEP_UP_SUCCESS. KEYS: marker, session, recoveries, devices.
-- ARGV: marker_ttl, event_id, at_ms, user, device ('' = none), session_ttl, devices_ttl
ensure_session(KEYS[2], ARGV[4], ARGV[6])
redis.call('ZADD', KEYS[3], ARGV[3], ARGV[2])
redis.call('EXPIRE', KEYS[3], ARGV[6])
if ARGV[5] ~= '' then
  local proven = redis.call('HGET', KEYS[4], ARGV[5])
  if not proven or tonumber(ARGV[3]) > tonumber(proven) then
    redis.call('HSET', KEYS[4], ARGV[5], ARGV[3])
  end
  redis.call('EXPIRE', KEYS[4], ARGV[7])
end
return 1
