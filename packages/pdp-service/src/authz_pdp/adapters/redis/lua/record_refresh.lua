-- TOKEN_REFRESH. KEYS: marker, session. ARGV: marker_ttl, event_id, at_ms, user, ip, session_ttl
-- Latest wins by event time: an older refresh arriving late does not overwrite a newer IP.
ensure_session(KEYS[2], ARGV[4], ARGV[6])
local ip_at = redis.call('HGET', KEYS[2], 'ip_at')
if not ip_at or tonumber(ARGV[3]) > tonumber(ip_at) then
  redis.call('HSET', KEYS[2], 'ip', ARGV[5], 'ip_at', ARGV[3])
end
return 1
