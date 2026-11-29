-- LOGIN_SUCCESS. KEYS: marker, session, logins.
-- ARGV: marker_ttl, event_id, at_ms, user, session_id, ip, device ('' = none), session_ttl, kept, logins_ttl
redis.call('HSET', KEYS[2], 'user', ARGV[4], 'active', '1', 'login_event', ARGV[2], 'login_at', ARGV[3],
  'ip', ARGV[6], 'ip_at', ARGV[3])
if ARGV[7] == '' then
  redis.call('HDEL', KEYS[2], 'device')
else
  redis.call('HSET', KEYS[2], 'device', ARGV[7])
end
redis.call('EXPIRE', KEYS[2], ARGV[8])
redis.call('ZADD', KEYS[3], ARGV[3], ARGV[2] .. '|' .. ARGV[5] .. '|' .. ARGV[6])
redis.call('ZREMRANGEBYRANK', KEYS[3], 0, -(tonumber(ARGV[9]) + 1))
redis.call('EXPIRE', KEYS[3], ARGV[10])
return 1
