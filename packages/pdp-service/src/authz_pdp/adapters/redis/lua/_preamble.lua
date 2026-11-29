-- Shared preamble (prepended by the adapter, not a script of its own).
-- Every script first claims the event id: SET NX fails if the event was applied before, and the script
-- stops without writing anything. KEYS[1] is risk:event:{event_id}, ARGV[1] its TTL in seconds.
if not redis.call('SET', KEYS[1], '1', 'NX', 'EX', ARGV[1]) then
  return 0
end
local function ensure_session(key, user, ttl)
  -- Same as the in-memory store: an event for an unknown session creates it, active, without a login.
  if redis.call('EXISTS', key) == 0 then
    redis.call('HSET', key, 'user', user, 'active', '1')
  end
  redis.call('EXPIRE', key, ttl)
end
