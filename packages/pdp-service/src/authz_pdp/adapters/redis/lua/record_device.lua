-- DEVICE_REGISTRATION. KEYS: marker, devices. ARGV: marker_ttl, event_id, at_ms, device ('' = none), ttl
if ARGV[4] ~= '' then
  local proven = redis.call('HGET', KEYS[2], ARGV[4])
  if not proven or tonumber(ARGV[3]) > tonumber(proven) then
    redis.call('HSET', KEYS[2], ARGV[4], ARGV[3])
  end
  redis.call('EXPIRE', KEYS[2], ARGV[5])
end
return 1
