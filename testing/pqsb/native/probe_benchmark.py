# Run only in an opt-in simulator/Q research build; fixed PUBLIC test inputs.
# This measures the first filter, not complete PQSB search or signing.
import gc
import sys
import utime
import _pqsb_probe as probe

gc.collect()
heap_before = gc.mem_free()
batches = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
assert 1 <= batches <= 10000
probe.init()
maximum_us = 0
total_us = 0
for _ in range(batches):
    batch_started = utime.ticks_us()
    cursor, hits = probe.step(64)
    elapsed = utime.ticks_diff(utime.ticks_us(), batch_started)
    total_us += elapsed
    maximum_us = max(maximum_us, elapsed)
info = probe.info()
probe.clear()
gc.collect()
print({
    'scope': 'PUBLIC FIRST-FILTER PROBE; NOT COMPLETE SIGNING',
    'native_state_bytes': info[1],
    'nonces': cursor,
    'hits': hits,
    'summed_batch_us': total_us,
    'maximum_batch_us': maximum_us,
    'heap_before': heap_before,
    'heap_after': gc.mem_free(),
})
