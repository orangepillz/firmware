# Run with the opt-in Coldcard MicroPython simulator or Q test build.
# This exercises fixed PUBLIC fixtures only, never wallet state.
import _pqsb_probe as probe

info = probe.info()
assert info[0] == 'PUBLIC_TEST_ONLY'
assert info[2:] == (64, 79, 56)
probe.clear()
try:
    probe.step(1)
    raise AssertionError('step accepted before init')
except ValueError:
    pass
probe.init()
whole = probe.step(64)
assert whole[0] == 64
probe.init()
assert probe.step(17)[0] == 17
for invalid in (-1, 65):
    try:
        probe.step(invalid)
        raise AssertionError('invalid batch accepted')
    except ValueError:
        pass
assert probe.step(0)[0] == 17
assert probe.step(47) == whole
probe.clear()
try:
    probe.step(0)
    raise AssertionError('clear did not reset ready state')
except ValueError:
    pass
print('PUBLIC PQSB PROBE PASS', info, whole)
