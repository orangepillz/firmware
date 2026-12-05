# Independently authored Q PQSB authority coordinator.
"""One authenticated login epoch, one immutable authority snapshot.

Ordinary Bitcoin authentication retains its existing results and exceptions.
Failures here lock PQSB; they never create replacement authority implicitly.
The raw backend and SE assumptions require physical power-fault qualification.
"""
import ngu
from stash import blank_object

MAX_COUNTER = 0x1fffff
_instance = None


def epoch_probe():
    # Separate empty-PIN setup reads authenticated counters without verifying a
    # PIN, spending a PIN attempt, or changing the singleton's cached HMAC.
    import ckcc
    from pincodes import PinAttempt
    def counter():
        raw = bytearray(4)
        if ckcc.gate(21, raw, 3) != 0:
            raise ValueError('PQSB counter unavailable')
        return int.from_bytes(raw, 'little')
    for _ in range(2):
        before = counter()
        probe = PinAttempt()
        probe.setup(b'', secondary=False)
        after = counter()
        failures = probe.num_fails
        if before != after:
            continue
        if not 0 <= failures <= after <= MAX_COUNTER or failures == 99:
            raise ValueError('PQSB counter unknown')
        return after, after - failures, probe.is_blank()
    raise ValueError('PQSB counter changed during read')


class Coordinator:
    def __init__(self, backend, uid, probe, key_provider):
        if len(uid) != 12:
            raise ValueError('PQSB device identity')
        self.backend, self.uid = backend, bytes(uid)
        self.probe, self.key_provider = probe, key_provider
        self.pending = None
        self.busy = False
        self.normal = False
        self.reason = 'authentication required'

    def lock(self, reason):
        self.normal = False
        self.pending = None
        self.reason = reason

    def before(self, replacing_seed=False):
        # Freeze before the SE mutation, even when the MAC key is unavailable.
        import pqsb_journal as journal
        if self.busy:
            self.lock('nested authentication')
            return None
        self.busy = True
        intent, self.pending = self.pending, None
        self.normal = False
        try:
            counter, epoch, blank = self.probe()
            erased = journal.is_erased(self.backend)
            frozen = None if erased else journal.freeze(self.backend, self.uid, epoch)
            return (epoch, blank, frozen, intent, replacing_seed)
        except Exception:
            self.lock('journal or epoch unavailable')
            return None

    def after(self, token, session, success):
        import pqsb_journal as journal
        key = None
        try:
            if token is None:
                raise ValueError('missing predecessor')
            old_epoch, was_blank, frozen, intent, replacing_seed = token
            counter, epoch, blank = self.probe()
            if not success:
                # Wrong PIN attempts may advance counter but not lastgood.
                if epoch != old_epoch:
                    raise ValueError('ambiguous authentication transition')
                self.lock('authentication required')
                return
            if (was_blank or blank or not session.is_successful()
                    or session.is_secondary or session.is_deltamode()
                    or session.get_tc_values() != (0, 0)
                    or epoch <= old_epoch or epoch != counter):
                raise ValueError('normal primary authentication required')
            if replacing_seed:
                # The old installation's journal is never migrated under a new
                # secret, even when the replacement happens to encode the same seed.
                raise ValueError('primary seed replacement')
            key = self.key_provider(self.uid)
            prior = None if frozen is None else journal.authenticate(frozen, key, self.uid, old_epoch)
            if intent is None:
                if prior is not None:
                    journal.transition(self.backend, key, self.uid, old_epoch, epoch,
                                       prior.state, prior=prior)
            else:
                if intent[0] == 'state':
                    if prior is None:
                        raise ValueError('authority history missing')
                    from pqsb_context import root_for_active
                    root = root_for_active()
                    try:
                        if ngu.hash.sha256s(root) != intent[2]:
                            raise ValueError('active wallet changed during authentication')
                    finally:
                        blank_object(root)
                    state = journal.open_intent(intent[1], key, self.uid, old_epoch)
                elif intent[0] == 'enroll':
                    from pqsb_context import root_for_active
                    from pqsb_derive import account_id, encode_coordinates, wallet_tag
                    network, construction, profile, active_tag = intent[1:]
                    root = root_for_active()
                    try:
                        if ngu.hash.sha256s(root) != active_tag:
                            raise ValueError('active wallet changed during authentication')
                        coords = encode_coordinates(network, construction, profile,
                                                    account_id(self.uid, epoch), 'receive', 0)
                        tag = wallet_tag(root, coords)
                    finally:
                        blank_object(root)
                    state, _ = journal.enroll(prior.state if prior else {'accounts': [], 'vaults': []},
                                              self.uid, epoch, network, construction, profile, tag)
                else:
                    raise ValueError('unknown authority intent')
                journal.transition(self.backend, key, self.uid, old_epoch, epoch, state, prior=prior)
            self.normal = True
            self.reason = None
        except Exception:
            self.lock('PQSB authority locked')
        finally:
            blank_object(key)
            self.busy = False

    def current(self):
        import pqsb_journal as journal
        if self.busy or not self.normal:
            raise ValueError(self.reason or 'authentication in progress')
        _, epoch, blank = self.probe()
        if blank:
            raise ValueError('primary PIN required')
        key = self.key_provider(self.uid)
        try:
            return journal.load(self.backend, key, self.uid, epoch)
        except Exception:
            self.lock('PQSB authority locked')
            raise
        finally:
            blank_object(key)

    def prepare_state(self, state):
        # Trusted device code calls after validation/review/search. No export is
        # authorized until a new ordinary PIN login commits this frozen intent.
        import pqsb_journal as journal
        if self.pending is not None:
            raise ValueError('authority transition already prepared')
        prior = self.current()
        key = self.key_provider(self.uid)
        try:
            image = journal.seal_intent(state, key, self.uid, prior.epoch)
            from pqsb_context import root_for_active
            root = root_for_active()
            try:
                self.pending = ('state', image, ngu.hash.sha256s(root))
            finally:
                blank_object(root)
        finally:
            blank_object(key)

    def prepare_enrollment(self, network, construction, profile):
        from pqsb_context import root_for_active
        from pqsb_derive import encode_coordinates
        if self.busy or not self.normal or self.pending is not None:
            raise ValueError('normal authentication required')
        encode_coordinates(network, construction, profile, bytes(32), 'receive', 0)
        root = root_for_active()
        try:
            self.pending = ('enroll', network, construction, profile, ngu.hash.sha256s(root))
        finally:
            blank_object(root)

    def cancel(self):
        self.pending = None


def coordinator():
    global _instance
    if _instance is None:
        import machine
        import _pqsb_journal
        from pqsb_context import journal_key
        _instance = Coordinator(_pqsb_journal, machine.unique_id(), epoch_probe, journal_key)
    return _instance


def before(replacing_seed=False):
    try:
        return coordinator().before(replacing_seed)
    except Exception:
        # Simulator without an explicit journal model, or unavailable hardware:
        # ordinary wallet operation continues; no authority can be obtained.
        return None


def after(token, session, success):
    try:
        coordinator().after(token, session, success)
    except Exception:
        if _instance is not None:
            _instance.lock('PQSB authority unavailable')
            _instance.busy = False
