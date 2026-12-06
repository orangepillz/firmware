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


def _primary(session, allow_passphrase=True):
    if (not session.is_successful() or session.is_secondary or session.is_deltamode()
            or session.get_tc_values() != (0,0) or session.hobbled_mode
            or (not allow_passphrase and bool(session.tmp_value))):
        raise ValueError('normal primary provenance session required')


def _root(version):
    from pqsb_context import root_for_active
    return root_for_active() if version == 1 else root_for_active(version=version)


def _source():
    from pqsb_context import primary_source_binding
    return primary_source_binding()


def require_v2(state):
    # Trusted device-only precondition for enrollment, allocation and signing.
    from pincodes import pa
    from pqsb_context import source_matches_primary
    _primary(pa)
    provenance = state.get('provenance')
    if provenance is None or not source_matches_primary():
        raise ValueError('v2 discovery only: trusted primary-source provenance missing')
    source = _source()
    try:
        if bytes(source) != provenance['source']:
            raise ValueError('v2 provenance belongs to another primary source')
    finally:
        blank_object(source)


def _touches_v2(old, new):
    if old.get('provenance') != new.get('provenance'): return True
    owners = {a['context']+a['tag']: a for a in old['accounts']}
    import pqsb_journal as journal
    v2 = set()
    for a in new['accounts']:
        if a['context'][:2] == b'\x00\x02':
            v2.add(journal.wallet_id(a))
            if owners.get(a['context']+a['tag']) != a: return True
    previous = {(v['wallet_id'],v['role'],v['index']):v for v in old['vaults']}
    return any(v['wallet_id'] in v2 and previous.get((v['wallet_id'],v['role'],v['index'])) != v
               for v in new['vaults'])


def _discovery_binding(request):
    from pqsb_discovery import validate_request
    from pqsb_derive import encode_coordinates, enumerable_account
    value = validate_request(request)
    coords = encode_coordinates(value['network'],value['construction'],value['profile'],
        enumerable_account(int(value['account_index'])),value['role'],int(value['start']),version=2)
    return ngu.hash.sha256s(b'COLDCARD-PQSB/DISCOVERY-GRANT\0'+coords+value['count'].to_bytes(2,'big'))


class DiscoveryGrant:
    """Context-bound PUBLIC discovery session; never spend/allocation authority."""
    def __init__(self, owner, epoch, active, source, generation, binding):
        self.owner,self.epoch,self.active,self.source,self.generation,self.binding = owner,epoch,active,source,generation,binding
        self.state = 'ready'

    def start(self, request):
        if self.state not in ('ready','idle'): raise ValueError('discovery interval already running or closed')
        if self.state == 'idle': self.binding = _discovery_binding(request)
        self.state = 'running'
        self.check(request)

    def finish(self, request):
        # A bulk UI may review/start another interval under this same session.
        self.check(request)
        self.state,self.binding = 'idle',None

    def check(self, request):
        import pqsb_context as context
        from pincodes import pa
        root = source = None
        try:
            if self.state != 'running' or self.owner.discovery_grant is not self:
                raise ValueError('active discovery grant required')
            _primary(pa)
            counter,epoch,blank = self.owner.probe()
            if blank or epoch != self.epoch or counter != epoch or context.generation() != self.generation:
                raise ValueError('discovery authentication/context changed')
            if _discovery_binding(request) != self.binding: raise ValueError('discovery range changed')
            root = _root(2)
            if ngu.hash.sha256s(root) != self.active: raise ValueError('active discovery root changed')
            source = context.active_source_binding()
            if bytes(source) != self.source: raise ValueError('active discovery source changed')
        except BaseException:
            self.close()
            raise
        finally:
            blank_object(root); blank_object(source)

    def close(self):
        if self.owner.discovery_grant is self: self.owner.discovery_grant = None
        self.state = 'closed'
        self.active = self.source = self.binding = None


class Coordinator:
    def __init__(self, backend, uid, probe, key_provider):
        if len(uid) != 12:
            raise ValueError('PQSB device identity')
        self.backend, self.uid = backend, bytes(uid)
        self.probe, self.key_provider = probe, key_provider
        self.pending = None
        self.discovery_grant = None
        self.busy = False
        self.normal = False
        self.reason = 'authentication required'

    def lock(self, reason):
        if self.discovery_grant is not None: self.discovery_grant.close()
        self.normal = False
        self.pending = None
        self.reason = reason

    def before(self, replacing_seed=False):
        # Freeze before the SE mutation, even when the MAC key is unavailable.
        import pqsb_journal as journal
        if self.busy:
            self.lock('nested authentication')
            return None
        if self.discovery_grant is not None: self.discovery_grant.close()
        self.busy = True
        intent, self.pending = self.pending, None
        self.normal = False
        try:
            counter, epoch, blank = self.probe()
            erased = journal.is_erased(self.backend)
            if intent is not None and intent[0] == 'provision' and not erased:
                raise ValueError('fresh provenance history is no longer erased')
            try:
                frozen = None if erased else journal.freeze(self.backend,self.uid,epoch)
            except journal.Locked:
                if intent is None or intent[0] != 'discovery': raise
                frozen = None  # Readonly barrier may consume epoch despite lost history.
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
            if intent is not None and intent[0] == 'discovery':
                self._finish_discovery(token,session,epoch)
                return
            key = self.key_provider(self.uid)
            prior = None if frozen is None else journal.authenticate(frozen, key, self.uid, old_epoch)
            if intent is None:
                if prior is not None:
                    journal.transition(self.backend, key, self.uid, old_epoch, epoch,
                                       prior.state, prior=prior)
            else:
                if intent[0] == 'provision':
                    from pincodes import pa
                    _primary(pa,allow_passphrase=False)
                    if frozen is not None or prior is not None or not journal.is_erased(self.backend) or intent[2] != old_epoch:
                        raise ValueError('fresh provenance requires unchanged erased history')
                    source = _source()
                    try:
                        if bytes(source) != intent[1]: raise ValueError('fresh primary source changed')
                    finally:
                        blank_object(source)
                    state = journal.provision(intent[1],epoch)
                elif intent[0] == 'state':
                    if prior is None:
                        raise ValueError('authority history missing')
                    version = intent[3]
                    if version == 2: require_v2(prior.state)
                    root = _root(version)
                    try:
                        if ngu.hash.sha256s(root) != intent[2]:
                            raise ValueError('active wallet changed during authentication')
                    finally:
                        blank_object(root)
                    state = journal.open_intent(intent[1], key, self.uid, old_epoch)
                elif intent[0] == 'enroll-v2':
                    if prior is None: raise ValueError('v2 trusted history missing')
                    require_v2(prior.state)
                    network, construction, profile, index, namespace, active_tag = intent[1:]
                    from pqsb_derive import encode_coordinates, enumerable_account, wallet_tag
                    root = _root(2)
                    try:
                        if ngu.hash.sha256s(root) != active_tag: raise ValueError('active wallet changed')
                        zero = encode_coordinates(network,construction,profile,enumerable_account(0),'receive',0,version=2)
                        if wallet_tag(root,zero) != namespace: raise ValueError('namespace changed')
                        coords = encode_coordinates(network,construction,profile,enumerable_account(index),'receive',0,version=2)
                        tag = wallet_tag(root,coords)
                    finally:
                        blank_object(root)
                    state,_ = journal.enroll_v2(prior.state,self.uid,epoch,network,construction,profile,index,tag,namespace)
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

    def prepare_discovery(self, request):
        # No current() dependency: replacement/missing/stale history is supported
        # ONLY for this epoch barrier and never becomes new spending authority.
        from pincodes import pa
        import pqsb_context as context
        _primary(pa)
        if self.busy or self.pending is not None: raise ValueError('authentication already pending')
        if self.discovery_grant is not None: self.discovery_grant.close()
        root = source = None
        try:
            root = _root(2)
            source = context.active_source_binding()
            counter,epoch,blank = self.probe()
            if blank: raise ValueError('primary PIN required')
            self.pending = ('discovery',ngu.hash.sha256s(root),bytes(source),context.generation(),epoch,
                            _discovery_binding(request))
        finally:
            blank_object(root); blank_object(source)

    def _finish_discovery(self, token, session, epoch):
        import pqsb_context as context
        import pqsb_journal as journal
        _primary(session)
        old_epoch,blank,frozen,intent,replacing = token
        _,active,source_binding,generation,prepared_epoch,binding = intent
        if replacing or prepared_epoch != old_epoch or context.generation() != generation:
            raise ValueError('discovery epoch/context changed')
        root = source = key = None
        try:
            root = _root(2)
            if ngu.hash.sha256s(root) != active: raise ValueError('active discovery root changed')
            source = context.active_source_binding()
            if bytes(source) != source_binding: raise ValueError('active discovery source changed')
            prior = None
            if frozen is not None:
                try:
                    key = self.key_provider(self.uid)
                    prior = journal.authenticate(frozen,key,self.uid,old_epoch)
                except (ValueError,journal.Locked):
                    prior = None
            if prior is not None:
                state = prior.state
                if 'provenance' in state:
                    # Freeze original installation globally, even if currently
                    # discovering another temporary BIP39 source/passphrase.
                    state = journal.freeze_allocations(state)
                journal.transition(self.backend,key,self.uid,old_epoch,epoch,state,prior=prior)
                self.normal,self.reason = True,None
            else:
                # Successful primary login invalidates any hidden old-epoch
                # snapshot. Do NOT create even an empty authenticated journal.
                self.normal,self.reason = False,'discovery only: trusted authority history missing'
            self.discovery_grant = DiscoveryGrant(self,epoch,active,source_binding,generation,binding)
        finally:
            blank_object(root); blank_object(source); blank_object(key)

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
            version = 2 if _touches_v2(prior.state,state) else 1
            if version == 2: require_v2(prior.state)
            root = _root(version)
            try:
                self.pending = ('state', image, ngu.hash.sha256s(root), version)
            finally:
                blank_object(root)
        finally:
            blank_object(key)

    def prepare_enrollment(self, network, construction, profile, version=1):
        from pqsb_context import root_for_active
        from pqsb_derive import encode_coordinates
        if self.busy or not self.normal or self.pending is not None:
            raise ValueError('normal authentication required')
        if type(version) is not int or version not in (1,2): raise ValueError('unsupported derivation version')
        encode_coordinates(network, construction, profile, bytes(32), 'receive', 0, version=version)
        if version == 2:
            prior = self.current()
            require_v2(prior.state)
            if prior.state['provenance']['allocation_frozen']: raise ValueError('v2 allocation frozen')
            root = _root(2)
            from pqsb_derive import wallet_tag
            try:
                zero = encode_coordinates(network,construction,profile,bytes(32),'receive',0,version=2)
                namespace = wallet_tag(root,zero)
                group = zero[2:6] + namespace
                accounts = [a for a in prior.state['accounts'] if a['context'][:2] == b'\x00\x02'
                            and a['context'][2:6]+a['namespace_tag'] == group]
                index = len(accounts)
                if index >= 8 or len(prior.state['accounts']) >= 8: raise ValueError('account capacity')
                self.pending = ('enroll-v2',network,construction,profile,index,namespace,ngu.hash.sha256s(root))
                return index
            finally:
                blank_object(root)
        root = root_for_active()
        try:
            self.pending = ('enroll', network, construction, profile, ngu.hash.sha256s(root))
        finally:
            blank_object(root)

    def _prepare_generated_seed(self, expected):
        """ONLY seed.make_new_wallet after fresh HW generation, approval and commit.

        Internal trusted call graph, not a Python sandbox capability. Never expose
        this method via transport or invoke it from generic seed import/restore.
        """
        from pincodes import pa
        import pqsb_context as context
        import pqsb_journal as journal
        _primary(pa,allow_passphrase=False)
        if self.busy or not self.normal or self.pending is not None or not journal.is_erased(self.backend):
            raise ValueError('fresh provenance requires normal authentication and erased history')
        if type(expected) not in (bytes,bytearray) or len(expected) != 72 or expected[0] not in (0x80,0x82):
            raise ValueError('fresh 12/24-word expected encoding required')
        actual = source = None
        try:
            actual = pa.fetch(bypass_tmp=True)
            if actual != expected: raise ValueError('approved fresh seed differs from installed primary')
            source = context._source_binding(expected)
            counter,epoch,blank = self.probe()
            if blank or counter != epoch: raise ValueError('fresh primary authentication required')
            self.pending = ('provision',bytes(source),epoch)
        finally:
            blank_object(actual); blank_object(source)

    def prepare_discovery_freeze(self):
        import pqsb_journal as journal
        prior = self.current()
        require_v2(prior.state)
        if prior.state['provenance']['allocation_frozen']: return False
        self.prepare_state(journal.freeze_allocations(prior.state))
        return True

    def cancel(self):
        self.pending = None
        if self.discovery_grant is not None: self.discovery_grant.close()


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
