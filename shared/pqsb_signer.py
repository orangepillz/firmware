"""Q-only signing lifecycle. No transport may export uncommitted completion data.

The UI displays review() and supplies its exact binding to approve(). Native
search, independently checked completion and journal preparation remain internal.
A fresh ordinary PIN login commits the prepared intent; export reads only the
then-current authenticated journal. This module never broadcasts.
"""
import gc
import ngu
from stash import blank_object
import pqsb_context as context
import pqsb_authority as authority
import pqsb_journal as journal
import pqsb_derive as derive
import pqsb_psbt as wire
import pqsb_crypto as crypto
import pqsb_v2_policy as version_policy
from pqsb_wallet import _account, _wid

_active = None


def _network():
    import chains
    chain = chains.current_chain().ctype
    if chain == 'BTC': return 'main'
    if chain == 'XRT': return 'regtest'
    raise ValueError('PQSB supports mainnet and regtest only')


def _policy():
    from pincodes import pa
    if pa.hobbled_mode:
        raise ValueError('PQSB is unavailable under a spending policy')


def cancel_active():
    if _active is not None:
        _active.close()


class Signing:
    def __init__(self, raw):
        global _active
        if _active is not None:
            raise ValueError('another PQSB signing session is active')
        _policy()
        manager = authority.coordinator()
        if manager.pending is not None:
            raise ValueError('another authority transition is pending')
        if type(raw) is not bytes or len(raw) > wire.MAX_REQUEST_BYTES:
            raise ValueError('PQSB request exceeds device admission limit')
        self._version = wire.peek_version(raw)
        gc.collect()
        import _pqsb_engine
        # Reserve empty storage before validation allocates many small objects.
        # No secret inputs or search enter it until explicit approval below.
        self.engine = _pqsb_engine.reserve()
        self.scratch = None
        root = None
        try:
            self.scratch = bytearray(10000)
            self.network = _network()
            snapshot = manager.current()
            root = version_policy.signing_root(snapshot.state, self._version.to_bytes(2,'big'))
            self.request = wire.validate(raw, snapshot.state, root, self.network, scratch=self.scratch, expected_version=self.version)
            self.identity = bytearray(ngu.hash.sha256s(root))
            self.epoch = snapshot.epoch
            self.generation = context.generation()
        except BaseException:
            self.engine.clear(); self.engine = None
            self.scratch = None
            raise
        finally:
            blank_object(root)
        self.manager, self.phase = manager, 'review'
        self.wallet_id = self.request.wallet_id
        self.coordinates = self.request.coordinates
        self.binding = self.request.binding
        _active = self

    @property
    def version(self):
        return self._version

    def _context(self):
        _policy()
        if self.phase == 'closed' or _network() != self.network:
            raise ValueError('signing context changed')
        if self.coordinates[:2] != self.version.to_bytes(2,'big'):
            raise ValueError('operation coordinate version changed')
        root = version_policy.signing_root(self.manager.current().state, self.coordinates)
        if ngu.hash.sha256s(root) != self.identity or self.phase == 'closed':
            blank_object(root)
            self.close()
            raise ValueError('active BIP39 wallet changed')
        return root

    def review(self):
        if self.phase != 'review':
            raise ValueError('review stage required')
        req = self.request
        return dict(network=self.network, construction=derive.CONSTRUCTIONS[req.coordinates[3]],
                    profile=int.from_bytes(req.coordinates[4:6],'big'), wallet_id=req.wallet_id,
                    binding=req.binding, prevout=req.tx['prevout'], amount=req.amount, fee=req.fee,
                    outputs=[dict(v) for v in req.outputs],
                    one_time=True, replacement_supported=False)

    def approve(self, reviewed_binding):
        if self.phase != 'review' or reviewed_binding != self.binding:
            raise ValueError('explicit approval of this request is required')
        gc.collect()
        root = None
        material = None
        try:
            root = self._context()
            if self.manager.current().epoch != self.epoch or self.manager.pending is not None:
                raise ValueError('authority changed since review')
            if wire.request_binding(self.request.psbt) != self.binding:
                raise ValueError('request changed since review')
            material = derive.derive(root, self.coordinates)
            params = crypto.native_parameters(material,self.request.tx,self.request.amount,self.request.layout,
                scratch=self.scratch, output_data=memoryview(self.request.psbt.global_map[b'\x00'])[46:-4])
            gc.collect()
            self.engine.begin(params)
            del params
            self.phase = 'search'
        except BaseException:
            self.close()
            raise
        finally:
            if material is not None: material.close()
            blank_object(root)
            gc.collect()

    def step(self, units=64):
        if self.phase != 'search':
            raise ValueError('no active search')
        try:
            # No PBKDF or SE read in each bounded hot-loop slice. Central seed
            # switches increment generation and immediately clear this engine;
            # complete() revalidates the actual BIP39 context before any commit.
            _policy()
            if (context.generation() != self.generation or _network() != self.network
                    or not self.manager.normal):
                raise ValueError('signing context changed during search')
            progress = self.engine.step(units)
            if progress['status'] == 'exhausted':
                self.close()
            elif progress['status'] == 'done':
                self.phase = 'found'
            return progress
        except BaseException:
            self.close()
            raise

    def prepare_commit(self):
        """Verify and seal exact bytes, then discard search/request working state.

        Returns only the public binding; caller must now prompt for a fresh PIN.
        No signed bytes are returned before a verified journal commit.
        """
        if self.phase != 'found':
            raise ValueError('search completion required')
        root = None
        material = None
        try:
            root = self._context()
            claim = self.engine.result()  # Native result automatically scrubs arena.
            self.engine.clear(); self.engine = None
            gc.collect()
            snapshot = self.manager.current()
            if snapshot.epoch != self.epoch or self.manager.pending is not None:
                raise ValueError('authority changed during search')
            # Recheck ownership, funding and every approved field independently.
            # Keep one immutable wire snapshot, not both the old parsed request
            # and a second full Legacy layout while reconstructing it. The
            # originally approved binding remains separate and is checked below.
            raw = self.request.psbt.serialize()
            self.request = None
            gc.collect()
            req = wire.validate(raw, snapshot.state, root, self.network, scratch=self.scratch, expected_version=self.version)
            del raw
            if req.binding != self.binding:
                raise ValueError('request changed during search')
            gc.collect()
            material = derive.derive(root,self.coordinates)
            final = crypto.complete(material,req.tx,req.amount,claim,req.layout,scratch=self.scratch)
            material.close(); material = None
            self.scratch = None
            # Completion has independently verified every script and signature.
            # The wire finalizer needs only the approved maps and final unlocking
            # data; release duplicate raw transactions and symbolic layouts first.
            req.layout = None
            del claim
            final.pop('raw', None); final.pop('txid', None)
            gc.collect()
            if req.coordinates[3] == 0:
                unlocking = wire.compact(len(final['witness'])) + b''.join(
                    wire.compact(len(v)) + v for v in final['witness'])
            else:
                unlocking = final['script_sig']
            result = wire.finalized_psbt(req,final['tx'],unlocking)
            state = journal.authorize(snapshot.state,self.wallet_id,self.coordinates[38],
                                      int.from_bytes(self.coordinates[39:],'big'),self.binding,result)
            if req.change is not None:
                state = journal.reserve_change(state,self.wallet_id,req.change[38],
                                               int.from_bytes(req.change[39:],'big'),self.binding)
            # Drop all large construction/search buffers BEFORE sealing and PIN.
            blank_object(root); root = None
            self.request = None
            del req, final, unlocking, result, snapshot
            gc.collect()
            self.phase = 'awaiting-pin'
            self.manager.prepare_state(state)
            del state
            gc.collect()
            return self.binding
        except BaseException:
            self.close()
            raise
        finally:
            if material is not None: material.close()
            blank_object(root)

    def committed(self):
        if self.phase != 'awaiting-pin':
            raise ValueError('fresh PIN commit required')
        root = None
        try:
            root = self._context()
        finally:
            blank_object(root)
        snapshot = self.manager.current()
        if snapshot.epoch <= self.epoch:
            raise ValueError('fresh PIN commit not completed')
        for vault in snapshot.state['vaults']:
            if (vault['wallet_id'],vault['role'],vault['index']) == (self.wallet_id,self.coordinates[38],int.from_bytes(self.coordinates[39:],'big')):
                if vault['state'] == 1 and vault['request_hash'] == self.binding:
                    self.phase = 'committed'
                    return True
        raise ValueError('authorized result was not committed')

    def close(self):
        global _active
        if self.engine is not None:
            self.engine.clear(); self.engine = None
        if self.phase == 'awaiting-pin':
            self.manager.cancel()
        self.request = None
        self.scratch = None
        blank_object(self.identity)
        self.phase = 'closed'
        if _active is self:
            _active = None
        gc.collect()


def export(wallet_id, role, index, file_type='P'):
    """Export only a committed exact result; seed/chain status alone never permits it."""
    _policy()
    wid = _wid(wallet_id)
    if type(role) is not int or role not in (0,1) or type(index) is not int or not 0 <= index < 1 << 64:
        raise ValueError('invalid vault coordinate')
    if file_type not in ('P','T'):
        raise ValueError('result file type must be P or T')
    snapshot = authority.coordinator().current()
    account = None
    for candidate in snapshot.state['accounts']:
        if journal.wallet_id(candidate) == wid:
            account = candidate
            break
    if account is None:
        raise ValueError('wallet is not enrolled in current authority history')
    root = version_policy.signing_root(snapshot.state, account['context'] + bytes(9))
    try:
        account = _account(snapshot.state,wid,root)
        if derive.NETWORKS[account['context'][2]] != _network():
            raise ValueError('wrong active network')
    finally:
        blank_object(root)
    result = journal.result(snapshot,wid,role,index)
    if wire.peek_version(result, maximum=wire.MAX_BYTES) != int.from_bytes(account['context'][:2],'big'):
        raise ValueError('journal result protocol mismatch')
    if file_type == 'P': return result
    psbt = wire.PSBT.parse(result)
    if psbt.global_map.get(wire.proprietary(5)) != b'\x01':
        raise ValueError('journal result is not finalized')
    tx = wire.parse_unsigned(psbt.global_map[b'\x00'])
    inp = psbt.inputs[0]
    if account['context'][3] == 0:
        reader = wire.Reader(inp[b'\x08'])
        count = reader.number()
        if count > 100: raise ValueError('final witness count')
        witness = [reader.blob(10000) for _ in range(count)]
        reader.end()
        return crypto.serialize(tx,witness=witness)
    return crypto.serialize(tx,script_sig=inp[b'\x07'])
