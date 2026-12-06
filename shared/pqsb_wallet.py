"""Trusted Q-only PQSB account/allocation/public-export facade.

No authority is imported from a host. Enrollment is prepared by the coordinator;
allocation is only an intent until a fresh ordinary PIN login commits it. Public
export is bounded to already committed journal coordinates and does not disclose
scalars, auxiliary openings, cosigner secrets or stored spend results.
"""
from ubinascii import hexlify, unhexlify
from stash import blank_object
from pqsb_authority import coordinator
from pqsb_context import root_for_active
import pqsb_derive as derive
import pqsb_journal as journal


def _wid(value):
    if type(value) is bytes and len(value) == 32:
        return value
    if type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value):
        return unhexlify(value)
    raise ValueError('full canonical wallet identity required')


def _role(value):
    if type(value) is not str or value not in derive.ROLES:
        raise ValueError('invalid vault role')
    return derive.ROLES.index(value)


def _same(left, right):
    if len(left) != len(right):
        return False
    diff = 0
    for a, b in zip(left, right):
        diff |= a ^ b
    return not diff


def _owned(account, root):
    tag = derive.wallet_tag(root, account['context'] + bytes(9))
    return _same(tag, account['tag'])


def _account(state, wid, root):
    for account in state['accounts']:
        if _same(journal.wallet_id(account), wid):
            if not _owned(account, root):
                raise ValueError('wallet does not belong to active BIP39 context')
            return account
    raise ValueError('wallet is not enrolled in current authority history')


def _root(state, wid):
    account = None
    for candidate in state['accounts']:
        if journal.wallet_id(candidate) == wid:
            account = candidate
            break
    if account is None: raise ValueError('wallet is not enrolled in current authority history')
    if account['context'][:2] == b'\x00\x01': return root_for_active()
    from pqsb_v2_policy import signing_root
    return signing_root(state, account['context'] + bytes(9))


def accounts():
    """List only accounts owned by the active BIP39 context; no balance claim."""
    state = coordinator().current().state
    root = None
    try:
        result = []
        for account in state['accounts']:
            blank_object(root)
            root = _root(state, journal.wallet_id(account))
            if not _owned(account, root):
                continue
            network, construction, profile, namespace, _, _ = derive._coordinates(account['context'] + bytes(9))
            result.append(dict(wallet_id=hexlify(journal.wallet_id(account)).decode(),
                               network=network, construction=construction, profile=profile,
                               account=hexlify(namespace).decode(), wallet_tag=hexlify(account['tag']).decode(),
                               derivation_version=int.from_bytes(account['context'][:2], 'big'),
                               allocated_receive=account['next_receive'], allocated_change=account['next_change']))
        return result
    finally:
        blank_object(root)


def prepare_allocate(wallet_id, role, count=1):
    """Freeze an allocation candidate; return intended indices, NOT export authority.

    Caller must review the intent and complete a fresh normal PIN login through
    the coordinator before export_batch can return these indices.
    """
    wid, role_code = _wid(wallet_id), _role(role)
    if type(count) is not int or not 1 <= count <= journal.MAX_VAULTS:
        raise ValueError('allocation count out of bounds')
    manager = coordinator()
    if manager.pending is not None or manager.busy:
        raise ValueError('another authority transition is pending')
    state = manager.current().state
    root = _root(state, wid)
    try:
        _account(state, wid, root)
        candidate, indices = journal.allocate(state, wid, role_code, count)
        manager.prepare_state(candidate)
        return indices
    finally:
        blank_object(root)


def export_batch(wallet_id, role, indices):
    """Read-only exact regeneration of a finite already allocated public batch."""
    wid, role_code = _wid(wallet_id), _role(role)
    if type(indices) not in (list, tuple) or not 1 <= len(indices) <= journal.MAX_VAULTS:
        raise ValueError('public export count out of bounds')
    if any(type(i) is not int or not 0 <= i < (1 << 64) for i in indices):
        raise ValueError('invalid export index')
    if len(set(indices)) != len(indices):
        raise ValueError('duplicate export index')
    # A stable canonical ordering makes re-export independent of UI selection order.
    ordered = sorted(indices)
    state = coordinator().current().state
    root = _root(state, wid)
    try:
        account = _account(state, wid, root)
        allocated = {v['index'] for v in state['vaults'] if v['wallet_id'] == wid and v['role'] == role_code}
        if any(i not in allocated for i in ordered):
            raise ValueError('vault index has not been committed by fresh PIN authentication')
        result = None
        for index in ordered:
            purpose = None
            if account['context'][:2] == b'\x00\x02':
                from pqsb_v2_policy import allocated_public_purpose
                purpose = allocated_public_purpose(state, wid, role_code, index)
            material = derive.derive(root, account['context'] + bytes((role_code,)) + index.to_bytes(8, 'big'))
            try:
                batch = material.public_batch(purpose=purpose) if purpose else material.public_batch()
                if _wid(batch['wallet_id']) != wid:
                    raise ValueError('derived public identity differs from enrolled wallet')
                if result is None:
                    result = batch
                else:
                    result['vaults'].extend(batch['vaults'])
            finally:
                material.close()
        return result
    finally:
        blank_object(root)
