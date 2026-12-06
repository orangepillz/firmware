"""Trusted version/source checks; not a transport-accessible authorization API."""
from stash import blank_object
import pqsb_authority as authority
import pqsb_context as context


def signing_root(state, coordinates):
    # Invoke BEFORE any validation/search/commit/re-export. Actual wire parser
    # must independently validate protocol and coordinate versions agree.
    version = int.from_bytes(coordinates[:2],'big')
    if version != 1: raise ValueError('unsupported PQSB derivation version')
    authority.require_provenance(state)
    return context.root_for_active()


def allocated_public_purpose(state, wallet_id, role, index):
    import pqsb_journal as journal
    account = None
    for candidate in state['accounts']:
        if journal.wallet_id(candidate) == wallet_id:
            account = candidate
            break
    if account is None: raise ValueError('unknown account')
    authority.require_provenance(state)
    # This identifies already-issued public material; it never reissues a spent
    # or bound-change coordinate as a fresh destination on a fresh companion.
    record = None
    for candidate in state['vaults']:
        if (candidate['wallet_id'],candidate['role'],candidate['index']) == (wallet_id,role,index):
            record = candidate
            break
    if record is None or record['state'] != 0: raise ValueError('unused allocated vault required')
    root = signing_root(state,account['context']+bytes(9))
    try:
        import pqsb_derive as derive
        if derive.wallet_tag(root,account['context']+bytes(9)) != account['tag']:
            raise ValueError('account belongs to another active passphrase')
    finally:
        blank_object(root)
    return 'allocated'
