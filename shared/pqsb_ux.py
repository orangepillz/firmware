"""Q-only PQSB review and transport UI. Authority remains in the coordinator.

Search pause is RAM-only. No signed data is available here before a fresh normal
PIN transition and a verified journal commit. This UI never broadcasts.
"""
import gc
from ubinascii import hexlify, unhexlify
from ux import ux_show_story
from charcodes import KEY_CANCEL, KEY_ENTER


def _hex(value):
    return hexlify(value).decode()


async def _confirm(text, title='PQSB'):
    return await ux_show_story(text, title=title) == 'y'


async def _choose(title, labels):
    # At most eight choices per page; no unbounded menu object graph.
    page = 0
    while labels:
        start = page * 8
        rows = ['%d: %s' % (i+1, value) for i, value in enumerate(labels[start:start+8])]
        if start: rows.append('0: Previous page')
        if start+8 < len(labels): rows.append('9: Next page')
        ch = await ux_show_story('\n\n'.join(rows), title=title, escape='0123456789')
        if ch == 'x': return None
        if ch == '0' and start: page -= 1
        elif ch == '9' and start+8 < len(labels): page += 1
        elif ch in '12345678' and start+int(ch)-1 < len(labels):
            return start+int(ch)-1
    return None


def _guard():
    import version
    from pincodes import pa
    import pqsb_signer
    if not version.has_qwerty or pa.hobbled_mode:
        raise ValueError('PQSB requires an unrestricted Q wallet')
    return pqsb_signer._network()


def _manager():
    from pqsb_authority import coordinator
    return coordinator()


async def fresh_pin():
    """One ordinary login attempt; cancellation never retries a consumed intent."""
    import pincodes
    from pincodes import pa
    from login import LoginUX
    from glob import dis, settings
    from callgate import show_logout
    manager = _manager()
    intent = manager.pending
    if intent is None: raise ValueError('no PQSB authorization prepared')
    success = False
    attempted = False
    login = LoginUX(randomize=settings.get('rngk', 0), kill_btn=settings.get('kbtn', None))
    pin = None
    try:
        if not pa.attempts_left:
            await login.we_are_ewaste(pa.num_fails)
            return False
        if pa.num_fails:
            login.footer = '%d failures, %d tries left' % (pa.num_fails, pa.attempts_left)
        pin = await login.interact()
        if pin is None: return False
        if pa.num_fails > 3:
            await login.confirm_attempt(pa.attempts_left, pin)
        if manager.pending is not intent:
            raise ValueError('PQSB authorization changed during PIN entry')
        intent = None
        dis.fullscreen('Authorizing PQSB...')
        attempted = True
        try:
            pa.setup(pin)
            dis.busy_bar(True)
            ok = pa.login()
        except RuntimeError as exc:
            code = exc.args[-1] if exc.args else None
            if code == pincodes.EPIN_I_AM_BRICK:
                await login.we_are_ewaste(pa.num_fails)
                return False
            # Match the ordinary login failure accounting for AUTH_FAIL only.
            if code != pincodes.EPIN_AUTH_FAIL:
                raise
            ok = False
        finally:
            pin = None
            dis.busy_bar(False)
        if not ok:
            pa.num_fails += 1
            pa.attempts_left -= 1
            if not pa.attempts_left:
                await login.we_are_ewaste(pa.num_fails)
            else:
                await ux_show_story('%d attempts left. PQSB authorization canceled.\n\n'
                    'Logging out; sign in normally before trying again.' % pa.attempts_left,
                    title='WRONG PIN')
            return False
        # A successful SE login is insufficient if journal carry/commit failed.
        manager.current()
        success = True
        return True
    finally:
        pin = None
        login.pin = ''
        login.pin_prefix = None
        intent = None
        gc.collect()
        if not success:
            manager.cancel()
            # setup/login may have invalidated the ordinary authenticated session.
            if attempted: show_logout()


async def _save(raw, kind):
    from files import CardSlot
    ext = {'J': 'json', 'P': 'psbt', 'T': 'txn'}[kind]
    with CardSlot() as card:
        path, name = card.pick_filename('pqsb.' + ext)
        with card.open(path, 'wb') as fd:
            if fd.write(raw) != len(raw): raise OSError('incomplete PQSB write')
        # Read back in bounded pieces, including exact EOF.
        with card.open(path, 'rb') as fd:
            for offset in range(0, len(raw), 512):
                if fd.read(512) != raw[offset:offset+512]:
                    raise OSError('PQSB file readback failed')
            if fd.read(1): raise OSError('PQSB file length changed')
    await ux_show_story('Saved and read back:\n\n' + name, title='PQSB file')


async def _output(raw, kind, label):
    import pqsb_transport
    while True:
        choice = await _choose(label, ['Show BBQr', 'Save to microSD'])
        if choice is None: return
        if choice == 0: await pqsb_transport.display(raw, kind, label)
        else: await _save(raw, kind)


async def _read_request():
    choice = await _choose('PQSB request', ['Scan BBQr PSBT', 'Read microSD PSBT'])
    if choice is None: return None
    if choice == 0:
        from pqsb_transport import scan_request
        return await scan_request()
    from actions import file_picker
    from files import CardSlot
    from pqsb_psbt import MAX_REQUEST_BYTES
    path = await file_picker(suffix='.psbt', min_size=6, max_size=MAX_REQUEST_BYTES)
    if not path: return None
    with CardSlot(readonly=True) as card:
        with card.open(path, 'rb') as fd:
            raw = fd.read(MAX_REQUEST_BYTES+1)
    if len(raw) > MAX_REQUEST_BYTES or not raw.startswith(b'psbt\xff'):
        raise ValueError('expected bounded binary PSBT')
    return bytes(raw)


def _identity(account):
    version = account.get('derivation_version')
    recovery = ('\n\nDerivation v1: public metadata required for recovery.' if version == 1 else
                '\n\nDerivation v2: seed/passphrase-only discovery. Spending requires trusted signing history.'
                if version == 2 else '')
    return ('Network: %s\nConstruction: %s\nProfile: %d\n\nWallet ID:\n%s' %
            (account['network'], account['construction'], account['profile'], account['wallet_id'])) + recovery


def _script_label(script):
    import chains
    import ngu
    # The ordinary renderer includes unknown scripts in its error string. A
    # near-10 KiB Legacy script must not allocate that large exception merely
    # to select its fingerprint display.
    if len(script) not in (22, 23, 25, 34):
        # Bare Legacy PQSB has no payment address. Never present a hash as one.
        return 'Bare PQSB script (no address)\nSHA256:\n' + _hex(ngu.hash.sha256s(script))
    return chains.current_chain().render_address(script)


async def _review(operation):
    review = operation.review()
    header = dict(review)
    header['wallet_id'] = _hex(review['wallet_id'])
    header['derivation_version'] = getattr(operation, 'version', 1)
    if not await _confirm(_identity(header) + '\n\nProfile numbers describe classical work '
            'parameters, not guaranteed quantum security.\n\nOne-time vault: no replacement '
            'or second payment. Search pause lasts only until exit or power loss.', 'PQSB review'):
        return False
    prevout = review['prevout']
    if not await _confirm('Input: %s:%d\n\nInput amount: %d sats\nFee: %d sats\n\n'
            'Request binding:\n%s' % (_hex(bytes(reversed(prevout[:32]))), int.from_bytes(prevout[32:], 'little'),
            review['amount'], review['fee'], _hex(review['binding'])), 'PQSB input'):
        return False
    for output in review['outputs']:
        if not await _confirm('Output %d\n%s\n%d sats\n\n%s' %
                (output['index']+1, 'Verified PQSB change' if output['kind'] == 'pqsb-change'
                 else 'Recipient', output['amount'], _script_label(output['script'])), 'Verify output'):
            return False
    return await _confirm('All outputs and the fee reviewed. Start the one-time signing search?\n\n'
                          'No result will be exported until a fresh PIN commits it.', 'Approve PQSB')


async def _search(operation):
    from ux import ux_poll_key
    from glob import dis
    from uasyncio import sleep_ms
    from utime import ticks_ms, ticks_diff
    paused, last, nonce = False, None, 0
    while True:
        ch = ux_poll_key()
        if ch == KEY_CANCEL: return False
        if ch in ('p', 'P'): paused = not paused
        if operation.phase == 'closed': return False
        if not paused:
            progress = operation.step(64)
            nonce = progress.get('nonce', nonce)
            if progress['status'] == 'done': return True
            if progress['status'] == 'exhausted':
                raise ValueError('finite search exhausted; no signature authorized')
        now = ticks_ms()
        if last is None or ticks_diff(now, last) >= 200:
            dis.fullscreen('PQSB paused' if paused else 'PQSB searching',
                           line2=('P: resume' if paused else 'P: pause') + ' / nonce %d' % nonce,
                           line3='CANCEL: discard search')
            last = now
        await sleep_ms(20 if paused else 0)


async def sign_request():
    import pqsb_signer
    _guard()
    raw = await _read_request()
    if raw is None: return
    operation = None
    try:
        gc.collect()
        operation = pqsb_signer.Signing(raw)
        raw = None
        if not await _review(operation): return
        operation.approve(operation.binding)
        if not await _search(operation): return
        operation.prepare_commit()
        if not await fresh_pin(): return
        operation.committed()
        wid = _hex(operation.wallet_id)
        role, index = operation.coordinates[38], int.from_bytes(operation.coordinates[39:], 'big')
        operation.close(); operation = None
        await _result(wid, role, index)
    finally:
        raw = None
        if operation is not None: operation.close()
        gc.collect()


async def _result(wid, role, index):
    import pqsb_signer
    while True:
        choice = await _choose('Committed result', ['Signed PSBT (P)', 'Final transaction (T)'])
        if choice is None: return
        kind = 'P' if choice == 0 else 'T'
        raw = pqsb_signer.export(wid, role, index, kind)
        try: await _output(raw, kind, 'PQSB ' + kind)
        finally:
            raw = None
            gc.collect()


def _records(wid):
    binary = unhexlify(wid)
    return [dict(role=v['role'], index=v['index'], state=v['state'])
            for v in _manager().current().state['vaults'] if v['wallet_id'] == binary]


async def _public(account, role, index):
    # Derive/build separately from JSON export; never retain material with its hex copy.
    import pqsb_derive as derive
    import pqsb_context as context
    from pqsb_script import build
    from stash import blank_object
    from pqsb_wallet import export_batch, _account, _wid, _root
    root, material = None, None
    record = next(v for v in _records(account['wallet_id'])
                  if v['role'] == (0 if role == 'receive' else 1) and v['index'] == index)
    warning = ('Already signed or reserved: DO NOT FUND AGAIN.\n\n' if record['state'] else '')
    try:
        if _guard() != account['network']: raise ValueError('active network changed')
        state = _manager().current().state
        root = _root(state, _wid(account['wallet_id']))
        _account(state, _wid(account['wallet_id']), root)
        coords = derive.encode_coordinates(account['network'], account['construction'],
            account['profile'], unhexlify(account['account']), role, index,
            version=account.get('derivation_version', 1))
        material = derive.derive(root, coords)
        layout = build(material)
        destination = _script_label(layout.script_pubkey)
        del layout
    finally:
        if material is not None: material.close()
        blank_object(root)
    material = root = None
    gc.collect()
    if not await _confirm(warning + _identity(account) + '\n\n%s index %d\n\n%s\n\n'
            'Compare this identity and destination with the companion before funding.' %
            (role, index, destination), 'Verify public vault'): return
    import ujson
    batch = export_batch(account['wallet_id'], role, [index])
    raw = ujson.dumps(batch).encode()
    del batch
    gc.collect()
    try: await _output(raw, 'J', 'PQSB public vault')
    finally:
        raw = None
        gc.collect()


async def _account_menu(account):
    import pqsb_wallet as wallet
    while True:
        _guard()
        choice = await _choose('PQSB account', ['Identity', 'Allocate receive', 'Allocate change',
                                              'Re-export public vault', 'Re-export signed result'])
        if choice is None: return
        if choice == 0:
            await ux_show_story(_identity(account), title='PQSB identity')
        elif choice in (1, 2):
            role = 'receive' if choice == 1 else 'change'
            if not await _confirm(_identity(account) + '\n\nAllocate one fresh %s vault?\n\n'
                    'Allocation is permanent, even if never funded. Fresh PIN required.' % role): continue
            manager = _manager()
            try:
                indices = wallet.prepare_allocate(account['wallet_id'], role, 1)
                if not await fresh_pin(): continue
                await _public(account, role, indices[0])
            finally: manager.cancel()
        else:
            records = _records(account['wallet_id'])
            if choice == 4: records = [v for v in records if v['state'] == 1]
            if not records:
                await ux_show_story('No committed records of this type.', title='PQSB')
                continue
            selected = await _choose('Select vault', ['%s %d%s' %
                ('receive' if v['role'] == 0 else 'change', v['index'],
                 ' (signed)' if v['state'] == 1 else '') for v in records])
            if selected is None: continue
            record = records[selected]
            if choice == 4:
                await _result(account['wallet_id'], record['role'], record['index'])
            else:
                await _public(account, 'receive' if record['role'] == 0 else 'change', record['index'])


async def _enroll():
    import pqsb_derive as derive
    network = _guard()
    choice = await _choose('PQSB construction', ['SegWit pins', 'Legacy bare script'])
    if choice is None: return
    construction = derive.CONSTRUCTIONS[choice]
    profiles = sorted(derive.SEGWIT if choice == 0 else derive.LEGACY)
    selected = await _choose('Classical profile', [str(p) for p in profiles])
    if selected is None: return
    profile = profiles[selected]
    if not await _confirm('Enroll %s / %s / %d?\n\nProfile numbers describe classical work '
            'parameters, not guaranteed quantum security.\n\nVersion 2: seed/passphrase-only '
            'discovery. Signing still requires this device\'s trusted history. Only wallets '
            'generated with fresh Q entropy and sealed provenance can enroll. Imported or '
            'restored seeds use Discover funds. Fresh PIN creates the next sequential account.' %
            (network, construction, profile)):
        return
    manager = _manager()
    import pqsb_journal as journal
    if not journal.is_erased(manager.backend):
        if len(manager.current().state['accounts']) >= journal.MAX_ACCOUNTS:
            raise ValueError('PQSB account capacity reached')
    try:
        manager.prepare_enrollment(network, construction, profile, version=2)
        if await fresh_pin():
            await ux_show_story('Account committed. Open Accounts to verify its full identity '
                                'and allocate a public vault.', title='PQSB enrolled')
    finally: manager.cancel()


async def main(*_):
    import pqsb_journal as journal
    import pqsb_wallet as wallet
    while True:
        try:
            network = _guard()
            manager = _manager()
            # Discovery must remain reachable even if old/missing authority is
            # locked. Its dedicated fresh-PIN barrier grants no signing rights.
            choice = await _choose('PQSB (' + network + ')',
                ['Accounts', 'Enroll account', 'Sign request', 'Discover funds'])
            if choice is None: return
            if choice == 3:
                from pqsb_discovery_ux import run
                from pqsb_provenance_ux import before_discovery
                await run(before_discovery)
                continue
            if not manager.normal: raise ValueError(manager.reason or 'normal login required')
            erased = journal.is_erased(manager.backend)
            if not erased: manager.current()
            if choice == 1: await _enroll()
            elif choice == 2: await sign_request()
            else:
                accounts = [] if erased else [a for a in wallet.accounts() if a['network'] == network]
                if not accounts:
                    await ux_show_story('No accounts for this active BIP39 wallet and network. '
                                        'Choose Enroll account to create one.', title='PQSB accounts')
                    continue
                selected = await _choose('PQSB accounts', ['v%d %s %d %s' %
                    (a['derivation_version'], a['construction'], a['profile'], a['wallet_id'][:8]) for a in accounts])
                if selected is not None: await _account_menu(accounts[selected])
        except Exception as exc:
            from exceptions import AbortInteraction
            if isinstance(exc, AbortInteraction): raise
            _manager().cancel()
            await ux_show_story(str(exc), title='PQSB unavailable')
            return
