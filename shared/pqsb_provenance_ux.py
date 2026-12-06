"""Dedicated discovery PIN barrier. Never weakens ordinary fresh_pin()."""

async def before_discovery(request):
    from ux import ux_show_story
    from pqsb_authority import coordinator
    if await ux_show_story('DISCOVERY ONLY\n\nA fresh primary PIN login is required. If this '
            'device has trusted v2 authority, all future v2 enrollment/allocation will be '
            'permanently frozen before public discovery. Existing trusted spend records remain. '
            'Missing history does not become spending authority. Cancel exports nothing.',
            title='PQSB discovery barrier') != 'y':
        return None
    manager = coordinator()
    manager.prepare_discovery(request)
    return await _discovery_pin(manager)


async def _discovery_pin(manager):
    # Deliberately separate from pqsb_ux.fresh_pin: missing/stale history must
    # still consume a verified epoch without manufacturing current() authority.
    import pincodes
    from pincodes import pa
    from login import LoginUX
    from glob import dis,settings
    from callgate import show_logout
    from ux import ux_show_story
    intent = manager.pending
    if intent is None or intent[0] != 'discovery': raise ValueError('discovery intent required')
    login = LoginUX(randomize=settings.get('rngk',0),kill_btn=settings.get('kbtn',None))
    attempted = success = False
    pin = None
    try:
        if not pa.attempts_left:
            await login.we_are_ewaste(pa.num_fails)
            return None
        if pa.num_fails: login.footer = '%d failures, %d tries left' % (pa.num_fails,pa.attempts_left)
        pin = await login.interact()
        if pin is None: return None
        if pa.num_fails > 3: await login.confirm_attempt(pa.attempts_left,pin)
        if manager.pending is not intent: raise ValueError('discovery changed during PIN entry')
        intent = None
        attempted = True
        try:
            pa.setup(pin)
            dis.busy_bar(True)
            ok = pa.login()
        except RuntimeError as exc:
            code = exc.args[-1] if exc.args else None
            if code == pincodes.EPIN_I_AM_BRICK:
                await login.we_are_ewaste(pa.num_fails)
                return None
            if code != pincodes.EPIN_AUTH_FAIL: raise
            ok = False
        finally:
            pin = None
            dis.busy_bar(False)
        if not ok:
            pa.num_fails += 1; pa.attempts_left -= 1
            if not pa.attempts_left: await login.we_are_ewaste(pa.num_fails)
            else: await ux_show_story('Discovery canceled. %d PIN attempts left. Logging out.' % pa.attempts_left,
                                     title='WRONG PIN')
            return None
        grant = manager.discovery_grant
        if grant is None or grant.state != 'ready': raise ValueError('discovery epoch barrier failed')
        success = True
        return grant
    finally:
        pin = intent = None
        login.pin = ''; login.pin_prefix = None
        if not success:
            manager.cancel()
            if attempted: show_logout()
