"""Q public discovery, no enrollment/signing.

The caller MUST supply before_discovery: an async authority-policy gate which
performs a fresh normal-PIN epoch barrier for EVERY discovery, including missing
or stale journals, freezes valid original authority, and returns a one-use grant
or None on cancellation. Restored discovery remains read-only. No bypass exists.
The Q menu supplies the trusted barrier callback.
"""
import gc
from charcodes import KEY_CANCEL
from ux import ux_show_story, ux_wait_keydown
from pqsb_discovery import parse_request, public_lines, MAX_REQUEST_BYTES


async def read_request_file():
    from actions import file_picker
    from files import CardSlot
    path = await file_picker(suffix='.json', min_size=2, max_size=MAX_REQUEST_BYTES)
    if not path: return None
    with CardSlot(readonly=True) as card:
        with card.open(path, 'rb') as stream:
            raw = stream.read(MAX_REQUEST_BYTES+1)
    return parse_request(raw)


async def export_sd(request, grant):
    from files import CardSlot
    from glob import dis
    from uhashlib import sha256
    grant.start(request)
    count, total, cancelled = 0, 0, False
    expected = sha256()
    lines = public_lines(request)
    try:
        with CardSlot() as card:
            path, name = card.pick_filename('pqsb-discovery.ndjson')
            with card.open(path, 'wb') as stream:
                for line in lines:
                    grant.check(request)
                    if stream.write(line) != len(line): raise OSError('incomplete public discovery write')
                    expected.update(line); total += len(line); count += 1
                    dis.fullscreen('Public discovery', line2='Vault %d/%d' % (count, request['count']))
                    if await ux_wait_keydown(KEY_CANCEL, 1) == KEY_CANCEL:
                        cancelled = True
                        break
            # Public-file integrity only, never journal/authority durability proof.
            observed, length = sha256(), 0
            with card.open(path, 'rb') as stream:
                while True:
                    piece = stream.read(512)
                    if not piece: break
                    observed.update(piece); length += len(piece)
            if length != total or observed.digest() != expected.digest():
                raise OSError('public discovery file readback failed')
        await ux_show_story('%s: %d public vaults\n\n%s\n\nImport this NDJSON in the companion. '
                            'Only these coordinates are covered. Signing authority is not restored.' %
                            ('Canceled after' if cancelled else 'Exported', count, name), title='PQSB discovery')
    finally:
        lines.close()
        gc.collect()


async def display_batches(request, grant):
    from pqsb_transport import display
    grant.start(request)
    lines = public_lines(request)
    try:
        for count, line in enumerate(lines):
            grant.check(request)
            await display(line[:-1], 'J', 'Discover', check=lambda: grant.check(request))
            if count+1 < request['count']:
                key = await ux_show_story('Public vault %d/%d displayed. Continue to the next? '
                                         'Cancel keeps the already imported coverage.' %
                                         (count+1, request['count']), title='PQSB discovery')
                if key == 'x': break
    finally:
        lines.close()
        gc.collect()


async def run(before_discovery):
    from pqsb_ux import _choose
    from pqsb_context import generation
    intake = await _choose('Discovery request', ['Scan BBQr J', 'Read microSD JSON', 'Full finite microSD sweep', 'Resume public sweep'])
    if intake is None: return
    if intake in (2,3): return await run_sweep(before_discovery, resume=intake==3)
    if intake == 0:
        from pqsb_transport import scan_discovery_request
        raw = await scan_discovery_request()
        request = parse_request(raw) if raw is not None else None
    else:
        request = await read_request_file()
    if request is None: return
    expected_generation = generation()
    message = ('DISCOVERY ONLY\n\n%s / %s / profile %d\nAccount %s, %s\nIndexes %s + %d\n\n'
               'Public vaults only. This does not restore signing authority. The same seed on another '
               'device has the same coordinates; chain history cannot prove no prior signature.') % (
               request['network'],request['construction'],request['profile'],request['account_index'],
               request['role'],request['start'],request['count'])
    if await ux_show_story(message,title='PQSB discovery') == 'x': return
    if generation() != expected_generation: raise ValueError('active wallet changed')
    grant = await before_discovery(dict(request))
    if grant is None: return
    try:
        if generation() != expected_generation: raise ValueError('active wallet changed')
        choice = await _choose('Public discovery output', ['Stream microSD NDJSON', 'Show public BBQr batches'])
        if generation() != expected_generation: raise ValueError('active wallet changed')
        if choice == 0: await export_sd(request, grant)
        elif choice == 1: await display_batches(request, grant)
    finally:
        grant.close()


async def export_sweep(network, cursor, grant):
    """One public file, bounded live memory, one checked interval at a time."""
    from files import CardSlot
    from glob import dis
    from uhashlib import sha256
    from pqsb_discovery import sweep_request, sweep_checkpoint, SWEEP_TOTAL
    initial, total, cancelled = cursor, 0, False
    expected = sha256()
    with CardSlot() as card:
        path,name = card.pick_filename('pqsb-sweep.ndjson')
        checkpoint_path,checkpoint_name = card.pick_filename('pqsb-sweep-checkpoint.json')
        with card.open(path,'wb') as stream:
            while cursor < SWEEP_TOTAL and not cancelled:
                request = sweep_request(network,cursor)
                grant.start(request)
                lines = public_lines(request)
                try:
                    for line in lines:
                        grant.check(request)
                        if stream.write(line) != len(line): raise OSError('incomplete sweep write')
                        expected.update(line);total += len(line);cursor += 1
                        dis.fullscreen('Public sweep',line2='%d/%d vaults' % (cursor,SWEEP_TOTAL))
                        if await ux_wait_keydown(KEY_CANCEL,1) == KEY_CANCEL:
                            cancelled = True;break
                    grant.finish(request)
                finally:
                    lines.close();gc.collect()
        # Checkpoint emitted only after the complete public prefix reads back.
        observed,length = sha256(),0
        with card.open(path,'rb') as stream:
            while True:
                piece=stream.read(512)
                if not piece:break
                observed.update(piece);length+=len(piece)
        if length != total or observed.digest() != expected.digest():raise OSError('sweep readback failed')
        raw=sweep_checkpoint(network,cursor)
        with card.open(checkpoint_path,'wb') as stream:
            if stream.write(raw)!=len(raw):raise OSError('checkpoint write failed')
        with card.open(checkpoint_path,'rb') as stream:
            if stream.read(513)!=raw:raise OSError('checkpoint readback failed')
    await ux_show_story('%s %d public vaults.\n%s\nResume: %s\n\nCursor %d/%d. Import every retained NDJSON '
        'file. A checkpoint is untrusted progress, not proof of coverage or authority. '
        'After an interrupted write, resume from the last verified checkpoint or restart; duplicates are safe.' %
        ('Canceled after' if cancelled else 'Exported',cursor-initial,name,checkpoint_name,cursor,SWEEP_TOTAL),title='Public sweep')
    return cursor


async def run_sweep(before_discovery, resume=False):
    from pqsb_signer import _network
    from pqsb_context import generation
    from pqsb_discovery import sweep_request,parse_checkpoint,SWEEP_TOTAL
    network=_network();cursor=0;original_generation=generation()
    if resume:
        from actions import file_picker
        from files import CardSlot
        path=await file_picker(suffix='.json',min_size=2,max_size=512)
        if not path:return
        with CardSlot(readonly=True) as card:
            with card.open(path,'rb') as stream:raw=stream.read(513)
        cursor=parse_checkpoint(raw,network)
    if cursor==SWEEP_TOTAL:
        await ux_show_story('This checkpoint claims the finite sweep is complete. It is not proof of imported '
                            'coverage. Choose a new sweep to regenerate everything.',title='Public sweep');return
    if await ux_show_story('%s: accounts 0..7, all 13 profiles, both roles, indexes 0..15.\n\n'
        'Starting cursor %d/%d; earlier coordinates are SKIPPED. Verify earlier NDJSON files are retained '
        'and imported, or cancel and start over. One PIN session; microSD required.\n\n'
        'Finite coverage, not exhaustive recovery. Outside this range remains unknown. Host simulator '
        'estimate: about 35 MB / a few minutes; physical Q speed is unmeasured. No signing authority '
        'is restored.' % (network,cursor,SWEEP_TOTAL),title='Public sweep')=='x':return
    if generation()!=original_generation:raise ValueError('active wallet changed')
    grant=await before_discovery(sweep_request(network,cursor))
    if grant is None:return
    try:
        if generation()!=original_generation:raise ValueError('active wallet changed')
        return await export_sweep(network,cursor,grant)
    finally:grant.close()
