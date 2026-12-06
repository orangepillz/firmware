# Q1 only files; would not be needed on Mk4
freeze_as_mpy('', [
	'battery.py',
	'bbqr.py',
	'calc.py',
	'decoders.py',
	'gpu.py',
	'keyboard.py',
	'lcd_display.py',
	'notes.py',
	'q1.py',
	'pqsb_derive.py',
	'pqsb_context.py',
	'pqsb_journal.py',
	'pqsb_authority.py',
	'pqsb_wallet.py',
	'pqsb_script.py',
	'pqsb_crypto.py',
	'pqsb_psbt.py',
	'pqsb_signer.py',
	'pqsb_ux.py',
	'pqsb_transport.py',
	'pqsb_discovery.py',
	'pqsb_discovery_ux.py',
	'pqsb_provenance_ux.py',
	'pqsb_v2_policy.py',
	'scanner.py',
	'st7788.py',
	'teleport.py',
	'ux_q1.py'
], opt=0)

# Optimize data-like files, since no need to debug them.
freeze_as_mpy('', [
	'font_iosevka.py',
	'gpu_binary.py',        # remove someday?
	'graphics_q1.py',
], opt=3)

