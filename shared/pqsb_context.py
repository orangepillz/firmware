# Active BIP39 context for PQSB. No signing authority is conferred here.
"""Retain a root only for an explicitly accepted BIP39 passphrase wallet.

The binary seed is never retained. Imported xprv/raw BIP32 material is unsupported.
Call clear() on every active-secret switch and logout. Callers wipe returned roots
and journal keys. Mutable buffers are erased; interpreter/native copies still have
the best-effort cleanup limitations documented in pqsb_derive.
"""
import ngu
import bip39
from stash import blank_object
from pqsb_derive import root_from_binary_seed, _version

_active_root = None
_active_root_v2 = None
_active_source = None
_active_binding = None
_generation = 0


def generation():
    return _generation


def clear():
    global _active_root, _active_root_v2, _active_source, _active_binding, _generation
    _generation += 1
    # An active-wallet switch must scrub any native search immediately, not only
    # wait for its next UI step. Avoid importing the signer during early boot.
    import sys
    signer = sys.modules.get('pqsb_signer')
    if signer is not None:
        signer.cancel_active()
    blank_object(_active_root)
    blank_object(_active_root_v2)
    blank_object(_active_source)
    _active_root_v2 = _active_source = None
    _active_root = None
    _active_binding = None


def _binding(encoded):
    if not isinstance(encoded, (bytes, bytearray)) or not 1 <= len(encoded) <= 72:
        raise ValueError('invalid active-secret encoding')
    padded = bytearray(72)
    try:
        padded[:len(encoded)] = encoded
        return ngu.hash.sha256s(padded)
    finally:
        blank_object(padded)


def _binary_seed(encoded):
    if len(encoded) != 72 or encoded[0] not in (0x80, 0x81, 0x82):
        raise ValueError('PQSB requires BIP39 seed words, not an imported extended key')
    size = 16 + 8 * (encoded[0] & 3)
    entropy = bytearray(memoryview(encoded)[1:1+size])
    words = None
    try:
        words = bip39.b2a_words(entropy)
        return bip39.master_secret(words, '')
    finally:
        blank_object(entropy)
        blank_object(words)


def root_for_active(version=1):
    """Return a new mutable root; ownership/cleanup belongs to the caller."""
    _version(version)
    from pincodes import pa
    encoded = pa.fetch()
    binary = None
    try:
        if _active_root is not None:
            if _binding(encoded) == _active_binding:
                return bytearray(_active_root if version == 1 else _active_root_v2)
            clear()  # fail closed against a missed switch notification
        binary = _binary_seed(encoded)
        return root_from_binary_seed(binary, version)
    finally:
        blank_object(binary)
        blank_object(encoded)


def _source_binding(encoded):
    # Exact BIP39 source, not resulting XPRV. Domain separate from active binding.
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != 72 or encoded[0] not in (0x80, 0x81, 0x82):
        raise ValueError('BIP39 source encoding required')
    payload = bytearray(b'COLDCARD-PQSB/BIP39-SOURCE\x00')
    digest = None
    try:
        payload.extend(encoded)
        digest = ngu.hash.sha256s(payload)
        return bytearray(digest)
    finally:
        blank_object(payload)
        blank_object(digest)


def active_source_binding():
    """Return the owned mutable original BIP39 source hash, never authority."""
    from pincodes import pa
    encoded = pa.fetch()
    try:
        if _active_root is not None:
            if _binding(encoded) != _active_binding:
                clear()
                raise ValueError('active wallet context changed')
            if _active_source is None:
                raise ValueError('unknown BIP39 source')
            return bytearray(_active_source)
        return _source_binding(encoded)
    finally:
        blank_object(encoded)


def primary_source_binding():
    """Return owned mutable source hash; caller wipes it. No authority implied.

    As with journal_key, the authority caller must separately establish normal
    primary authentication. bypass_tmp does not bypass trick/duress selection.
    """
    from pincodes import pa
    encoded = pa.fetch(bypass_tmp=True)
    try:
        return _source_binding(encoded)
    finally:
        blank_object(encoded)


def source_matches_primary():
    """Internal provenance input only; this boolean never confers authority."""
    from pincodes import pa
    active = primary = source = expected = None
    try:
        active = pa.fetch()
        expected = primary_source_binding()
        if _active_root is not None:
            if _binding(active) != _active_binding:
                clear()
                return False
            if _active_source is None:
                return False
            source = bytearray(_active_source)
        else:
            source = _source_binding(active)
        difference = 0
        for i in range(32):
            difference |= source[i] ^ expected[i]
        return difference == 0
    except ValueError:
        return False
    finally:
        for value in (active, primary, source, expected):
            blank_object(value)


class PassphraseCapture:
    """Pending BIP39 context, with both roots and the exact original word source."""
    def __init__(self):
        self.root = self.root_v2 = self.source = self.binding = None

    def capture(self, binary_seed):
        self.close()
        try:
            self.root = root_from_binary_seed(binary_seed, 1)
            self.root_v2 = root_from_binary_seed(binary_seed, 2)
        except BaseException:
            self.close()
            raise

    def bind_source(self, encoded):
        if self.root is None or self.root_v2 is None:
            raise ValueError('missing binary-seed capture')
        blank_object(self.source)
        self.source = None
        self.source = _source_binding(encoded)

    def bind(self, encoded):
        if self.root is None or self.root_v2 is None or self.source is None or encoded[0] != 1:
            raise ValueError('missing BIP39 passphrase source context')
        self.binding = _binding(encoded)

    def activate(self):
        global _active_root, _active_root_v2, _active_source, _active_binding
        from pincodes import pa
        if self.root is None or self.root_v2 is None or self.source is None or self.binding is None or not pa.tmp_value:
            raise ValueError('passphrase context was not applied')
        if _binding(pa.tmp_value) != self.binding:
            raise ValueError('active wallet does not match passphrase context')
        clear()
        _active_root, _active_root_v2, _active_source, _active_binding = self.root, self.root_v2, self.source, self.binding
        self.root = self.root_v2 = self.source = self.binding = None

    def close(self):
        blank_object(self.root)
        blank_object(self.root_v2)
        blank_object(self.source)
        self.root = self.root_v2 = self.source = self.binding = None


def journal_key(uid12):
    """Stable primary-word-seed auth key; never captures or changes active context.

    Caller must establish normal primary authority before requesting this key:
    bypass_tmp does NOT bypass a bootloader trick/duress wallet.
    """
    from pincodes import pa
    if not isinstance(uid12, (bytes, bytearray)) or len(uid12) != 12:
        raise ValueError('full public device UID required')
    encoded = pa.fetch(bypass_tmp=True)
    binary = digest = None
    try:
        binary = _binary_seed(encoded)
        digest = ngu.hmac.hmac_sha512(binary, b'COLDCARD-PQSB/JOURNAL-AUTH\x00\x00\x01' + bytes(uid12))
        return bytearray(memoryview(digest)[:32])
    finally:
        blank_object(digest)
        blank_object(binary)
        blank_object(encoded)
