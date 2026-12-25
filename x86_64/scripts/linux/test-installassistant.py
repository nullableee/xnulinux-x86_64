#!/usr/bin/env python3
"""Verify the offline inventory tool using tiny, locally generated fixtures only."""
import base64
import datetime
import hashlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zlib

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

spec = importlib.util.spec_from_file_location('verifier', Path(__file__).resolve().parents[1] / 'verify-installassistant.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def child(parent, tag, text='', **attrs):
    node = ET.SubElement(parent, tag, attrs)
    node.text = str(text)
    return node


def cert(name, key, issuer, issuer_key, ca, now):
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([v.UPDATE_EKU]), critical=False)
            .sign(issuer_key, hashes.SHA256()))


class TestArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        now = datetime.datetime.now(datetime.timezone.utc)
        k0, k1, k2 = (rsa.generate_private_key(65537, 2048) for _ in range(3))
        root = cert('Fixture root - not a trust anchor outside tests', k0, None, k0, True, now)
        inter = cert('Apple Software Update Certification Authority', k1, root, k0, True, now)
        leaf = cert('Software Update', k2, inter, k1, False, now)
        cls.certs, cls.key, cls.anchor = (leaf, inter, root), k2, root.fingerprint(hashes.SHA256()).hex()

    def fixture(self, tweak=lambda t: None):
        doc = ET.Element('xar')
        toc = child(doc, 'toc')
        checksum = child(toc, 'checksum', style='sha1')
        child(checksum, 'offset', 0); child(checksum, 'size', 20)
        sig = child(toc, 'signature', style='RSA')
        child(sig, 'offset', 20); child(sig, 'size', 256)
        ns = '{http://www.w3.org/2000/09/xmldsig#}'
        chain = child(child(sig, ns + 'KeyInfo'), ns + 'X509Data')
        for c in self.certs:
            child(chain, ns + 'X509Certificate', base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode())
        body = bytearray()

        def add(d, content, compressed=False):
            b = zlib.compress(content) if compressed else content
            child(d, 'offset', 276 + len(body)); child(d, 'length', len(b)); child(d, 'size', len(content))
            child(d, 'encoding', style='application/x-gzip' if compressed else 'application/octet-stream')
            child(d, 'archived-checksum', hashlib.sha1(b).hexdigest(), style='sha1')
            child(d, 'extracted-checksum', hashlib.sha1(content).hexdigest(), style='sha1')
            body.extend(b)
        for name in sorted(v.MEMBERS):
            member = child(toc, 'file')
            child(member, 'name', name); child(member, 'type', 'file')
            if name == 'SharedSupport.dmg':
                ea = child(member, 'ea'); child(ea, 'name', 'com.apple.FinderInfo'); add(ea, bytes(32))
            add(child(member, 'data'), ('fake fixture: ' + name).encode(), name in ('PackageInfo', 'Bom'))
        tweak(toc)
        raw = ET.tostring(doc)
        z = zlib.compress(raw)
        digest = hashlib.sha1(z).digest()
        sig = self.key.sign(z, padding.PKCS1v15(), hashes.SHA1())  # Test keys, matches legacy file format.
        lead = v.HEADER.pack(b'xar!', v.HEADER.size, 1, len(z), len(raw), 1)
        tail = (b'koly' + bytes(508)) * 2
        return lead + z + digest + sig + body + tail, digest.hex(), len(lead) + len(z)

    def verify(self, data, digest, **opts):
        # Linux target; no named files or disk I/O. Other hosts may use an anonymous tempfile.
        f = os.fdopen(os.memfd_create('synthetic-xar'), 'w+b') if hasattr(os, 'memfd_create') else tempfile.TemporaryFile()
        with f:
            f.write(data); f.flush(); f.seek(0)
            return v.inventory(f, expected_toc=digest, anchor=opts.pop('anchor', self.anchor), **opts)

    def test_signed_members(self):
        blob, digest, _ = self.fixture()
        report = self.verify(blob, digest)
        self.assertTrue(report['signed_toc_verified'] and report['member_bytes_verified'])
        self.assertEqual(len(report['members']), 6)
        self.assertEqual(report['outside_signed_extents']['length'], 1024)
        self.assertFalse(report['current_revocation_checked'])

    def test_body_tamper(self):
        blob, digest, _ = self.fixture()
        b = bytearray(blob); b[-1025] ^= 0x40
        self.assertFalse(self.verify(b, digest, verify_members=False)['member_bytes_verified'])
        with self.assertRaises((ValueError, zlib.error)): self.verify(b, digest)

    def test_signature_tamper(self):
        blob, digest, heap = self.fixture()
        b = bytearray(blob); b[heap + 20] ^= 1
        with self.assertRaises(InvalidSignature): self.verify(b, digest)

    def test_wrong_root(self):
        data, digest, _ = self.fixture()
        with self.assertRaisesRegex(ValueError, 'untrusted root'): self.verify(data, digest, anchor=v.APPLE_ROOT)

    def test_wrong_build(self):
        data, _, _ = self.fixture()
        with self.assertRaisesRegex(ValueError, 'wrong TOC'): self.verify(data, '0' * 40)

    def test_out_of_bounds(self):
        data, digest, _ = self.fixture(lambda toc: setattr(toc.find('file/data/offset'), 'text', '99999999999'))
        with self.assertRaisesRegex(ValueError, 'extent exceeds'): self.verify(data, digest)

    def test_oversized_toc(self):
        data, digest, _ = self.fixture()
        fields = list(v.HEADER.unpack_from(data)); fields[4] = 100 << 20
        with self.assertRaisesRegex(ValueError, 'decoded size exceeds'):
            self.verify(v.HEADER.pack(*fields) + data[v.HEADER.size:], digest)

    def test_extra_trailing_data(self):
        data, digest, _ = self.fixture()
        with self.assertRaisesRegex(ValueError, 'trailing length'): self.verify(data + b'!', digest)

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires named pipes')
    def test_fifo_cli(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / 'not-a-regular-file'
            os.mkfifo(fifo)
            proc = subprocess.run([sys.executable, '-B', v.__file__, str(fifo)],
                                  capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b'not a regular file', proc.stderr)

    def test_trailer_not_signed(self):
        data, digest, _ = self.fixture(); changed = bytearray(data); changed[-1] ^= 1
        a, b = self.verify(data, digest), self.verify(changed, digest)
        self.assertTrue(a['member_bytes_verified'] and b['member_bytes_verified'])
        self.assertNotEqual(a['outside_signed_extents']['sha256'], b['outside_signed_extents']['sha256'])


if __name__ == '__main__':
    unittest.main()
