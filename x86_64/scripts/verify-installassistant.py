#!/usr/bin/env python3
"""Read-only, offline verification of the signed XAR inventory (Tahoe 26.5 profile).
Requires Python 3 and cryptography >= 42; neither extracts nor runs package data.
This is NOT a generic PKI/path validator, Gatekeeper, or an online revocation check.
SHA-1 is part of the legacy signed format; no claim about modern signing strength.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import stat
import struct
import sys
import xml.etree.ElementTree as ET
import zlib

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Independently published Apple Root CA SHA-256: https://support.apple.com/en-us/126047
APPLE_ROOT = 'b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024'
# Compressed TOC digest in archived Apple product 122-77688, build 25F71.
APPLE_TOC = 'aeaf4f8e91cc0aa5adb326e4cb80d80fef4dfb22'
MEMBERS = {'Bom', 'Payload', 'Scripts', 'PackageInfo', 'SharedSupport.dmg'}
HEADER = struct.Struct('>4sHHQQI')
UPDATE_EKU = x509.ObjectIdentifier('1.2.840.113635.100.4.1')
CHUNK = 1 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def one(node, tag):
    found = node.findall(tag)
    require(len(found) == 1, 'missing or repeated element: ' + tag)
    return found[0]


def number(node, key):
    value = one(node, key).text or ''
    require(re.fullmatch(r'(?:0|[1-9][0-9]{0,19})', value), 'invalid number: ' + key)
    return int(value)


def exact(f, size):
    data = f.read(size)
    require(len(data) == size, 'short read')
    return data


def inflate(b, size, limit, wbits):
    require(0 <= size <= limit, 'decoded size exceeds policy')
    dec = zlib.decompressobj(wbits)
    out = dec.decompress(b, size + 1)
    require(len(out) == size and dec.eof and not dec.unused_data and not dec.unconsumed_tail,
            'malformed or oversized compressed stream')
    return out


def cert_chain(sig, anchor, now):
    cert_nodes = sig.findall('.//{http://www.w3.org/2000/09/xmldsig#}X509Certificate')
    require(len(cert_nodes) == 3, 'expected signer, intermediate and root')
    certs = [x509.load_der_x509_certificate(base64.b64decode(''.join(n.itertext()).translate(
        str.maketrans('', '', ' \r\n\t')), validate=True)) for n in cert_nodes]
    leaf, intermediate, root = certs
    require(root.fingerprint(hashes.SHA256()).hex() == anchor, 'untrusted root')
    # A pinned root is a trust anchor, not accepted on the strength of its self-signature.
    intermediate.verify_directly_issued_by(root)
    leaf.verify_directly_issued_by(intermediate)
    for c in certs:
        require(c.not_valid_before_utc <= now <= c.not_valid_after_utc, 'certificate outside validity')
    ext = x509.ExtensionOID
    for ca, c in ((False, leaf), (True, intermediate)):
        bc = c.extensions.get_extension_for_oid(ext.BASIC_CONSTRAINTS).value
        ku = c.extensions.get_extension_for_oid(ext.KEY_USAGE).value
        eku = c.extensions.get_extension_for_oid(ext.EXTENDED_KEY_USAGE).value
        require(bc.ca == ca and (ku.key_cert_sign if ca else ku.digital_signature and not ku.key_cert_sign)
                and UPDATE_EKU in eku, 'unexpected software-update certificate role')
        require(all(not e.critical or e.oid in (ext.BASIC_CONSTRAINTS, ext.KEY_USAGE, ext.EXTENDED_KEY_USAGE)
                    for e in c.extensions), 'unsupported critical certificate extension')
    for cert, expected in ((leaf, 'Software Update'), (intermediate, 'Apple Software Update Certification Authority')):
        require([v.value for v in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)] == [expected],
                'unexpected signing identity')
    require(isinstance(leaf.public_key(), rsa.RSAPublicKey) and leaf.public_key().key_size >= 2048,
            'unexpected signer public key')
    return leaf


def inventory(f, *, verify_members=True, anchor=APPLE_ROOT, expected_toc=APPLE_TOC, now=None):
    before = os.fstat(f.fileno())
    require(stat.S_ISREG(before.st_mode), 'not a regular file')
    size = before.st_size
    magic, hs, vers, cl, ul, algo = HEADER.unpack(exact(f, HEADER.size))
    require((magic, hs, vers, algo) == (b'xar!', HEADER.size, 1, 1), 'unsupported XAR header/profile')
    require(0 < cl <= 1 << 20 and hs + cl <= size, 'invalid stored TOC length')
    z = exact(f, cl)
    xml = inflate(z, ul, 4 << 20, zlib.MAX_WBITS)
    require(b'<!DOCTYPE' not in xml.upper() and b'<!ENTITY' not in xml.upper() and b'\x00' not in xml,
            'unsupported XML')
    doc = ET.fromstring(xml)
    require(doc.tag == 'xar', 'unexpected XML root')
    toc = one(doc, 'toc')
    heap = hs + cl

    def extent(e, sizefield, limit=None):
        off, length = number(e, 'offset'), number(e, sizefield)
        require(off <= size - heap and length <= size - heap - off and (limit is None or length <= limit),
                'extent exceeds file or policy')
        return heap + off, length

    checksum, sig = one(toc, 'checksum'), one(toc, 'signature')
    require(checksum.get('style') == 'sha1' and sig.get('style') == 'RSA' and not toc.findall('x-signature'),
            'unsupported signature profile')
    co, cs = extent(checksum, 'size', 20)
    so, ss = extent(sig, 'size', 1024)
    require(co == heap and cs == 20 and so == co + cs, 'unexpected checksum/signature layout')
    f.seek(co)
    toc_digest = hashlib.sha1(z).digest()
    require(exact(f, cs) == toc_digest and toc_digest.hex() == expected_toc, 'wrong TOC digest/build')
    signature = exact(f, ss)
    signer = cert_chain(sig, anchor, now or datetime.datetime.now(datetime.timezone.utc))
    signer.public_key().verify(signature, z, padding.PKCS1v15(), hashes.SHA1())

    allfiles = toc.findall('file')
    require(len(allfiles) == len(MEMBERS) and len(toc.findall('.//file')) == len(allfiles)
            and {one(e, 'name').text for e in allfiles} == MEMBERS, 'unexpected member list')
    entries = []
    for e in allfiles:
        name = one(e, 'name').text
        require(one(e, 'type').text == 'file', 'non-regular member')
        data = one(e, 'data')
        eas = e.findall('ea')
        require((name == 'SharedSupport.dmg' and len(eas) == 1 and one(eas[0], 'name').text == 'com.apple.FinderInfo')
                or (name != 'SharedSupport.dmg' and not eas), 'unexpected extended attributes')
        for d in [data] + eas:
            label = name if d is data else name + ':com.apple.FinderInfo'
            off, length = extent(d, 'length')
            decoded = number(d, 'size')
            codec = one(d, 'encoding').get('style')
            stored, plain = [one(d, typ + '-checksum') for typ in ('archived', 'extracted')]
            for h in stored, plain:
                require(h.get('style') == 'sha1' and re.fullmatch('[a-f0-9]{40}', h.text or ''), 'invalid member hash')
            if codec == 'application/octet-stream':
                require(decoded == length and plain.text == stored.text, 'inconsistent raw member')
            else:
                require(codec == 'application/x-gzip' and max(length, decoded) <= 8 << 20,
                        'unsupported or oversized compressed member')
            entries.append((off, length, decoded, label, codec, stored.text, plain.text))
    entries.sort()
    cursor = so + ss
    members = []
    for off, length, decoded, label, codec, archived, extracted in entries:
        require(off == cursor, 'unexpected overlap/gap in signed member extents')
        cursor = off + length
        if verify_members:
            f.seek(off)
            if codec == 'application/octet-stream':
                h = hashlib.sha1()
                remaining = length
                while remaining:
                    block = exact(f, min(remaining, CHUNK))
                    h.update(block)
                    remaining -= len(block)
                actual = h.hexdigest()
            else:
                b = exact(f, length)
                actual = hashlib.sha1(b).hexdigest()
                out = inflate(b, decoded, 8 << 20, zlib.MAX_WBITS | 32)
                require(hashlib.sha1(out).hexdigest() == extracted, 'decoded member hash mismatch: ' + label)
            require(actual == archived, 'stored member hash mismatch: ' + label)
        members.append({'name': label, 'size': decoded, 'stored_offset': off,
                        'stored_bytes': length, 'signed_archived_sha1': archived})
    # This package has two additional UDIF records outside *all* signed XAR member extents.
    # Record their hash independently. Never present those bytes as vouched for by XAR.
    require(size - cursor == 1024, 'unexpected unreferenced trailing length')
    f.seek(cursor)
    tail = exact(f, 1024)
    require(tail[:4] == tail[512:516] == b'koly', 'unexpected unreferenced trailer format')
    after = os.fstat(f.fileno())
    require((before.st_mtime_ns, before.st_ctime_ns, size) ==
            (after.st_mtime_ns, after.st_ctime_ns, after.st_size), 'file changed during verification')
    return {'size': size, 'toc_sha1': toc_digest.hex(), 'trusted_root_sha256': anchor,
            'signer': signer.subject.rfc4514_string(), 'signed_toc_verified': True,
            'member_bytes_verified': verify_members, 'members': members,
            'outside_signed_extents': {'offset': cursor, 'length': len(tail), 'sha256': hashlib.sha256(tail).hexdigest()},
            'current_revocation_checked': False, 'native_installability_assessed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package')
    parser.add_argument('--toc-only', action='store_true', help='skip member body verification (not a full payload check)')
    args = parser.parse_args()
    try:
        # O_NONBLOCK prevents waiting for a writer if the provided path names a FIFO.
        # Reject any special file before reading bytes. No data are read from devices.
        with open(args.package, 'rb', opener=lambda path, flags: os.open(path, flags | os.O_NONBLOCK)) as f:
            report = inventory(f, verify_members=not args.toc_only)
        print(json.dumps(report, indent=2))
    except (OSError, ValueError, x509.ExtensionNotFound, InvalidSignature, UnsupportedAlgorithm,
            ET.ParseError, zlib.error, struct.error) as ex:
        print(f'not verified: {type(ex).__name__}: {ex}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
