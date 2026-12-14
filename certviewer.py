#!/usr/bin/env python3
"""
Certificate Viewer for Linux
----------------------------
A Windows-style X.509 certificate viewer that reads certificates directly from
USB smart cards / tokens (via their PKCS#11 driver) and from files
(.cer/.crt/.pem/.der/.p7b/.p7c/.p12/.pfx and signed .pdf documents).

Every extension is decoded, including eIDAS QC statements and the
Subject Directory Attributes extension (2.5.29.9), which most Linux tools
show only as raw bytes.

Reading certificates from a token does NOT require the PIN.

Usage:
    certviewer.py                    # open the GUI, scan tokens
    certviewer.py file.cer doc.pdf   # also load these files
    certviewer.py --text [files]     # print details to the terminal (no GUI)
"""

import binascii
import datetime
import glob
import hashlib
import os
import re
import sys
import urllib.request
import warnings

warnings.filterwarnings("ignore", message=".*serial number.*")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, dsa, ed25519, ed448
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import ExtensionOID, NameOID

APP_NAME = "Certificate Viewer"
APP_VERSION = "1.0"

# --------------------------------------------------------------------------
# OID names
# --------------------------------------------------------------------------
OID_NAMES = {
    # Name attributes
    "2.5.4.3": "CN", "2.5.4.4": "SN (surname)", "2.5.4.42": "G (given name)",
    "2.5.4.5": "SERIALNUMBER", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "S",
    "2.5.4.9": "STREET", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "T (title)",
    "2.5.4.13": "Description", "2.5.4.17": "PostalCode", "2.5.4.43": "Initials",
    "2.5.4.46": "dnQualifier", "2.5.4.65": "Pseudonym", "2.5.4.97": "OrganizationIdentifier",
    "1.2.840.113549.1.9.1": "E", "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
    # Extensions
    "2.5.29.9": "Subject Directory Attributes", "2.5.29.14": "Subject Key Identifier",
    "2.5.29.15": "Key Usage", "2.5.29.16": "Private Key Usage Period",
    "2.5.29.17": "Subject Alternative Name", "2.5.29.18": "Issuer Alternative Name",
    "2.5.29.19": "Basic Constraints", "2.5.29.30": "Name Constraints",
    "2.5.29.31": "CRL Distribution Points", "2.5.29.32": "Certificate Policies",
    "2.5.29.35": "Authority Key Identifier", "2.5.29.37": "Enhanced Key Usage",
    "2.5.29.46": "Freshest CRL", "2.5.29.36": "Policy Constraints",
    "2.5.29.33": "Policy Mappings", "2.5.29.54": "Inhibit anyPolicy",
    "1.3.6.1.5.5.7.1.1": "Authority Information Access",
    "1.3.6.1.5.5.7.1.3": "QC Statements",
    "1.3.6.1.5.5.7.1.11": "Subject Information Access",
    "1.3.6.1.5.5.7.48.1.5": "OCSP No Check",
    "1.3.6.1.4.1.311.20.2": "Certificate Template Name",
    "1.3.6.1.4.1.311.21.7": "Certificate Template Information",
    "1.3.6.1.4.1.311.21.10": "Application Policies",
    "2.16.840.1.113730.1.1": "Netscape Cert Type",
    # EKU
    "1.3.6.1.5.5.7.3.1": "Server Authentication", "1.3.6.1.5.5.7.3.2": "Client Authentication",
    "1.3.6.1.5.5.7.3.3": "Code Signing", "1.3.6.1.5.5.7.3.4": "Secure Email (Email Protection)",
    "1.3.6.1.5.5.7.3.8": "Time Stamping", "1.3.6.1.5.5.7.3.9": "OCSP Signing",
    "1.3.6.1.4.1.311.10.3.12": "Document Signing (Microsoft)",
    "1.3.6.1.4.1.311.20.2.2": "Smart Card Logon",
    "1.3.6.1.4.1.311.10.3.4": "Encrypting File System",
    "1.2.840.113583.1.1.5": "Adobe Authentic Documents Trust",
    "1.3.6.1.5.5.7.3.36": "Document Signing", "2.5.29.37.0": "Any Purpose",
    # AIA
    "1.3.6.1.5.5.7.48.1": "OCSP", "1.3.6.1.5.5.7.48.2": "CA Issuers",
    # Policies
    "2.5.29.32.0": "Any Policy",
    "0.4.0.194112.1.0": "QCP-n (qualified, natural person)",
    "0.4.0.194112.1.1": "QCP-l (qualified, legal person)",
    "0.4.0.194112.1.2": "QCP-n-qscd (qualified, natural person, on QSCD)",
    "0.4.0.194112.1.3": "QCP-l-qscd (qualified, legal person, on QSCD)",
    "0.4.0.194112.1.4": "QCP-w (qualified website)",
    "0.4.0.2042.1.1": "NCP", "0.4.0.2042.1.2": "NCP+", "0.4.0.2042.1.3": "LCP",
    "1.3.6.1.5.5.7.2.1": "CPS", "1.3.6.1.5.5.7.2.2": "User Notice",
    # QC statements
    "0.4.0.1862.1.1": "QcCompliance (EU qualified certificate)",
    "0.4.0.1862.1.2": "QcLimitValue", "0.4.0.1862.1.3": "QcRetentionPeriod",
    "0.4.0.1862.1.4": "QcSSCD (private key in a qualified signature creation device)",
    "0.4.0.1862.1.5": "QcPDS (PKI Disclosure Statements)", "0.4.0.1862.1.6": "QcType",
    "0.4.0.1862.1.6.1": "esign (electronic signature)", "0.4.0.1862.1.6.2": "eseal (electronic seal)",
    "0.4.0.1862.1.6.3": "web (website authentication)", "0.4.0.1862.1.7": "QcCClegislation",
    "1.3.6.1.5.5.7.11.1": "id-qcs-pkixQCSyntax-v1", "1.3.6.1.5.5.7.11.2": "id-qcs-pkixQCSyntax-v2",
    "0.4.0.194121.1.1": "Semantics: natural person identifier",
    "0.4.0.194121.1.2": "Semantics: legal person identifier",
    "0.4.0.194121.1.3": "Semantics: eIDAS natural person identifier",
    "0.4.0.194121.1.4": "Semantics: eIDAS legal person identifier",
    # Subject directory attribute types (standard)
    "1.3.6.1.5.5.7.9.1": "Date of birth", "1.3.6.1.5.5.7.9.2": "Place of birth",
    "1.3.6.1.5.5.7.9.3": "Gender", "1.3.6.1.5.5.7.9.4": "Country of citizenship",
    "1.3.6.1.5.5.7.9.5": "Country of residence",
    # Algorithms
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.5": "sha1RSA",
    "1.2.840.113549.1.1.11": "sha256RSA", "1.2.840.113549.1.1.12": "sha384RSA",
    "1.2.840.113549.1.1.13": "sha512RSA", "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.2.1": "ECC", "1.2.840.10045.4.3.2": "sha256ECDSA",
    "1.2.840.10045.4.3.3": "sha384ECDSA", "1.2.840.10045.4.3.4": "sha512ECDSA",
}


def oid_name(dotted):
    """Return 'Friendly name (1.2.3)' for a known OID, or just the dotted OID."""
    n = OID_NAMES.get(dotted)
    return f"{n} ({dotted})" if n else dotted


# --------------------------------------------------------------------------
# Minimal DER parser (for extensions cryptography does not decode)
# --------------------------------------------------------------------------
UNIVERSAL_TAGS = {
    1: "BOOLEAN", 2: "INTEGER", 3: "BIT STRING", 4: "OCTET STRING", 5: "NULL",
    6: "OBJECT IDENTIFIER", 10: "ENUMERATED", 12: "UTF8String", 16: "SEQUENCE",
    17: "SET", 18: "NumericString", 19: "PrintableString", 20: "T61String",
    22: "IA5String", 23: "UTCTime", 24: "GeneralizedTime", 26: "VisibleString",
    28: "UniversalString", 30: "BMPString",
}
STRING_TAGS = {12, 18, 19, 20, 22, 26, 28, 30}


class DerNode:
    __slots__ = ("cls", "constructed", "tag", "content", "children")

    def __init__(self, cls, constructed, tag, content):
        self.cls, self.constructed, self.tag, self.content = cls, constructed, tag, content
        self.children = []

    @property
    def universal(self):
        return self.cls == 0

    def is_(self, tag):
        return self.cls == 0 and self.tag == tag

    def text(self):
        """Best-effort Python value of a primitive node."""
        c = self.content
        if self.cls != 0:
            if not self.constructed:
                try:
                    return c.decode("utf-8")
                except UnicodeDecodeError:
                    return c.hex(" ").upper()
            return None
        t = self.tag
        if t == 6:
            return decode_oid(c)
        if t == 1:
            return "TRUE" if c and c[0] else "FALSE"
        if t in (2, 10):
            return str(int.from_bytes(c, "big", signed=True))
        if t == 5:
            return "NULL"
        if t == 30:
            return c.decode("utf-16-be", "replace")
        if t == 28:
            return c.decode("utf-32-be", "replace")
        if t in (23, 24):
            return format_asn1_time(c.decode("ascii", "replace"), t)
        if t in STRING_TAGS:
            for enc in ("utf-8", "latin-1"):
                try:
                    return c.decode(enc)
                except UnicodeDecodeError:
                    pass
        if t == 3:
            return f"(unused bits {c[0] if c else 0}) " + c[1:].hex(" ").upper()
        return c.hex(" ").upper()


def decode_oid(b):
    """Decode the content bytes of a DER OBJECT IDENTIFIER into dotted form."""
    if not b:
        return ""
    first = b[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def format_asn1_time(s, tag):
    """Turn an ASN.1 UTCTime / GeneralizedTime string into a readable UTC time."""
    try:
        if tag == 23:
            dt = datetime.datetime.strptime(s.rstrip("Z"), "%y%m%d%H%M%S")
        else:
            dt = datetime.datetime.strptime(s.rstrip("Z")[:14], "%Y%m%d%H%M%S")
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return s


def der_parse(data, pos=0, end=None, depth=0):
    """Parse a sequence of TLVs from data[pos:end]; returns list of DerNode."""
    if end is None:
        end = len(data)
    nodes = []
    while pos < end:
        b = data[pos]
        cls, constructed, tag = b >> 6, bool(b & 0x20), b & 0x1F
        pos += 1
        if tag == 0x1F:
            tag = 0
            while True:
                b = data[pos]
                pos += 1
                tag = (tag << 7) | (b & 0x7F)
                if not b & 0x80:
                    break
        ln = data[pos]
        pos += 1
        if ln & 0x80:
            n = ln & 0x7F
            if n == 0:
                raise ValueError("indefinite length not supported")
            ln = int.from_bytes(data[pos:pos + n], "big")
            pos += n
        if pos + ln > end:
            raise ValueError("truncated DER")
        content = bytes(data[pos:pos + ln])
        node = DerNode(cls, constructed, tag, content)
        if constructed and depth < 40:
            node.children = der_parse(content, 0, len(content), depth + 1)
        elif cls == 0 and tag in (3, 4) and depth < 40:
            # Try to see if an OCTET/BIT STRING encapsulates DER
            inner = content[1:] if tag == 3 else content
            try:
                if inner and inner[0] in (0x30, 0x31):
                    kids = der_parse(inner, 0, len(inner), depth + 1)
                    if kids:
                        node.children = kids
            except Exception:
                pass
        nodes.append(node)
        pos += ln
    return nodes


def der_dump(data, indent=0):
    """Human-readable ASN.1 dump of DER bytes."""
    try:
        nodes = der_parse(data)
    except Exception as e:
        return f"(cannot parse DER: {e})\n" + data.hex(" ").upper()
    out = []

    def walk(n, lvl):
        pad = "  " * lvl
        if n.cls == 0:
            name = UNIVERSAL_TAGS.get(n.tag, f"[UNIVERSAL {n.tag}]")
        else:
            name = {1: "[APPLICATION %d]", 2: "[%d]", 3: "[PRIVATE %d]"}[n.cls] % n.tag
        if n.children and (n.constructed or n.tag in (3, 4)):
            enc = " (encapsulates)" if not n.constructed else ""
            out.append(f"{pad}{name}{enc}")
            for c in n.children:
                walk(c, lvl + 1)
        else:
            v = n.text()
            if n.is_(6):
                v = oid_name(v)
            out.append(f"{pad}{name}: {v}")

    for n in nodes:
        walk(n, indent)
    return "\n".join(out)


def der_total_length(data):
    """Length of the first complete DER element (used to trim padded PDF sigs)."""
    if len(data) < 2:
        return len(data)
    ln = data[1]
    if ln & 0x80:
        n = ln & 0x7F
        return 2 + n + int.from_bytes(data[2:2 + n], "big")
    return 2 + ln


# --------------------------------------------------------------------------
# Certificate formatting
# --------------------------------------------------------------------------
def name_lines(name):
    """Distinguished name as 'CN = ...' lines, most specific first (Windows order)."""
    lines = []
    for rdn in reversed(list(name.rdns)):  # Windows shows most-specific first
        for attr in rdn:
            d = attr.oid.dotted_string
            label = OID_NAMES.get(d, d)
            label = label.split(" (")[0]
            val = attr.value if isinstance(attr.value, str) else attr.value.hex()
            lines.append(f"{label} = {val}")
    return lines


def name_short(name):
    """Short display name for a certificate: CN, else O, else OU."""
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME):
        a = name.get_attributes_for_oid(oid)
        if a:
            return a[0].value
    s = name.rfc4514_string()
    return s or "(empty)"


def name_oneline(name):
    """Distinguished name on one line, comma-separated."""
    return ", ".join(name_lines(name))


def utc(dt_naive_or_aware):
    """Make a datetime timezone-aware (cryptography < 42 returns naive UTC)."""
    if dt_naive_or_aware.tzinfo is None:
        return dt_naive_or_aware.replace(tzinfo=datetime.timezone.utc)
    return dt_naive_or_aware


def not_before(c):
    """Start of validity as an aware UTC datetime (works on old and new cryptography)."""
    return utc(getattr(c, "not_valid_before_utc", None) or c.not_valid_before)


def not_after(c):
    """End of validity as an aware UTC datetime."""
    return utc(getattr(c, "not_valid_after_utc", None) or c.not_valid_after)


def fmt_dt(dt):
    """Format a datetime in the local timezone, Windows-style."""
    local = dt.astimezone()
    return local.strftime("%A, %d %B %Y %H:%M:%S") + f" ({local.strftime('%Z %z')})"


def hexcolon(b):
    """Bytes as space-separated upper-case hex."""
    return b.hex(" ").upper()


def pubkey_desc(c):
    """Return (short description, detailed text) of the certificate's public key."""
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        return f"RSA ({k.key_size} Bits)", f"Modulus:\n{format(k.public_numbers().n, 'X')}\n\nExponent: {k.public_numbers().e}"
    if isinstance(k, ec.EllipticCurvePublicKey):
        return f"ECC ({k.key_size} Bits)", f"Curve: {k.curve.name}"
    if isinstance(k, dsa.DSAPublicKey):
        return f"DSA ({k.key_size} Bits)", ""
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519", ""
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448", ""
    return type(k).__name__, ""


def fmt_general_name(gn):
    """Format an X.509 GeneralName (URL, e-mail, directory name, ...) like Windows does."""
    if isinstance(gn, x509.RFC822Name):
        return f"RFC822 Name={gn.value}"
    if isinstance(gn, x509.DNSName):
        return f"DNS Name={gn.value}"
    if isinstance(gn, x509.UniformResourceIdentifier):
        return f"URL={gn.value}"
    if isinstance(gn, x509.DirectoryName):
        return "Directory Address:\n     " + "\n     ".join(name_lines(gn.value))
    if isinstance(gn, x509.IPAddress):
        return f"IP Address={gn.value}"
    if isinstance(gn, x509.RegisteredID):
        return f"Registered ID={oid_name(gn.value.dotted_string)}"
    if isinstance(gn, x509.OtherName):
        inner = der_dump(gn.value).strip()
        return f"Other Name ({oid_name(gn.type_id.dotted_string)}): {inner}"
    return str(gn)


def decode_subject_directory_attributes(der):
    """2.5.29.9: SEQUENCE OF Attribute { type OID, values SET OF ANY }"""
    nodes = der_parse(der)
    rows = []
    for attr in nodes[0].children:
        if len(attr.children) < 1:
            continue
        typ = attr.children[0].text()
        vals = []
        if len(attr.children) > 1:
            for v in attr.children[1].children:
                vals.append(_flatten_values(v) if (v.children and v.constructed) else v.text())
        rows.append((typ, vals))
    return rows


def _flatten_values(node):
    """Join all primitive values under a DER node into one string."""
    if not node.children:
        return node.text() or ""
    return "; ".join(_flatten_values(c) for c in node.children)


def decode_qc_statements(der):
    """Decode the eIDAS QC Statements extension (1.3.6.1.5.5.7.1.3).

    Returns a list of (statement OID, friendly label, [detail lines])."""
    nodes = der_parse(der)
    out = []
    for st in nodes[0].children:
        if not st.children:
            continue
        sid = st.children[0].text()
        line = OID_NAMES.get(sid, sid)
        details = []
        if len(st.children) > 1:
            info = st.children[1]
            if sid == "0.4.0.1862.1.6":  # QcType
                for t in info.children:
                    details.append(OID_NAMES.get(t.text(), t.text()))
            elif sid == "0.4.0.1862.1.5":  # QcPDS
                for loc in info.children:
                    if len(loc.children) >= 2:
                        details.append(f"{loc.children[0].text()}  [{loc.children[1].text()}]")
            elif sid == "0.4.0.1862.1.3":
                details.append(f"{info.text()} years")
            elif sid == "0.4.0.1862.1.2" and len(info.children) >= 3:
                cur, amt, exp = (c.text() for c in info.children[:3])
                details.append(f"{amt} x 10^{exp} {cur}")
            elif sid in ("1.3.6.1.5.5.7.11.2", "1.3.6.1.5.5.7.11.1"):
                for c in info.children:
                    if c.is_(6):
                        details.append(OID_NAMES.get(c.text(), c.text()))
                    else:
                        details.append(_flatten_values(c))
            else:
                details.append(_flatten_values(info))
        out.append((sid, line, details))
    return out


KU_NAMES = [
    ("digital_signature", "Digital Signature"), ("content_commitment", "Non-Repudiation"),
    ("key_encipherment", "Key Encipherment"), ("data_encipherment", "Data Encipherment"),
    ("key_agreement", "Key Agreement"), ("key_cert_sign", "Certificate Signing"),
    ("crl_sign", "CRL Signing"),
]


def format_extension(ext):
    """Return (short_value, full_text) for an extension."""
    v = ext.value
    oid = ext.oid.dotted_string
    try:
        if isinstance(v, x509.KeyUsage):
            names = [n for a, n in KU_NAMES if getattr(v, a)]
            if v.key_agreement:
                if v.encipher_only:
                    names.append("Encipher Only")
                if v.decipher_only:
                    names.append("Decipher Only")
            raw = ext_raw_value(ext)
            hexbyte = ""
            try:
                bs = der_parse(raw)[0].content
                hexbyte = f" ({bs[1:].hex()})"
            except Exception:
                pass
            s = ", ".join(names) + hexbyte
            return s, s
        if isinstance(v, x509.ExtendedKeyUsage):
            items = [oid_name(o.dotted_string) for o in v]
            return ", ".join(items), "\n".join(items)
        if isinstance(v, x509.SubjectKeyIdentifier):
            s = v.digest.hex()
            return s, s
        if isinstance(v, x509.AuthorityKeyIdentifier):
            parts = []
            if v.key_identifier:
                parts.append(f"KeyID={v.key_identifier.hex()}")
            if v.authority_cert_issuer:
                parts.append("Certificate Issuer:\n   " + "\n   ".join(fmt_general_name(g) for g in v.authority_cert_issuer))
            if v.authority_cert_serial_number is not None:
                parts.append(f"Certificate SerialNumber={v.authority_cert_serial_number:x}")
            return parts[0] if parts else "", "\n".join(parts)
        if isinstance(v, x509.BasicConstraints):
            s = f"Subject Type={'CA' if v.ca else 'End Entity'}, Path Length Constraint={'None' if v.path_length is None else v.path_length}"
            return s, s.replace(", ", "\n")
        if isinstance(v, (x509.SubjectAlternativeName, x509.IssuerAlternativeName)):
            items = [fmt_general_name(g) for g in v]
            return ", ".join(i.split("\n")[0] for i in items), "\n".join(items)
        if isinstance(v, (x509.CRLDistributionPoints, x509.FreshestCRL)):
            lines = []
            for i, dp in enumerate(v, 1):
                lines.append(f"[{i}]CRL Distribution Point")
                if dp.full_name:
                    lines.append("     Distribution Point Name:")
                    lines.append("          Full Name:")
                    for g in dp.full_name:
                        lines.append("               " + fmt_general_name(g))
                if dp.reasons:
                    lines.append("     Reasons: " + ", ".join(r.value for r in dp.reasons))
                if dp.crl_issuer:
                    lines.append("     CRL Issuer: " + ", ".join(fmt_general_name(g) for g in dp.crl_issuer))
            short = "; ".join(fmt_general_name(g) for dp in v for g in (dp.full_name or []))
            return short, "\n".join(lines)
        if isinstance(v, (x509.AuthorityInformationAccess, x509.SubjectInformationAccess)):
            lines = []
            for i, ad in enumerate(v, 1):
                lines.append(f"[{i}]Authority Info Access")
                lines.append(f"     Access Method={oid_name(ad.access_method.dotted_string)}")
                lines.append(f"     Alternative Name:\n          {fmt_general_name(ad.access_location)}")
            short = "; ".join(f"{OID_NAMES.get(a.access_method.dotted_string, '?')}: {fmt_general_name(a.access_location)}" for a in v)
            return short, "\n".join(lines)
        if isinstance(v, x509.CertificatePolicies):
            lines, shorts = [], []
            for i, p in enumerate(v, 1):
                pid = p.policy_identifier.dotted_string
                shorts.append(f"[{i}]{oid_name(pid)}")
                lines.append(f"[{i}]Certificate Policy:")
                lines.append(f"     Policy Identifier={oid_name(pid)}")
                for j, q in enumerate(p.policy_qualifiers or [], 1):
                    if isinstance(q, str):
                        lines.append(f"     [{i},{j}]Policy Qualifier Info:\n          Policy Qualifier Id=CPS\n          Qualifier:\n               {q}")
                    elif isinstance(q, x509.UserNotice):
                        lines.append(f"     [{i},{j}]Policy Qualifier Info:\n          Policy Qualifier Id=User Notice")
                        if q.explicit_text:
                            lines.append(f"          Notice Text={q.explicit_text}")
                        if q.notice_reference:
                            lines.append(f"          Notice Reference: {q.notice_reference.organization} {q.notice_reference.notice_numbers}")
            return ", ".join(shorts), "\n".join(lines)
        if isinstance(v, x509.NameConstraints):
            lines = []
            if v.permitted_subtrees:
                lines.append("Permitted:\n   " + "\n   ".join(fmt_general_name(g) for g in v.permitted_subtrees))
            if v.excluded_subtrees:
                lines.append("Excluded:\n   " + "\n   ".join(fmt_general_name(g) for g in v.excluded_subtrees))
            return "<see details>", "\n".join(lines)
        if hasattr(x509, "OCSPNoCheck") and isinstance(v, x509.OCSPNoCheck):
            return "NULL", "NULL"
    except Exception as e:  # fall through to raw decoding
        return "(decode error)", f"(decode error: {e})\n\n{der_dump(ext_raw_value(ext))}"

    raw = ext_raw_value(ext)
    if oid == "2.5.29.9":
        try:
            rows = decode_subject_directory_attributes(raw)
            # Show friendly names for well-known types, but keep the raw OID like Adobe does
            pretty = []
            for t, vs in rows:
                nm = OID_NAMES.get(t)
                for v in (vs or [""]):
                    pretty.append(f"{t}: {v}" + (f"   ({nm})" if nm else ""))
            return "<see details>", "\n".join(pretty)
        except Exception as e:
            return "<see details>", f"(could not decode: {e})\n\n{der_dump(raw)}"
    if oid == "1.3.6.1.5.5.7.1.3":
        try:
            sts = decode_qc_statements(raw)
            lines, shorts = [], []
            for sid, label, details in sts:
                shorts.append(label.split(" (")[0])
                lines.append(f"{label}" + (f"  [{sid}]" if label != sid else ""))
                for d in details:
                    lines.append(f"     {d}")
            return ", ".join(shorts), "\n".join(lines)
        except Exception as e:
            return "<see details>", f"(could not decode: {e})\n\n{der_dump(raw)}"
    dump = der_dump(raw)
    return "<see details>", dump


def ext_raw_value(ext):
    """DER bytes of an extension's value (for decoding or ASN.1 dumps)."""
    v = ext.value
    if isinstance(v, x509.UnrecognizedExtension):
        return v.value
    try:
        return v.public_bytes()
    except Exception:
        return b""


def cert_fields(cert):
    """Ordered list of (name, short, full, kind) like Windows' Details tab.
    kind: 'v1' basic field, 'ext' extension, 'crit' critical extension, 'prop' property."""
    rows = []
    rows.append(("Version", f"V{cert.version.value + 1}", f"V{cert.version.value + 1}", "v1"))
    sn = format(cert.serial_number, "x")
    if len(sn) % 2:
        sn = "0" + sn
    rows.append(("Serial number", sn, " ".join(sn[i:i + 2] for i in range(0, len(sn), 2)).upper(), "v1"))
    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig_name = OID_NAMES.get(sig_oid, getattr(cert.signature_algorithm_oid, "_name", sig_oid))
    rows.append(("Signature algorithm", sig_name, oid_name(sig_oid), "v1"))
    try:
        h = cert.signature_hash_algorithm
        rows.append(("Signature hash algorithm", h.name if h else "-", h.name if h else "-", "v1"))
    except Exception:
        pass
    rows.append(("Issuer", name_oneline(cert.issuer), "\n".join(name_lines(cert.issuer)), "v1"))
    rows.append(("Valid from", fmt_dt(not_before(cert)), fmt_dt(not_before(cert)), "v1"))
    rows.append(("Valid to", fmt_dt(not_after(cert)), fmt_dt(not_after(cert)), "v1"))
    rows.append(("Subject", name_oneline(cert.subject), "\n".join(name_lines(cert.subject)), "v1"))
    pk_short, pk_full = pubkey_desc(cert)
    pk_der = cert.public_key().public_bytes(serialization.Encoding.DER,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
    rows.append(("Public key", pk_short, pk_short + "\n\n" + pk_full + "\n\nSubjectPublicKeyInfo:\n" + hexcolon(pk_der), "v1"))
    for ext in cert.extensions:
        name = OID_NAMES.get(ext.oid.dotted_string) or getattr(ext.oid, "_name", ext.oid.dotted_string)
        if name == "Unknown OID":
            name = ext.oid.dotted_string
        short, full = format_extension(ext)
        full = f"{full}\n\n— OID {ext.oid.dotted_string}, {'CRITICAL' if ext.critical else 'not critical'}"
        rows.append((name, short, full, "crit" if ext.critical else "ext"))
    der = cert.public_bytes(serialization.Encoding.DER)
    rows.append(("Thumbprint (SHA-1)", hashlib.sha1(der).hexdigest(), hashlib.sha1(der).hexdigest(), "prop"))
    rows.append(("Thumbprint (SHA-256)", hashlib.sha256(der).hexdigest(), hashlib.sha256(der).hexdigest(), "prop"))
    return rows


def cert_purposes(cert):
    """Human-readable list of what the certificate may be used for (General tab)."""
    out = []
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if ku.content_commitment:
            out.append("Proves your identity / non-repudiation (electronic signatures)")
        if ku.digital_signature:
            out.append("Digital signature")
        if ku.key_encipherment or ku.key_agreement:
            out.append("Encryption / key exchange")
        if ku.key_cert_sign:
            out.append("Signs other certificates (CA)")
    except x509.ExtensionNotFound:
        pass
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        for o in eku:
            out.append(OID_NAMES.get(o.dotted_string, o.dotted_string))
    except x509.ExtensionNotFound:
        pass
    try:
        pol = cert.extensions.get_extension_for_class(x509.CertificatePolicies).value
        for p in pol:
            n = OID_NAMES.get(p.policy_identifier.dotted_string)
            if n and n.startswith("QCP"):
                out.append("Policy: " + n)
    except x509.ExtensionNotFound:
        pass
    return out


def is_qualified(cert):
    """True if the certificate carries the eIDAS QcCompliance statement."""
    for ext in cert.extensions:
        if ext.oid.dotted_string == "1.3.6.1.5.5.7.1.3":
            try:
                return any(s[0] == "0.4.0.1862.1.1" for s in decode_qc_statements(ext_raw_value(ext)))
            except Exception:
                return False
    return False


def cert_is_ca(c):
    """True if Basic Constraints marks the certificate as a CA."""
    try:
        return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def is_self_signed(c):
    """True if issuer == subject (a root CA)."""
    return c.issuer == c.subject


# --------------------------------------------------------------------------
# Certificate sources
# --------------------------------------------------------------------------
class CertEntry:
    """One certificate plus where it came from (token, file, download)."""
    def __init__(self, cert, source, label=""):
        self.cert = cert
        self.source = source  # human-readable source
        self.label = label
        self.der = cert.public_bytes(serialization.Encoding.DER)
        self.fp = hashlib.sha256(self.der).hexdigest()

    @property
    def title(self):
        return name_short(self.cert.subject)


KNOWN_MODULES = [
    # SafeNet / Thales Authentication Client (eToken)
    "/usr/lib/libeTPkcs11.so", "/usr/lib64/libeTPkcs11.so",
    # Thales / Gemalto IDPrime
    "/usr/lib/libIDPrimePKCS11.so", "/usr/lib/x86_64-linux-gnu/libIDPrimePKCS11.so",
    "/usr/lib/libgclib.so",
    # Bit4id
    "/usr/lib/libbit4xpki.so", "/usr/lib/libbit4ipki.so", "/usr/lib/libbit4opki.so",
    "/usr/local/lib/libbit4xpki.so", "/usr/lib/bit4id/libbit4xpki.so",
    # Charismathics / cryptovision / others
    "/usr/lib/libcmP11.so", "/usr/lib/libcvP11.so", "/usr/lib/libASEP11.so",
    "/usr/lib/libaetpkss.so", "/usr/lib/libcastle.so.1.0.0",
    "/usr/lib/WatchData/ProxKey/lib/libwdpkcs_SignatureP11.so",
    "/usr/lib/libtrustkeyp11.so",
    # OpenSC (many cards)
    "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
    "/usr/lib/opensc-pkcs11.so", "/usr/lib64/opensc-pkcs11.so",
    "/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so",
]
SKIP_MODULE_PATTERNS = ("p11-kit-trust", "gnome-keyring", "p11-kit-proxy", "libsofthsm")


def discover_modules(include_softhsm=False):
    """Find installed PKCS#11 token drivers.

    Looks at drivers registered with p11-kit (the same list Firefox, Chrome and
    LibreOffice use) plus the usual install paths of common vendor drivers.
    System-trust and keyring pseudo-tokens are skipped."""
    found = []
    # p11-kit registered modules (what Firefox/Chrome/LibreOffice usually use too)
    for d in ("/usr/share/p11-kit/modules", "/etc/pkcs11/modules",
              os.path.expanduser("~/.config/pkcs11/modules")):
        for f in glob.glob(os.path.join(d, "*.module")):
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        m = re.match(r"\s*module\s*:\s*(\S+)", line)
                        if m:
                            p = m.group(1)
                            if not os.path.isabs(p):
                                for base in ("/usr/lib/x86_64-linux-gnu/pkcs11", "/usr/lib/pkcs11",
                                             "/usr/lib/aarch64-linux-gnu/pkcs11"):
                                    if os.path.exists(os.path.join(base, p)):
                                        p = os.path.join(base, p)
                                        break
                            found.append(p)
            except OSError:
                pass
    found += KNOWN_MODULES
    found += glob.glob("/usr/lib/**/libeTPkcs11.so", recursive=False)
    out, seen = [], set()
    for p in found:
        if not os.path.exists(p):
            continue
        if any(s in os.path.basename(p) for s in SKIP_MODULE_PATTERNS):
            if not (include_softhsm and "softhsm" in p):
                continue
        rp = os.path.realpath(p)
        if rp in seen:
            continue
        seen.add(rp)
        out.append(p)
    return out


_loaded_libs = {}


def read_token_certs(module_path):
    """Read all certificate objects from every token served by a PKCS#11 driver.

    Uses a read-only session without login: certificates are public objects, so
    no PIN is needed and the private key is never touched.

    Returns list of (token_label, [CertEntry]) for every token present on the module."""
    import PyKCS11
    from PyKCS11 import LowLevel  # noqa: F401
    lib = _loaded_libs.get(module_path)
    if lib is None:
        lib = PyKCS11.PyKCS11Lib()
        lib.load(module_path)
        _loaded_libs[module_path] = lib
    result = []
    for slot in lib.getSlotList(tokenPresent=True):
        try:
            ti = lib.getTokenInfo(slot)
            tlabel = ti.label.strip() if isinstance(ti.label, str) else str(ti.label)
            tdesc = f"{tlabel} — {ti.manufacturerID.strip()} {ti.model.strip()} (S/N {ti.serialNumber.strip()})"
        except Exception:
            tdesc = f"Slot {slot}"
        entries = []
        try:
            if not (ti.flags & PyKCS11.CKF_TOKEN_INITIALIZED):
                continue
        except Exception:
            pass
        try:
            sess = lib.openSession(slot, PyKCS11.CKF_SERIAL_SESSION)
        except PyKCS11.PyKCS11Error:
            continue
        try:
            objs = sess.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE)])
            for o in objs:
                try:
                    val, label = sess.getAttributeValue(o, [PyKCS11.CKA_VALUE, PyKCS11.CKA_LABEL])
                    der = bytes(val)
                    lab = label if isinstance(label, str) else bytes(label).decode("utf-8", "replace")
                    cert = x509.load_der_x509_certificate(der)
                    entries.append(CertEntry(cert, f"Token: {tlabel}", lab))
                except Exception:
                    continue
        finally:
            try:
                sess.closeSession()
            except Exception:
                pass
        result.append((tdesc, entries))
    return result


def load_certs_from_file(path, password=None):
    """Load certificates from PEM/DER/PKCS#7/PKCS#12 files or a signed PDF."""
    with open(path, "rb") as f:
        data = f.read()
    src = f"File: {os.path.basename(path)}"
    certs = []
    if data[:5] == b"%PDF-":
        return [CertEntry(c, src) for c in certs_from_pdf(data)]
    if b"-----BEGIN" in data:
        for m in re.finditer(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", data, re.S):
            block, kind = m.group(0), m.group(1)
            try:
                if b"PKCS7" in kind:
                    certs += pkcs7.load_pem_pkcs7_certificates(block)
                elif b"CERTIFICATE" in kind:
                    certs.append(x509.load_pem_x509_certificate(block))
            except Exception:
                pass
        return [CertEntry(c, src) for c in certs]
    for loader in (lambda d: [x509.load_der_x509_certificate(d)],
                   pkcs7.load_der_pkcs7_certificates):
        try:
            certs = loader(data)
            if certs:
                return [CertEntry(c, src) for c in certs]
        except Exception:
            pass
    # PKCS#12
    try:
        p12 = pkcs12.load_pkcs12(data, password.encode() if password else None)
        if p12.cert:
            certs.append(p12.cert.certificate)
        certs += [c.certificate for c in p12.additional_certs]
        return [CertEntry(c, src) for c in certs]
    except Exception as e:
        if path.lower().endswith((".p12", ".pfx")):
            raise PasswordNeeded(str(e))
    raise ValueError("No certificates recognised in this file")


class PasswordNeeded(Exception):
    pass


def certs_from_pdf(data):
    """Extract signer + chain certificates from all signatures in a PDF."""
    certs, seen = [], set()
    for m in re.finditer(rb"/Contents\s*<([0-9A-Fa-f\s]{200,})>", data):
        hx = re.sub(rb"\s", b"", m.group(1))
        try:
            raw = binascii.unhexlify(hx)
        except binascii.Error:
            continue
        if not raw or raw[0] != 0x30:
            continue
        raw = raw[:der_total_length(raw)]
        try:
            for c in pkcs7.load_der_pkcs7_certificates(raw):
                fp = c.fingerprint(hashes.SHA256())
                if fp not in seen:
                    seen.add(fp)
                    certs.append(c)
        except Exception:
            continue
    return certs


def fetch_issuer_via_aia(cert, timeout=10):
    """Download the issuer certificate(s) from the 'CA Issuers' URL in the AIA extension."""
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound:
        return []
    out = []
    for ad in aia:
        if ad.access_method.dotted_string != "1.3.6.1.5.5.7.48.2":
            continue
        url = ad.access_location.value
        if not url.lower().startswith(("http://", "https://")):
            continue
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                data = r.read(2_000_000)
        except Exception:
            continue
        for loader in (lambda d: [x509.load_der_x509_certificate(d)],
                       lambda d: [x509.load_pem_x509_certificate(d)],
                       pkcs7.load_der_pkcs7_certificates, pkcs7.load_pem_pkcs7_certificates):
            try:
                out += loader(data)
                break
            except Exception:
                pass
    return out


def build_chain(cert, pool):
    """Return list [leaf, issuer, ..., root?] using certs in pool."""
    chain = [cert]
    cur = cert
    for _ in range(10):
        if is_self_signed(cur):
            break
        nxt = None
        for cand in pool:
            if cand.subject != cur.issuer or cand == cur:
                continue
            try:
                cur.verify_directly_issued_by(cand)
                nxt = cand
                break
            except AttributeError:      # cryptography < 40: match by name only
                nxt = cand
                break
            except Exception:
                continue
        if nxt is None:
            break
        chain.append(nxt)
        cur = nxt
    return chain


_system_roots = None


def system_trust_store():
    """SHA-256 fingerprints of Ubuntu's system CA bundle (cached)."""
    global _system_roots
    if _system_roots is None:
        _system_roots = set()
        for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"):
            if os.path.exists(p):
                try:
                    with open(p, "rb") as f:
                        data = f.read()
                    for m in re.finditer(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S):
                        try:
                            c = x509.load_pem_x509_certificate(m.group(0))
                            _system_roots.add(c.fingerprint(hashes.SHA256()))
                        except Exception:
                            pass
                except Exception:
                    pass
                break
    return _system_roots


# --------------------------------------------------------------------------
# Text mode
# --------------------------------------------------------------------------
def print_text(entries):
    """--text mode: print every field of every certificate to stdout."""
    for e in entries:
        print("=" * 78)
        print(f"{e.title}    [{e.source}{' / ' + e.label if e.label else ''}]")
        print("=" * 78)
        for name, short, full, kind in cert_fields(e.cert):
            tag = " (critical)" if kind == "crit" else ""
            print(f"\n## {name}{tag}")
            print("   " + full.replace("\n", "\n   "))
        print()


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
def run_gui(initial_files, extra_modules, include_softhsm):
    """Build and run the Qt window. Works with PyQt6, falls back to PyQt5."""
    try:
        from PyQt6 import QtCore, QtGui, QtWidgets
        Qt = QtCore.Qt
    except ImportError:
        from PyQt5 import QtCore, QtGui, QtWidgets
        Qt = QtCore.Qt

    UserRole = Qt.ItemDataRole.UserRole

    def std_icon(name):
        sp = getattr(QtWidgets.QStyle.StandardPixmap, name)
        return QtWidgets.QApplication.style().standardIcon(sp)

    class CertPanel(QtWidgets.QWidget):
        """General / Details / Certification Path tabs for one certificate."""
        openCert = QtCore.pyqtSignal(object)

        def __init__(self, main, parent=None):
            super().__init__(parent)
            self.main = main
            self.entry = None
            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(0, 0, 0, 0)
            self.tabs = QtWidgets.QTabWidget()
            lay.addWidget(self.tabs)

            # General
            gen = QtWidgets.QWidget()
            gl = QtWidgets.QVBoxLayout(gen)
            self.general = QtWidgets.QTextBrowser()
            self.general.setOpenExternalLinks(True)
            gl.addWidget(self.general)
            self.tabs.addTab(gen, "General")

            # Details
            det = QtWidgets.QWidget()
            dl = QtWidgets.QVBoxLayout(det)
            top = QtWidgets.QHBoxLayout()
            top.addWidget(QtWidgets.QLabel("Show:"))
            self.filter = QtWidgets.QComboBox()
            self.filter.addItems(["<All>", "Version 1 Fields Only", "Extensions Only",
                                  "Critical Extensions Only", "Properties Only"])
            self.filter.currentIndexChanged.connect(self.fill_details)
            top.addWidget(self.filter)
            top.addStretch(1)
            dl.addLayout(top)
            split = QtWidgets.QSplitter(Qt.Orientation.Vertical)
            self.table = QtWidgets.QTreeWidget()
            self.table.setHeaderLabels(["Field", "Value"])
            self.table.setRootIsDecorated(False)
            self.table.setAlternatingRowColors(True)
            self.table.header().resizeSection(0, 230)
            self.table.currentItemChanged.connect(self.show_field)
            split.addWidget(self.table)
            lower = QtWidgets.QWidget()
            ll = QtWidgets.QVBoxLayout(lower)
            ll.setContentsMargins(0, 0, 0, 0)
            self.value = QtWidgets.QPlainTextEdit()
            self.value.setReadOnly(True)
            f = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont)
            self.value.setFont(f)
            ll.addWidget(self.value)
            self.rawchk = QtWidgets.QCheckBox("Also show raw ASN.1 structure")
            self.rawchk.toggled.connect(lambda _: self.show_field(self.table.currentItem(), None))
            ll.addWidget(self.rawchk)
            split.addWidget(lower)
            split.setSizes([330, 260])
            dl.addWidget(split)
            btns = QtWidgets.QHBoxLayout()
            btns.addStretch(1)
            b = QtWidgets.QPushButton("Copy value")
            b.clicked.connect(lambda: QtWidgets.QApplication.clipboard().setText(self.value.toPlainText()))
            btns.addWidget(b)
            b = QtWidgets.QPushButton("Copy all fields")
            b.clicked.connect(self.copy_all)
            btns.addWidget(b)
            b = QtWidgets.QPushButton("Copy to File…")
            b.clicked.connect(lambda: self.main.export_cert(self.entry))
            btns.addWidget(b)
            dl.addLayout(btns)
            self.tabs.addTab(det, "Details")

            # Path
            path = QtWidgets.QWidget()
            pl = QtWidgets.QVBoxLayout(path)
            pl.addWidget(QtWidgets.QLabel("Certification path:"))
            self.pathtree = QtWidgets.QTreeWidget()
            self.pathtree.setHeaderHidden(True)
            self.pathtree.itemDoubleClicked.connect(self.path_open)
            pl.addWidget(self.pathtree)
            hb = QtWidgets.QHBoxLayout()
            self.fetchbtn = QtWidgets.QPushButton("Download missing issuers (AIA)")
            self.fetchbtn.setToolTip("Downloads the issuing CA certificates from the URLs in the "
                                     "'Authority Information Access' extension")
            self.fetchbtn.clicked.connect(self.fetch_issuers)
            hb.addWidget(self.fetchbtn)
            hb.addStretch(1)
            vb = QtWidgets.QPushButton("View Certificate")
            vb.clicked.connect(lambda: self.path_open(self.pathtree.currentItem(), 0))
            hb.addWidget(vb)
            pl.addLayout(hb)
            pl.addWidget(QtWidgets.QLabel("Certificate status:"))
            self.status = QtWidgets.QTextBrowser()
            self.status.setMaximumHeight(110)
            pl.addWidget(self.status)
            self.tabs.addTab(path, "Certification Path")

            # Policies / ASN.1 dump of whole cert
            asn = QtWidgets.QPlainTextEdit()
            asn.setReadOnly(True)
            asn.setFont(f)
            self.asn = asn
            self.tabs.addTab(asn, "ASN.1")

            self.clear()

        def clear(self):
            self.entry = None
            self.general.setHtml("<p style='color:gray'>Select a certificate on the left.</p>")
            self.table.clear()
            self.value.clear()
            self.pathtree.clear()
            self.status.clear()
            self.asn.clear()

        def set_entry(self, entry):
            self.entry = entry
            self.rows = cert_fields(entry.cert)
            self.fill_general()
            self.fill_details()
            self.fill_path()
            self.asn.setPlainText(der_dump(entry.der))

        def fill_general(self):
            c = self.entry.cert
            now = datetime.datetime.now(datetime.timezone.utc)
            if now < not_before(c):
                st = "<span style='color:#b36b00'>⚠ This certificate is not yet valid.</span>"
            elif now > not_after(c):
                st = "<span style='color:#c00'>⛔ This certificate has expired.</span>"
            else:
                left = (not_after(c) - now).days
                st = f"<span style='color:#080'>✔ Currently within its validity period ({left} days left).</span>"
            purposes = cert_purposes(c) or ["All application policies"]
            q = ""
            if is_qualified(c):
                q = ("<p style='background:#e8f0ff;padding:6px'>🇪🇺 <b>EU qualified certificate</b> "
                     "(QcCompliance statement present)</p>")
            esc = lambda s: (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
            html = f"""
            <h2 style='margin-bottom:2px'>Certificate Information</h2>
            <p><b>This certificate is intended for the following purpose(s):</b></p>
            <ul>{''.join(f'<li>{esc(p)}</li>' for p in purposes)}</ul>
            {q}
            <hr>
            <table cellpadding=4>
            <tr><td><b>Issued to:</b></td><td>{esc(name_short(c.subject))}</td></tr>
            <tr><td><b>Issued by:</b></td><td>{esc(name_short(c.issuer))}</td></tr>
            <tr><td><b>Valid from</b></td><td>{not_before(c).astimezone():%Y-%m-%d %H:%M} <b>to</b> {not_after(c).astimezone():%Y-%m-%d %H:%M}</td></tr>
            <tr><td><b>Source:</b></td><td>{esc(self.entry.source)}{(' — label “' + esc(self.entry.label) + '”') if self.entry.label else ''}</td></tr>
            </table>
            <p>{st}</p>
            <hr><p><b>Subject</b><br>{'<br>'.join(esc(l) for l in name_lines(c.subject))}</p>
            <p><b>Issuer</b><br>{'<br>'.join(esc(l) for l in name_lines(c.issuer))}</p>
            """
            self.general.setHtml(html)

        def fill_details(self):
            if not self.entry:
                return
            mode = self.filter.currentIndex()
            want = {0: None, 1: {"v1"}, 2: {"ext", "crit"}, 3: {"crit"}, 4: {"prop"}}[mode]
            self.table.clear()
            icon_f = std_icon("SP_FileIcon")
            icon_e = std_icon("SP_FileDialogDetailedView")
            icon_c = std_icon("SP_MessageBoxWarning")
            icon_p = std_icon("SP_FileDialogInfoView")
            for name, short, full, kind in self.rows:
                if want and kind not in want:
                    continue
                it = QtWidgets.QTreeWidgetItem([name, short.replace("\n", " ")])
                it.setIcon(0, {"v1": icon_f, "ext": icon_e, "crit": icon_c, "prop": icon_p}[kind])
                it.setData(0, UserRole, (name, full, kind))
                if kind == "crit":
                    it.setToolTip(0, "Critical extension")
                self.table.addTopLevelItem(it)
            if self.table.topLevelItemCount():
                self.table.setCurrentItem(self.table.topLevelItem(0))

        def show_field(self, cur, _prev):
            if cur is None:
                self.value.clear()
                return
            name, full, kind = cur.data(0, UserRole)
            text = full
            if self.rawchk.isChecked() and kind in ("ext", "crit"):
                for ext in self.entry.cert.extensions:
                    n = OID_NAMES.get(ext.oid.dotted_string) or getattr(ext.oid, "_name", "")
                    if n == name or ext.oid.dotted_string == name:
                        text += "\n\n——— raw ASN.1 ———\n" + der_dump(ext_raw_value(ext))
                        break
            self.value.setPlainText(text)

        def copy_all(self):
            lines = [f"{n}:\n    " + full.replace("\n", "\n    ") for n, s, full, k in self.rows]
            QtWidgets.QApplication.clipboard().setText("\n".join(lines))

        def fill_path(self):
            self.pathtree.clear()
            pool = [e.cert for e in self.main.all_entries()]
            chain = build_chain(self.entry.cert, pool)
            parent = None
            items = []
            for c in reversed(chain):
                it = QtWidgets.QTreeWidgetItem([name_short(c.subject)])
                it.setData(0, UserRole, c)
                it.setIcon(0, std_icon("SP_DialogApplyButton"))
                if parent is None:
                    self.pathtree.addTopLevelItem(it)
                else:
                    parent.addChild(it)
                parent = it
                items.append(it)
            self.pathtree.expandAll()
            if items:
                self.pathtree.setCurrentItem(items[-1])
            top = chain[-1]
            now = datetime.datetime.now(datetime.timezone.utc)
            msgs = []
            expired = [c for c in chain if not (not_before(c) <= now <= not_after(c))]
            if expired:
                msgs.append("⚠ One or more certificates in the path are outside their validity period.")
            if not is_self_signed(top):
                msgs.append(f"⚠ The issuer certificate “{name_short(top.issuer)}” is not available. "
                            "Click “Download missing issuers” to fetch it.")
                self.fetchbtn.setEnabled(True)
            else:
                self.fetchbtn.setEnabled(False)
                if top.fingerprint(hashes.SHA256()) in system_trust_store():
                    msgs.append("✔ The path ends at a root CA trusted by this system.")
                else:
                    msgs.append("ℹ The path ends at a root CA that is not in Ubuntu's TLS trust store. "
                                "This is normal for EU qualified signature CAs — Adobe and other signature "
                                "validators trust them through the EU Trusted Lists (EUTL) instead.")
            if not expired and is_self_signed(top):
                msgs.insert(0, "✔ The certificate path was built successfully and all signatures verify.")
            self.status.setPlainText("\n".join(msgs))

        def fetch_issuers(self):
            QtWidgets.QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
            added = 0
            try:
                cur = build_chain(self.entry.cert, [e.cert for e in self.main.all_entries()])[-1]
                for _ in range(6):
                    if is_self_signed(cur):
                        break
                    got = fetch_issuer_via_aia(cur)
                    if not got:
                        break
                    for c in got:
                        if self.main.add_downloaded(c):
                            added += 1
                    chain = build_chain(cur, [e.cert for e in self.main.all_entries()])
                    if len(chain) < 2:
                        break
                    cur = chain[-1]
            finally:
                QtWidgets.QApplication.restoreOverrideCursor()
            self.fill_path()
            if not added:
                QtWidgets.QMessageBox.information(self, APP_NAME,
                                                  "No issuer certificates could be downloaded "
                                                  "(no AIA URL, or no network).")

        def path_open(self, item, _col):
            if item is None:
                return
            c = item.data(0, UserRole)
            e = self.main.find_entry(c) or CertEntry(c, "Certification path")
            dlg = CertDialog(self.main, e)
            dlg.show()

    class CertDialog(QtWidgets.QDialog):
        def __init__(self, main, entry):
            super().__init__(main)
            self.setWindowTitle(f"Certificate — {entry.title}")
            self.resize(720, 680)
            lay = QtWidgets.QVBoxLayout(self)
            p = CertPanel(main)
            lay.addWidget(p)
            p.set_entry(entry)
            bb = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok)
            bb.accepted.connect(self.accept)
            lay.addWidget(bb)

    class Main(QtWidgets.QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle(APP_NAME)
            self.resize(1180, 760)
            self.extra_modules = list(extra_modules)
            self.file_entries = {}      # path -> [CertEntry]
            self.token_entries = []     # [(module, token_desc, [CertEntry])]
            self.downloaded = []        # [CertEntry]

            tb = self.addToolBar("Main")
            tb.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            a = tb.addAction(std_icon("SP_BrowserReload"), "Rescan tokens")
            a.triggered.connect(self.scan_tokens)
            a = tb.addAction(std_icon("SP_DialogOpenButton"), "Open file…")
            a.triggered.connect(self.open_file)
            a = tb.addAction(std_icon("SP_DriveHDIcon"), "Add PKCS#11 driver…")
            a.triggered.connect(self.add_module)
            a = tb.addAction(std_icon("SP_DialogSaveButton"), "Export…")
            a.triggered.connect(lambda: self.export_cert(self.panel.entry))
            a = tb.addAction(std_icon("SP_MessageBoxInformation"), "About")
            a.triggered.connect(self.about)

            split = QtWidgets.QSplitter()
            self.tree = QtWidgets.QTreeWidget()
            self.tree.setHeaderLabels(["Certificates", "Expires"])
            self.tree.header().resizeSection(0, 290)
            self.tree.currentItemChanged.connect(self.on_select)
            split.addWidget(self.tree)
            self.panel = CertPanel(self)
            split.addWidget(self.panel)
            split.setSizes([400, 780])
            self.setCentralWidget(split)
            self.setAcceptDrops(True)
            self.statusBar()

            self.include_softhsm = include_softhsm
            QtCore.QTimer.singleShot(0, self.startup)

        # ---- data helpers
        def all_entries(self):
            out = []
            for _m, _t, es in self.token_entries:
                out += es
            for es in self.file_entries.values():
                out += es
            out += self.downloaded
            return out

        def find_entry(self, cert):
            fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
            for e in self.all_entries():
                if e.fp == fp:
                    return e
            return None

        def add_downloaded(self, cert):
            if self.find_entry(cert):
                return False
            self.downloaded.append(CertEntry(cert, "Downloaded via AIA"))
            self.rebuild_tree(keep=True)
            return True

        # ---- actions
        def startup(self):
            self.scan_tokens()
            for p in initial_files:
                self.load_file(p)

        def scan_tokens(self):
            QtWidgets.QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
            errors = []
            mods = []
            self.token_entries = []
            try:
                try:
                    import PyKCS11  # noqa: F401
                except ImportError:
                    errors.append("Python module PyKCS11 is not installed "
                                  "(sudo apt install python3-pykcs11) — only files can be opened.")
                else:
                    mods = discover_modules(self.include_softhsm)
                    for m in self.extra_modules:
                        if m not in mods:
                            mods.append(m)
                for m in mods:
                    try:
                        for tdesc, entries in read_token_certs(m):
                            self.token_entries.append((m, tdesc, entries))
                    except Exception as e:
                        errors.append(f"{os.path.basename(m)}: {e}")
            finally:
                QtWidgets.QApplication.restoreOverrideCursor()
            self.rebuild_tree()
            n = sum(len(es) for _m, _t, es in self.token_entries)
            msg = f"{len(self.token_entries)} token(s), {n} certificate(s) found"
            if not mods:
                msg += " — no PKCS#11 driver found; use “Add PKCS#11 driver…”"
            self.statusBar().showMessage(msg)
            if errors:
                self.statusBar().setToolTip("\n".join(errors))

        def rebuild_tree(self, keep=False):
            cur_fp = self.panel.entry.fp if (keep and self.panel.entry) else None
            self.tree.clear()
            sel = None
            first = None

            def add_cert(parent, e):
                nonlocal sel, first
                t = e.title + (f"   [{e.label}]" if e.label and e.label != e.title else "")
                it = QtWidgets.QTreeWidgetItem([t, not_after(e.cert).astimezone().strftime("%Y-%m-%d")])
                it.setData(0, UserRole, e)
                it.setIcon(0, std_icon("SP_FileDialogContentsView"))
                tip = f"Subject: {name_oneline(e.cert.subject)}\nIssuer: {name_oneline(e.cert.issuer)}"
                it.setToolTip(0, tip)
                if datetime.datetime.now(datetime.timezone.utc) > not_after(e.cert):
                    it.setForeground(1, QtGui.QBrush(QtGui.QColor("#c00")))
                parent.addChild(it)
                if cur_fp and e.fp == cur_fp:
                    sel = it
                if first is None and not _is_ca(e.cert):
                    first = it

            def _is_ca(c):
                try:
                    return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                except x509.ExtensionNotFound:
                    return False

            if not self.token_entries:
                root = QtWidgets.QTreeWidgetItem(["No smart card / token detected"])
                root.setIcon(0, std_icon("SP_MessageBoxWarning"))
                root.setToolTip(0, self.statusBar().toolTip() or "Plug in the token and click Rescan")
                self.tree.addTopLevelItem(root)
            for m, tdesc, entries in self.token_entries:
                root = QtWidgets.QTreeWidgetItem([tdesc])
                root.setIcon(0, std_icon("SP_DriveHDIcon"))
                root.setToolTip(0, f"PKCS#11 driver: {m}")
                self.tree.addTopLevelItem(root)
                for e in entries:
                    add_cert(root, e)
                if not entries:
                    root.addChild(QtWidgets.QTreeWidgetItem(["(no certificates visible)"]))
            for path, entries in self.file_entries.items():
                root = QtWidgets.QTreeWidgetItem([os.path.basename(path)])
                root.setIcon(0, std_icon("SP_FileIcon"))
                root.setToolTip(0, path)
                self.tree.addTopLevelItem(root)
                for e in entries:
                    add_cert(root, e)
            if self.downloaded:
                root = QtWidgets.QTreeWidgetItem(["Downloaded issuer certificates"])
                root.setIcon(0, std_icon("SP_ArrowDown"))
                self.tree.addTopLevelItem(root)
                for e in self.downloaded:
                    add_cert(root, e)
            self.tree.expandAll()
            target = sel or first
            if target:
                self.tree.setCurrentItem(target)

        def on_select(self, cur, _prev):
            if cur is None:
                return
            e = cur.data(0, UserRole)
            if isinstance(e, CertEntry):
                self.panel.set_entry(e)

        def open_file(self):
            paths, _ = QtWidgets.QFileDialog.getOpenFileNames(
                self, "Open certificate or signed PDF", os.path.expanduser("~"),
                "Certificates and signed PDFs (*.cer *.crt *.pem *.der *.p7b *.p7c *.p7s *.p12 *.pfx *.pdf);;All files (*)")
            for p in paths:
                self.load_file(p)

        def load_file(self, path, password=None):
            try:
                entries = load_certs_from_file(path, password)
            except PasswordNeeded:
                pw, ok = QtWidgets.QInputDialog.getText(self, APP_NAME, f"Password for {os.path.basename(path)}:",
                                                        QtWidgets.QLineEdit.EchoMode.Password)
                if ok:
                    return self.load_file(path, pw)
                return
            except Exception as e:
                QtWidgets.QMessageBox.warning(self, APP_NAME, f"{os.path.basename(path)}:\n{e}")
                return
            if not entries:
                QtWidgets.QMessageBox.information(self, APP_NAME, f"No certificates found in {os.path.basename(path)}.")
                return
            self.file_entries[path] = entries
            self.rebuild_tree()
            # select first cert from that file
            for i in range(self.tree.topLevelItemCount()):
                r = self.tree.topLevelItem(i)
                if r.toolTip(0) == path and r.childCount():
                    pick = r.child(0)
                    for j in range(r.childCount()):
                        e = r.child(j).data(0, UserRole)
                        if isinstance(e, CertEntry) and not cert_is_ca(e.cert):
                            pick = r.child(j)
                            break
                    self.tree.setCurrentItem(pick)

        def add_module(self):
            p, _ = QtWidgets.QFileDialog.getOpenFileName(
                self, "Select the token's PKCS#11 library (.so)", "/usr/lib", "PKCS#11 library (*.so *.so.*);;All files (*)")
            if p:
                self.extra_modules.append(p)
                self.scan_tokens()

        def export_cert(self, entry):
            if not entry:
                return
            fn = re.sub(r"[^\w.\- ]+", "_", entry.title) or "certificate"
            p, flt = QtWidgets.QFileDialog.getSaveFileName(
                self, "Export certificate", os.path.join(os.path.expanduser("~"), fn + ".cer"),
                "DER encoded binary X.509 (*.cer);;Base-64 encoded X.509 (*.pem *.crt);;Text dump (*.txt)")
            if not p:
                return
            if "Text" in flt:
                data = "\n".join(f"{n}:\n    " + full.replace("\n", "\n    ")
                                 for n, s, full, k in cert_fields(entry.cert)).encode()
            elif "Base-64" in flt:
                data = entry.cert.public_bytes(serialization.Encoding.PEM)
            else:
                data = entry.der
            with open(p, "wb") as f:
                f.write(data)
            self.statusBar().showMessage(f"Saved {p}", 5000)

        def about(self):
            mods = "\n".join(m for m, _t, _e in self.token_entries) or "(none)"
            QtWidgets.QMessageBox.about(self, APP_NAME,
                f"<b>{APP_NAME} {APP_VERSION}</b><br>Views X.509 certificates from smart cards "
                f"(PKCS#11), certificate files and signed PDFs.<br><br>"
                f"<b>PKCS#11 drivers in use:</b><br><pre>{mods}</pre>"
                f"<b>Scan messages:</b><br><pre>{self.statusBar().toolTip() or '(none)'}</pre>")

        # drag & drop
        def dragEnterEvent(self, ev):
            if ev.mimeData().hasUrls():
                ev.acceptProposedAction()

        def dropEvent(self, ev):
            for u in ev.mimeData().urls():
                if u.isLocalFile():
                    self.load_file(u.toLocalFile())

    app = QtWidgets.QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    w = Main()
    w.show()
    # Developer helper: CERTVIEWER_SCREENSHOT=/tmp/shot saves PNGs of the three
    # main tabs and exits (used to make the README screenshots).
    if os.environ.get("CERTVIEWER_SCREENSHOT"):
        def shot():
            for idx, name in enumerate(["general", "details", "path"]):
                w.panel.tabs.setCurrentIndex(idx)
                if name == "details":
                    for i in range(w.panel.table.topLevelItemCount()):
                        if w.panel.table.topLevelItem(i).text(0) == "Subject Directory Attributes":
                            w.panel.table.setCurrentItem(w.panel.table.topLevelItem(i))
                app.processEvents()
                w.grab().save(os.environ["CERTVIEWER_SCREENSHOT"] + f"_{name}.png")
            app.quit()
        QtCore.QTimer.singleShot(1500, shot)
    return app.exec()


def main():
    """Parse command-line options and start the GUI or the text mode."""
    args = sys.argv[1:]
    text = "--text" in args
    softhsm = "--softhsm" in args
    modules = []
    files = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--module" and i + 1 < len(args):
            modules.append(args[i + 1])
            i += 2
            continue
        if a in ("-h", "--help"):
            print(__doc__)
            print("Options: --module /path/to/pkcs11.so   use this token driver (repeatable)\n"
                  "         --text                         print to terminal instead of GUI")
            return 0
        if not a.startswith("--"):
            files.append(a)
        i += 1
    if text:
        entries = []
        try:
            import PyKCS11  # noqa: F401
            mods = discover_modules(softhsm) + modules
            for m in mods:
                try:
                    for tdesc, es in read_token_certs(m):
                        print(f"# Token: {tdesc}  (driver {m})", file=sys.stderr)
                        entries += es
                except Exception as e:
                    print(f"# {m}: {e}", file=sys.stderr)
        except ImportError:
            print("# PyKCS11 not installed: tokens skipped", file=sys.stderr)
        for f in files:
            entries += load_certs_from_file(f)
        print_text(entries)
        return 0
    return run_gui(files, modules, softhsm)


if __name__ == "__main__":
    sys.exit(main())
