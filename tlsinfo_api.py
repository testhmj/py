from fastapi import APIRouter, HTTPException, Query
import ssl
import socket
import datetime
from cryptography import x509
from cryptography.hazmat.backends import default_backend

router = APIRouter(tags=["TLS Info"])


def read_certificate_details(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ss:
                cert_der = ss.getpeercert(binary_form=True)
                protocol = ss.version()
                cipher = ss.cipher()
    except Exception as e:
        raise HTTPException(502, f"TLS connection failed: {str(e)}")

    cert = x509.load_der_x509_certificate(cert_der, default_backend())

    subject = {attr.oid._name: attr.value for attr in cert.subject}
    issuer  = {attr.oid._name: attr.value for attr in cert.issuer}

    not_before = cert.not_valid_before
    not_after  = cert.not_valid_after
    days_left  = (not_after - datetime.datetime.utcnow()).days

    try:
        san_ext  = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_list = san_ext.value.get_values_for_type(x509.DNSName)
    except Exception:
        san_list = []

    try:
        key_size = cert.public_key().key_size
    except Exception:
        key_size = None

    try:
        sig_alg = cert.signature_hash_algorithm.name
    except Exception:
        sig_alg = None

    cipher_info = None
    if cipher:
        cipher_info = {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]}

    return {
        "host": host,
        "protocol": protocol,
        "cipher": cipher_info,
        "certificate": {
            "subject": subject,
            "issuer": issuer,
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_until_expiry": days_left,
            "serial_number": format(cert.serial_number, "x"),
            "version": cert.version.name,
            "san_dns": san_list,
            "key_size_bits": key_size,
            "signature_algorithm": sig_alg,
        },
    }


def test_protocol(host: str, version: str) -> str:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        if version == "TLS1.2":
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        elif version == "TLS1.3":
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3

        with socket.create_connection((host, 443), timeout=3) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                return "supported"
    except Exception:
        return "not supported"


@router.get("/tlsinfo-full")
async def tlsinfo_full(
    host: str = Query(..., description="Hostname to inspect"),
    port: int = 443,
):
    info = read_certificate_details(host, port)
    info["protocol_support"] = {
        "TLS1.2": test_protocol(host, "TLS1.2"),
        "TLS1.3": test_protocol(host, "TLS1.3"),
    }
    return info
