# Copyright (c) Ansible Project
# GNU General Public License v3.0+ (see LICENSES/GPL-3.0-or-later.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import typing as t

import pytest

from ansible_collections.community.crypto.plugins.module_utils._openssh.utils import (
    OpensshParser,
    _OpensshWriter,
    parse_openssh_version,
)

SSH_VERSION_STRING = "OpenSSH_7.9p1, OpenSSL 1.1.0i-fips  14 Aug 2018"
SSH_VERSION_NUMBER = "7.9"

VALID_BOOLEAN: list[bool] = [True, False]
INVALID_BOOLEAN: list[t.Any] = [0x02]
VALID_UINT32: list[int] = [
    0x00,
    0x01,
    0x01234567,
    0xFFFFFFFF,
]
INVALID_UINT32: list[int] = [
    0xFFFFFFFFF,
    -1,
]
VALID_UINT64: list[int] = [
    0x00,
    0x01,
    0x0123456789ABCDEF,
    0xFFFFFFFFFFFFFFFF,
]
INVALID_UINT64: list[int] = [
    0xFFFFFFFFFFFFFFFFF,
    -1,
]
VALID_STRING: list[bytes] = [
    b"test string",
]
INVALID_STRING: list[t.Any] = [
    [],
]
# See https://datatracker.ietf.org/doc/html/rfc4251#section-5 for examples source
VALID_MPINT: list[int] = [
    0x00,
    0x9A378F9B2E332A7,
    0x80,
    -0x1234,
    -0xDEADBEEF,
    # Additional large int test
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
]
INVALID_MPINT: list[t.Any] = [
    [],
]


def test_parse_openssh_version() -> None:
    assert parse_openssh_version(SSH_VERSION_STRING) == SSH_VERSION_NUMBER


@pytest.mark.parametrize("boolean", VALID_BOOLEAN)
def test_valid_boolean(boolean: bool) -> None:
    assert (
        OpensshParser(data=_OpensshWriter().boolean(boolean).bytes()).boolean()
        == boolean
    )


@pytest.mark.parametrize("boolean", INVALID_BOOLEAN)
def test_invalid_boolean(boolean: t.Any) -> None:
    with pytest.raises(TypeError):
        _OpensshWriter().boolean(boolean)


@pytest.mark.parametrize("uint32", VALID_UINT32)
def test_valid_uint32(uint32: int) -> None:
    assert (
        OpensshParser(data=_OpensshWriter().uint32(uint32).bytes()).uint32() == uint32
    )


@pytest.mark.parametrize("uint32", INVALID_UINT32)
def test_invalid_uint32(uint32: int) -> None:
    with pytest.raises(ValueError):
        _OpensshWriter().uint32(uint32)


@pytest.mark.parametrize("uint64", VALID_UINT64)
def test_valid_uint64(uint64: int) -> None:
    assert (
        OpensshParser(data=_OpensshWriter().uint64(uint64).bytes()).uint64() == uint64
    )


@pytest.mark.parametrize("uint64", INVALID_UINT64)
def test_invalid_uint64(uint64: int) -> None:
    with pytest.raises(ValueError):
        _OpensshWriter().uint64(uint64)


@pytest.mark.parametrize("ssh_string", VALID_STRING)
def test_valid_string(ssh_string: bytes) -> None:
    assert (
        OpensshParser(data=_OpensshWriter().string(ssh_string).bytes()).string()
        == ssh_string
    )


@pytest.mark.parametrize("ssh_string", INVALID_STRING)
def test_invalid_string(ssh_string: t.Any) -> None:
    with pytest.raises(TypeError):
        _OpensshWriter().string(ssh_string)


@pytest.mark.parametrize("mpint", VALID_MPINT)
def test_valid_mpint(mpint: int) -> None:
    assert OpensshParser(data=_OpensshWriter().mpint(mpint).bytes()).mpint() == mpint


@pytest.mark.parametrize("mpint", INVALID_MPINT)
def test_invalid_mpint(mpint: t.Any) -> None:
    with pytest.raises(TypeError):
        _OpensshWriter().mpint(mpint)


def test_valid_seek() -> None:
    buffer = bytearray(b"buffer")
    parser = OpensshParser(data=buffer)
    parser.seek(len(buffer))
    assert parser.remaining_bytes() == 0
    parser.seek(-len(buffer))
    assert parser.remaining_bytes() == len(buffer)


def test_invalid_seek() -> None:
    buffer = b"buffer"
    parser = OpensshParser(data=buffer)

    with pytest.raises(ValueError):
        parser.seek(len(buffer) + 1)

    with pytest.raises(ValueError):
        parser.seek(-1)


def test_writer_bytes() -> None:
    buffer = bytearray(b"buffer")
    assert _OpensshWriter(buffer=buffer).bytes() == buffer


VALID_UBYTE: list[int] = [
    0x00,
    0x01,
    0x05,
    0xFF,
]
INVALID_UBYTE: list[int] = [
    0x100,
    -1,
]
INVALID_UBYTE_TYPES: list[t.Any] = [
    True,
    False,
    "a",
    1.0,
    None,
    b"\x01",
]


@pytest.mark.parametrize("ubyte", VALID_UBYTE)
def test_valid_ubyte(ubyte: int) -> None:
    assert OpensshParser(data=_OpensshWriter().ubyte(ubyte).bytes()).ubyte() == ubyte


@pytest.mark.parametrize("ubyte", INVALID_UBYTE)
def test_invalid_ubyte(ubyte: int) -> None:
    with pytest.raises(ValueError):
        _OpensshWriter().ubyte(ubyte)


@pytest.mark.parametrize("ubyte", INVALID_UBYTE_TYPES)
def test_invalid_ubyte_type(ubyte: t.Any) -> None:
    with pytest.raises(TypeError):
        _OpensshWriter().ubyte(ubyte)


def test_ubyte_empty_buffer() -> None:
    with pytest.raises(ValueError):
        OpensshParser(data=b"").ubyte()


def test_ubyte_cursor_advancement() -> None:
    data = _OpensshWriter().ubyte(0x01).uint32(42).bytes()
    parser = OpensshParser(data=data)
    assert parser.ubyte() == 0x01
    assert parser.uint32() == 42
    assert parser.remaining_bytes() == 0


def test_signature_data_sk_ed25519() -> None:
    r_bytes = bytes(range(32))
    s_bytes = bytes(range(32, 64))
    flags = 0x01
    counter = 42

    sig_string = (
        _OpensshWriter()
        .string(b"sk-ssh-ed25519@openssh.com")
        .string(r_bytes + s_bytes)
        .ubyte(flags)
        .uint32(counter)
        .bytes()
    )

    data = OpensshParser.signature_data(signature_string=sig_string)
    assert data["signature_type"] == b"sk-ssh-ed25519@openssh.com"
    assert data["R"] == int.from_bytes(r_bytes, "little")
    assert data["S"] == int.from_bytes(s_bytes, "little")
    assert data["flags"] == flags
    assert data["counter"] == counter


def test_signature_data_sk_ecdsa_nistp256() -> None:
    r_val = 0x1234567890ABCDEF
    s_val = 0xFEDCBA0987654321
    flags = 0x05
    counter = 100

    ecdsa_blob = _OpensshWriter().mpint(r_val).mpint(s_val).bytes()
    sig_string = (
        _OpensshWriter()
        .string(b"sk-ecdsa-sha2-nistp256@openssh.com")
        .string(ecdsa_blob)
        .ubyte(flags)
        .uint32(counter)
        .bytes()
    )

    data = OpensshParser.signature_data(signature_string=sig_string)
    assert data["signature_type"] == b"sk-ecdsa-sha2-nistp256@openssh.com"
    assert data["r"] == r_val
    assert data["s"] == s_val
    assert data["flags"] == flags
    assert data["counter"] == counter


@pytest.mark.parametrize(
    "sig_type,sig_blob",
    [
        (b"sk-ssh-ed25519@openssh.com", b"\x00" * 64),
        (
            b"sk-ecdsa-sha2-nistp256@openssh.com",
            _OpensshWriter().mpint(1).mpint(2).bytes(),
        ),
    ],
)
def test_signature_data_sk_truncated_and_trailing(
    sig_type: bytes, sig_blob: bytes
) -> None:
    missing_flags_and_counter = (
        _OpensshWriter().string(sig_type).string(sig_blob).bytes()
    )
    with pytest.raises(ValueError):
        OpensshParser.signature_data(signature_string=missing_flags_and_counter)

    for extra in (b"", b"\x00", b"\x00\x00", b"\x00\x00\x00"):
        truncated_counter = (
            _OpensshWriter().string(sig_type).string(sig_blob).ubyte(0x01).bytes()
            + extra
        )
        with pytest.raises(ValueError):
            OpensshParser.signature_data(signature_string=truncated_counter)

    trailing_bytes = (
        _OpensshWriter().string(sig_type).string(sig_blob).ubyte(0x01).uint32(7).bytes()
        + b"\x00"
    )
    with pytest.raises(ValueError, match="Unexpected trailing data"):
        OpensshParser.signature_data(signature_string=trailing_bytes)


@pytest.mark.parametrize(
    "sig_type,bad_blob",
    [
        (b"ssh-ed25519", b"\x00" * 32),
        (b"sk-ssh-ed25519@openssh.com", b"\x00" * 32),
        (b"sk-ssh-ed25519@openssh.com", b"\x00" * 65),
        (b"sk-ecdsa-sha2-nistp256@openssh.com", _OpensshWriter().mpint(1).bytes()),
        (
            b"sk-ecdsa-sha2-nistp256@openssh.com",
            _OpensshWriter().mpint(1).mpint(2).bytes() + b"\x00",
        ),
    ],
)
def test_signature_data_invalid_blob(sig_type: bytes, bad_blob: bytes) -> None:
    writer = _OpensshWriter().string(sig_type).string(bad_blob)
    if sig_type.startswith(b"sk-"):
        writer.ubyte(0x01).uint32(1)
    with pytest.raises(ValueError):
        OpensshParser.signature_data(signature_string=writer.bytes())


@pytest.mark.parametrize("sig_type", [b"unknown-algo", b""])
def test_signature_data_invalid_type(sig_type: bytes) -> None:
    sig_string = _OpensshWriter().string(sig_type).string(b"blob").bytes()
    with pytest.raises(ValueError, match="is not a valid signature type"):
        OpensshParser.signature_data(signature_string=sig_string)
