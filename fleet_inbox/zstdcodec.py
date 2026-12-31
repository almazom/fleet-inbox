"""Shared zstd codec helpers (single-shot libzstd via ctypes + stdlib fallback).

Why this exists: the previous `_compress_zstd` fallback
invoked the `zstd` CLI over a stdin PIPE, which produces frames with an UNKNOWN
content size (`ZSTD_getFrameContentSize` = UINT64_MAX). Our reader's libzstd path
requires a known size and rejected those frames, silently dropping codec-1 rows
(a pre-existing test failure on Python < 3.14 hosts). Single-shot
`ZSTD_compress` always writes the content size into the frame header, so frames
are self-describing and portable to every decoder.
"""

from __future__ import annotations

import ctypes
from typing import Any

try:  # Python 3.14+ stdlib
    from compression import zstd as _stdlib_zstd  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - depends on interpreter version
    _stdlib_zstd = None

_LIBZSTD_CANDIDATES = (
    "/opt/homebrew/lib/libzstd.dylib",
    "/usr/local/lib/libzstd.dylib",
    "libzstd.so.1",
)
_libzstd_cache: Any = None
_libzstd_tried = False

ZSTD_CONTENT_SIZE_UNKNOWN = 18446744073709551615  # (uint64)-1
ZSTD_CONTENT_SIZE_ERROR = 18446744073709551614  # (uint64)-2


class _ZSTDInBuffer(ctypes.Structure):
    _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


class _ZSTDOutBuffer(ctypes.Structure):
    _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


def _declare_stream_signatures(lib: Any) -> None:
    # CRITICAL: ZSTD_createDStream returns a POINTER. Without restype=c_void_p ctypes
    # truncates the handle to a 32-bit int -> garbage pointer -> SIGSEGV (observed).
    lib.ZSTD_createDStream.argtypes = []
    lib.ZSTD_createDStream.restype = ctypes.c_void_p
    lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_freeDStream.restype = ctypes.c_size_t
    lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_initDStream.restype = ctypes.c_size_t
    lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ZSTDOutBuffer), ctypes.POINTER(_ZSTDInBuffer)]
    lib.ZSTD_decompressStream.restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    lib.ZSTD_isError.restype = ctypes.c_uint
    lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
    lib.ZSTD_getErrorName.restype = ctypes.c_char_p


def get_libzstd() -> Any:
    """Load libzstd once via ctypes (homebrew and linux paths), signatures declared."""
    global _libzstd_cache, _libzstd_tried
    if _libzstd_tried:
        return _libzstd_cache
    _libzstd_tried = True
    for candidate in _LIBZSTD_CANDIDATES:
        try:
            lib = ctypes.CDLL(candidate)
            _declare_stream_signatures(lib)
            _libzstd_cache = lib
            break
        except OSError:
            continue
    return _libzstd_cache


def compress(data: bytes, level: int = 3) -> bytes:
    """Compress to a self-describing zstd frame (content size always present)."""
    if _stdlib_zstd is not None:
        return _stdlib_zstd.compress(data)
    lib = get_libzstd()
    if lib is None:
        raise RuntimeError(
            "zstd compression unavailable (no stdlib compression.zstd and no libzstd)"
        )
    lib.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
    lib.ZSTD_compressBound.restype = ctypes.c_size_t
    lib.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
    lib.ZSTD_compress.restype = ctypes.c_size_t
    bound = int(lib.ZSTD_compressBound(len(data)))
    dst = ctypes.create_string_buffer(bound)
    n = int(lib.ZSTD_compress(dst, bound, data, len(data), int(level)))
    if lib.ZSTD_isError(n):
        raise RuntimeError(f"ZSTD_compress failed: {lib.ZSTD_getErrorName(n).decode()}")
    return dst.raw[:n]


def content_size(data: bytes) -> int:
    """Return the declared frame content size, or -1 when unknown/-2 on error."""
    lib = get_libzstd()
    if lib is None:
        raise RuntimeError("libzstd unavailable")
    lib.ZSTD_getFrameContentSize.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
    n = int(lib.ZSTD_getFrameContentSize(data, len(data)))
    if n == ZSTD_CONTENT_SIZE_UNKNOWN:
        return -1
    if n == ZSTD_CONTENT_SIZE_ERROR:
        return -2
    return n


def decompress(data: bytes) -> bytes:
    """Decompress a zstd frame; tolerates UNKNOWN content size via streaming.

    Portability caveat: the py3.14+ stdlib-first path has NO unknown-size
    tolerance (stdlib decompress rejects such frames); the streaming fallback below is
    libzstd-only. On py<3.14 hosts (libzstd path) this is fully tolerant.
    """
    if _stdlib_zstd is not None:
        return _stdlib_zstd.decompress(data)
    lib = get_libzstd()
    if lib is None:
        raise RuntimeError("zstd decompression unavailable (no stdlib and no libzstd)")

    lib.ZSTD_getFrameContentSize.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
    lib.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
    lib.ZSTD_decompress.restype = ctypes.c_size_t
    declared = int(lib.ZSTD_getFrameContentSize(bytes(data), len(data)))
    if declared not in (0, ZSTD_CONTENT_SIZE_UNKNOWN, ZSTD_CONTENT_SIZE_ERROR):
        if declared > 64 * 1024 * 1024:
            raise ValueError(f"invalid zstd frame content size: {declared}")
        buf = ctypes.create_string_buffer(declared)
        got = int(lib.ZSTD_decompress(buf, declared, bytes(data), len(data)))
        if lib.ZSTD_isError(got):
            raise RuntimeError(f"ZSTD_decompress failed: {lib.ZSTD_getErrorName(got).decode()}")
        if got != declared:
            raise ValueError(f"zstd decode short: {got} != {declared}")
        return buf.raw[:got]

    # UNKNOWN / ERROR content size: streaming decompress with a growing output buffer
    if not hasattr(lib, "ZSTD_createDStream"):
        raise ValueError("unknown zstd frame content size and no streaming support")
    stream = lib.ZSTD_createDStream()
    if not stream:
        raise RuntimeError("ZSTD_createDStream returned NULL")
    try:
        if lib.ZSTD_isError(int(lib.ZSTD_initDStream(stream))):
            raise RuntimeError("ZSTD_initDStream failed")
        out_chunks = bytearray()
        in_buffer = ctypes.create_string_buffer(bytes(data), len(data))
        out_capacity = max(4096, min(len(data) * 4, 1024 * 1024))
        out_buffer = ctypes.create_string_buffer(out_capacity)
        cin = _ZSTDInBuffer(ctypes.cast(in_buffer, ctypes.c_void_p), len(data), 0)
        cout = _ZSTDOutBuffer(ctypes.cast(out_buffer, ctypes.c_void_p), out_capacity, 0)
        while True:
            cin.pos = 0
            cout.pos = 0
            ret = int(lib.ZSTD_decompressStream(stream, ctypes.byref(cout), ctypes.byref(cin)))
            if lib.ZSTD_isError(ret):
                raise RuntimeError(f"ZSTD_decompressStream failed: {lib.ZSTD_getErrorName(ret).decode()}")
            out_chunks += out_buffer.raw[: cout.pos]
            if ret == 0:  # frame complete
                break
            if cin.pos == 0 and cout.pos == 0 and ret > 0:
                # no input consumed and no output produced: output capacity is the cap
                out_capacity *= 2
                if out_capacity > 64 * 1024 * 1024:
                    raise ValueError("zstd stream exceeded 64MiB output cap")
                out_buffer = ctypes.create_string_buffer(out_capacity)
                cout = _ZSTDOutBuffer(ctypes.cast(out_buffer, ctypes.c_void_p), out_capacity, 0)
        return bytes(out_chunks)
    finally:
        lib.ZSTD_freeDStream(stream)


__all__ = ["compress", "decompress", "content_size", "get_libzstd"]
