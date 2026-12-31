from __future__ import annotations

import ctypes
import ctypes.util


def _load_libcrypto() -> ctypes.CDLL:
    path = ctypes.util.find_library("crypto")
    if not path:
        # Fallback direct SONAMEs on Linux / macOS
        for candidate in ("libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.dylib"):
            try:
                return ctypes.CDLL(candidate)
            except OSError:
                continue
        raise RuntimeError("OpenSSL libcrypto not found for AES-256-GCM.")
    return ctypes.CDLL(path)


_LIB = _load_libcrypto()
_LIB.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
_LIB.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
_LIB.EVP_aes_256_gcm.restype = ctypes.c_void_p
_LIB.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
_LIB.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
_LIB.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
_LIB.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
_LIB.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
_LIB.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
_LIB.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]

EVP_CTRL_GCM_SET_IVLEN = 0x9
EVP_CTRL_GCM_GET_TAG = 0x10
EVP_CTRL_GCM_SET_TAG = 0x11


def aes256_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    if len(key) != 32 or len(iv) != 12:
        raise ValueError("AES-256-GCM requires 32-byte key and 12-byte IV.")
    ctx = _LIB.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if _LIB.EVP_EncryptInit_ex(ctx, _LIB.EVP_aes_256_gcm(), None, None, None) != 1:
            raise RuntimeError("EVP_EncryptInit_ex cipher failed")
        if _LIB.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
            raise RuntimeError("EVP_CTRL_GCM_SET_IVLEN failed")
        if _LIB.EVP_EncryptInit_ex(ctx, None, None, key, iv) != 1:
            raise RuntimeError("EVP_EncryptInit_ex key/iv failed")

        out_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        out_len = ctypes.c_int(0)
        if _LIB.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(out_len), plaintext, len(plaintext)) != 1:
            raise RuntimeError("EVP_EncryptUpdate failed")
        total = out_len.value

        fin_buf = ctypes.create_string_buffer(16)
        fin_len = ctypes.c_int(0)
        if _LIB.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(fin_len)) != 1:
            raise RuntimeError("EVP_EncryptFinal_ex failed")
        ciphertext = out_buf.raw[:total] + fin_buf.raw[: fin_len.value]

        tag_buf = ctypes.create_string_buffer(16)
        if _LIB.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_buf) != 1:
            raise RuntimeError("EVP_CTRL_GCM_GET_TAG failed")
        return ciphertext, tag_buf.raw
    finally:
        _LIB.EVP_CIPHER_CTX_free(ctx)


def aes256_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    if len(key) != 32 or len(iv) != 12 or len(tag) != 16:
        raise ValueError("AES-256-GCM requires 32-byte key, 12-byte IV, and 16-byte tag.")
    ctx = _LIB.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if _LIB.EVP_DecryptInit_ex(ctx, _LIB.EVP_aes_256_gcm(), None, None, None) != 1:
            raise RuntimeError("EVP_DecryptInit_ex cipher failed")
        if _LIB.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
            raise RuntimeError("EVP_CTRL_GCM_SET_IVLEN failed")
        if _LIB.EVP_DecryptInit_ex(ctx, None, None, key, iv) != 1:
            raise RuntimeError("EVP_DecryptInit_ex key/iv failed")

        out_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
        out_len = ctypes.c_int(0)
        if _LIB.EVP_DecryptUpdate(ctx, out_buf, ctypes.byref(out_len), ciphertext, len(ciphertext)) != 1:
            raise RuntimeError("EVP_DecryptUpdate failed")
        total = out_len.value

        tag_buf = ctypes.create_string_buffer(tag, 16)
        if _LIB.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_buf) != 1:
            raise RuntimeError("EVP_CTRL_GCM_SET_TAG failed")

        fin_buf = ctypes.create_string_buffer(16)
        fin_len = ctypes.c_int(0)
        if _LIB.EVP_DecryptFinal_ex(ctx, fin_buf, ctypes.byref(fin_len)) != 1:
            raise ValueError("AES-256-GCM authentication tag verification failed.")
        return out_buf.raw[:total] + fin_buf.raw[: fin_len.value]
    finally:
        _LIB.EVP_CIPHER_CTX_free(ctx)
