from __future__ import annotations

from typing import Any

from Crypto.Cipher import AES

AES_BLOCKS_PER_CHUNK = 64
COUNTER_CHUNK_SIZE = 1024
DEFAULT_BATCH_CHUNKS = 256


def _encrypt_counter_blocks(chunk_index: int, chunk_count: int, cipher: Any) -> bytes:
    counter_input = bytearray(chunk_count * COUNTER_CHUNK_SIZE)
    for local_chunk_index in range(chunk_count):
        counter_seed = 100 * (chunk_index + local_chunk_index + 1)
        chunk_base = local_chunk_index * COUNTER_CHUNK_SIZE
        for block_index in range(AES_BLOCKS_PER_CHUNK):
            block_base = chunk_base + block_index * 16
            counter_input[block_base : block_base + 8] = (counter_seed + block_index).to_bytes(
                8,
                "little",
                signed=True,
            )
    return cipher.encrypt(bytes(counter_input))


def decrypt_bundle(
    encrypted: bytes,
    key: bytes,
    *,
    batch_chunks: int = DEFAULT_BATCH_CHUNKS,
) -> bytes:
    """Decrypt bundle data."""
    cipher = AES.new(key, AES.MODE_ECB)
    chunk_size = batch_chunks * COUNTER_CHUNK_SIZE
    result = bytearray()
    chunk_index = 0
    offset = 0
    while offset < len(encrypted):
        block = encrypted[offset : offset + chunk_size]
        chunk_count = (len(block) + COUNTER_CHUNK_SIZE - 1) // COUNTER_CHUNK_SIZE
        keystream = _encrypt_counter_blocks(chunk_index, chunk_count, cipher)
        decrypted = bytearray(block)
        for i in range(len(decrypted)):
            decrypted[i] ^= keystream[i]
        result.extend(decrypted)
        offset += chunk_size
        chunk_index += chunk_count
    return bytes(result)
