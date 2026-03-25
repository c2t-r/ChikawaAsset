from __future__ import annotations

from typing import Any


class MsgPackReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    def remaining(self) -> int:
        return len(self._data) - self._offset

    def _read(self, size: int) -> bytes:
        chunk = self._data[self._offset : self._offset + size]
        if len(chunk) != size:
            raise EOFError(f"unexpected EOF at offset {self._offset} while reading {size} bytes")
        self._offset += size
        return chunk

    def _read_int(self, size: int, *, signed: bool = False) -> int:
        return int.from_bytes(self._read(size), "big", signed=signed)

    def read_obj(self) -> Any:
        match type_code := self._read(1)[0]:
            case code if code <= 0x7F:
                return code
            case code if code >= 0xE0:
                return code - 0x100
            case code if 0x80 <= code <= 0x8F:
                return {self.read_obj(): self.read_obj() for _ in range(code & 0x0F)}
            case code if 0x90 <= code <= 0x9F:
                return [self.read_obj() for _ in range(code & 0x0F)]
            case code if 0xA0 <= code <= 0xBF:
                return self._read(code & 0x1F).decode("utf-8")
            case 0xC0:
                return None
            case 0xC2:
                return False
            case 0xC3:
                return True
            case 0xC4:
                return self._read(self._read_int(1))
            case 0xC5:
                return self._read(self._read_int(2))
            case 0xC6:
                return self._read(self._read_int(4))
            case 0xCC:
                return self._read_int(1)
            case 0xCD:
                return self._read_int(2)
            case 0xCE:
                return self._read_int(4)
            case 0xCF:
                return self._read_int(8)
            case 0xD0:
                return self._read_int(1, signed=True)
            case 0xD1:
                return self._read_int(2, signed=True)
            case 0xD2:
                return self._read_int(4, signed=True)
            case 0xD3:
                return self._read_int(8, signed=True)
            case 0xD9:
                return self._read(self._read_int(1)).decode("utf-8")
            case 0xDA:
                return self._read(self._read_int(2)).decode("utf-8")
            case 0xDB:
                return self._read(self._read_int(4)).decode("utf-8")
            case 0xDC:
                return [self.read_obj() for _ in range(self._read_int(2))]
            case 0xDD:
                return [self.read_obj() for _ in range(self._read_int(4))]
            case 0xDE:
                return {self.read_obj(): self.read_obj() for _ in range(self._read_int(2))}
            case 0xDF:
                return {self.read_obj(): self.read_obj() for _ in range(self._read_int(4))}
            case _:
                raise ValueError(f"unsupported MessagePack type code 0x{type_code:02x}")
