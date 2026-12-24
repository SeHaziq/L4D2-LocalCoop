"""Make a csc.exe build repeatable: usage fix_build_stamp.py <exe>

The .NET Framework csc.exe has no /deterministic. Every build gets a new time stamp and a random module id (stored as
bytes, and as text in <PrivateImplementationDetails>). Set the time to 0 and derive the id from the file content.
"""
import hashlib
import re
import struct
import sys
import uuid

path = sys.argv[1]
data = bytearray(open(path, "rb").read())
struct.pack_into("<I", data, struct.unpack_from("<I", data, 0x3C)[0] + 8, 0)
names = re.findall(rb"<PrivateImplementationDetails>\{([0-9A-F-]{36})\}", data)
assert len(names) == 1, names
old = uuid.UUID(names[0].decode())
assert data.count(old.bytes_le) == 1
blank = data.replace(names[0], b"0" * 36).replace(old.bytes_le, bytes(16))
new = uuid.UUID(bytes=hashlib.sha256(blank).digest()[:16], version=4)
data = data.replace(names[0], str(new).upper().encode()).replace(old.bytes_le, new.bytes_le)
open(path, "wb").write(data)
