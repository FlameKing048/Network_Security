import os
import sys
import zlib

def crc(data):
    return (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "little")

def derive_key(lines):
    counter = challenge = command = None
    keys = []
    last = 0

    for line in lines:
        cols = line.rstrip("\n").split("\t")
        if len(cols) < 3 or not cols[2]:
            continue
        handle = int(cols[1], 16)
        value = bytes.fromhex(cols[2])

        if handle == 0x003C:
            counter = value
        elif handle == 0x0034:
            challenge = value
        elif handle == 0x0037:
            command = value
        elif handle == 0x0039 and command is not None:
            ctr = (int.from_bytes(counter, "little") + 1) & 0xFFFF
            key = bytearray(11)
            key[0] = value[0]
            opcode = command[0] ^ key[0]
            prefix = bytes([opcode]) + ctr.to_bytes(2, "little") + challenge
            key[1:3] = bytes(a ^ b for a, b in zip(command[1:3], prefix[1:3]))
            key[3:7] = bytes(a ^ b for a, b in zip(command[3:7], challenge))
            key[7:11] = bytes(a ^ b for a, b in zip(command[7:11], crc(prefix)))
            keys.append(bytes(key))
            last = max(last, ctr)

    if not keys or len(set(keys)) != 1:
        sys.exit("key derivation failed")

    return keys[0], last + 1


key, counter = derive_key(sys.stdin)
print(f"key={key.hex()} counter={counter}", file=sys.stderr, flush=True)

live = os.fdopen(3, "r")
for line in live:
    parts = line.split()
    if len(parts) != 3:
        continue

    challenge = bytes.fromhex(parts[2])
    prefix = bytes([0x01]) + counter.to_bytes(2, "little") + challenge
    plain = prefix + crc(prefix)
    frame = bytes(a ^ b for a, b in zip(plain, key))

    print(f"WRITE 0x0037 {frame.hex()}", flush=True)
    counter += 1
