import sys

chunks = {} # key = sequence number, value = plain text
for line in sys.stdin:
    raw = bytes.fromhex(line.strip())
    seq = int.from_bytes(raw[:2], "little") # First two bytes are sequence number
    chunks[seq] = raw[2:].decode("utf-8", "replace") # The rest is plain text

for seq in sorted(chunks):
    print(chunks[seq], end="")