import re

with open("expense-form.txt", "rb") as f:
    form = f.read()

with open("dump.txt") as f:
    replay = int(f.readline().strip().split("=")[1])
    lines = [l.strip().split("\t") for l in f if "\t" in l]

before, after = {}, {}
for fn, pn, flen, hex_d in lines:
    fn, flen = int(fn), int(flen)
    raw = bytes.fromhex(hex_d.replace(":", ""))[8:]
    (before if fn < replay else after).setdefault(pn, []).append((flen, raw))

common_pn = max(set(before) & set(after), key=lambda p: max(x[0] for x in after[p]))
c1 = max(before[common_pn], key=lambda x: x[0])[1]
c2 = max(after[common_pn], key=lambda x: x[0])[1]

n = min(len(c1), len(c2)) - 8
x = bytes(c1[i] ^ c2[i] for i in range(n))

marker = form.find(b"===")
after_eq = form[marker:].lstrip(b"=").lstrip(b"\r\n")

for start in range(145, 162):
    dec = bytes(x[start + k] ^ after_eq[k] for k in range(min(len(after_eq), n - start)))
    printable = sum(32 <= b < 127 or b in (10, 13) for b in dec)
    if printable > len(dec) * 0.6:
        m = re.search(r"netsec\{[^}]+}", dec.decode("latin1"))
        if m:
            print("Match found!")
            print(m.group(0))
            break

# netsec{07fe98579a43d845136a7995a309ce35}