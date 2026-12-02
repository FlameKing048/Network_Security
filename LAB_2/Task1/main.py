from scapy.all import rdpcap, IP, TCP, Raw
import re
import numpy as np

# Since we know a NAT is present, each port will be associated with a specific host for
# a time interval. By exploiting this, we can gather information about the machine we
# want to track, which will help us distinguish its network traffic from that
# of other hosts.

flows = {}
for pkt in rdpcap("capture-5.pcap"):
    if IP in pkt and TCP in pkt:
        sport = pkt[TCP].sport
        opts = dict(pkt[TCP].options)
        tsval = opts.get("Timestamp", (None,))[0]
        payload = bytes(pkt[Raw].load) if Raw in pkt else b""

        m = re.search(rb"X-Trace:\s*(\d+-[0-9a-fA-F]{6})", payload)
        xtrace = m.group(1).decode() if m else None
        is_admin = b"POST /admin/login" in payload

        f = flows.setdefault(sport, {"samples": [], "trace": None, "admin": False})
        if tsval is not None:
            f["samples"].append((float(pkt.time), tsval))
        if xtrace:
            f["trace"] = xtrace
        if is_admin:
            f["admin"] = True

# Admin flow
admin = next(f for f in flows.values() if f["admin"] and f["samples"])

t_a = np.array([s[0] for s in admin["samples"]])
ts_a = np.array([s[1] for s in admin["samples"]], dtype=float)

if len(t_a) >= 2:
    t0 = t_a.min()
    fhost, _ = np.polyfit(t_a - t0, ts_a, 1) # Explicit estimate of fhost from admin flow: TSval = fhost * t - C
else:
    print("WARNING: could not estimate fhost because not enough admin traffic samples have been found.")
    fhost = 1000.0 # If only one sample is present, I set 1000Hz as a fallback

# Rounding clock frequencies to match the standar os ones
STANDARD_HZ = [1, 2, 10, 100, 250, 1000]
fhost_std = min(STANDARD_HZ, key=lambda h: abs(h - fhost))
print(f"estimated fhost = {fhost:.3f} Hz -> nearest standard frequency: {fhost_std} Hz")

# C = fhost * t - TSval
def calc_C(t, ts, hz):
    return hz * t - ts

C_admin = np.median([calc_C(t, ts, fhost_std) for t, ts in admin["samples"]])
print(f"C admin = {C_admin:.1f}")

# A flow belongs to the admin if its C matches the admin's
TOL = 100  # add a tolerance of 100 ticks, which at 1000 Hz is 100 ms
pieces = {}
for f in flows.values():
    if f["samples"] and f["trace"]:
        C = np.median([calc_C(t, ts, fhost_std) for t, ts in f["samples"]])
        if abs(C - C_admin) < TOL:
            n, hex_val = f["trace"].split("-")
            pieces[int(n)] = hex_val

# Flag reconstructions
flag = "".join(pieces[i] for i in range(1, 9))
print(f"netsec{{{flag}}}")

# netsec{f27fda8972074c99a50e0a12fbe9c86c7ec211ef18c3daf2}