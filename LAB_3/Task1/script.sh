#!/bin/bash

PCAP="capture-5.pcap"
BSSID="00:1a:1e:06:6a:7c" # Obtained with filter wlan.ssid == "Acme-WiFi" in wireshark

tshark -r "$PCAP" -Y "wlan.bssid == $BSSID || wlan.ta == $BSSID || wlan.ra == $BSSID" -w acme_only.pcap
hcxpcapngtool -o hash.hc22000 acme_only.pcap
hashcat -m 22000 -a 3 hash.hc22000 'Acme?d?d?d?d?d?d'

echo "=== Possible matches ==="
hashcat -m 22000 hash.hc22000 --show --outfile-format 2 | awk -F':' '{print $NF}'

# netsec{07b881c90055562ab574a0441c36922a}