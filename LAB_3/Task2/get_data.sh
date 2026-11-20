#!/usr/bin/bash
# Use ./get_data.sh > dump.txt

PCAP="capture-5.pcap"
BSSID="00:1a:1e:6d:ef:9b"
TARGET="8c:85:90:6d:80:57"

# Takes the last EAPOL frame from BSSID to TARGET (after the replay of message 3)
REPLAY=$(tshark -r "$PCAP" -Y "eapol && wlan.ta == $BSSID && wlan.ra == $TARGET" \
  -T fields -e frame.number | tail -n 1)

echo "REPLAY_FRAME=$REPLAY"

tshark -r "$PCAP" -Y "wlan.fc.protected == 1 && wlan.ta == $TARGET && wlan.fc.retry == 0" \
  -T fields -e frame.number -e wlan.ccmp.extiv -e frame.len -e data.data