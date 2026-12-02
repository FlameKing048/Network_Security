#!/bin/bash

PCAP="capture-5.pcap"
C2_DOMAIN="syncbridge.example"

# I extracted the JA4 from the connection to the malicious domain C2
JA4=$(tshark -r "$PCAP" \
  -Y "tls.handshake.type == 1 && tls.handshake.extensions_server_name contains \"$C2_DOMAIN\"" \
  -T fields -e tls.handshake.ja4 \
  | head -n 1)

if [ -z "$JA4" ]; then
    echo "No packet found with the domain $C2_DOMAIN"
    exit 1
fi

echo "[+] JA4 found for the connection to $C2_DOMAIN: $JA4"

# Joined the first 6 caratteri of the 8 connections with the JA4 found before to construct the flag
TOKEN=$(tshark -r "$PCAP" \
  -Y "tls.handshake.ja4 == \"$JA4\"" \
  -T fields -e tls.handshake.extensions_server_name \
  | cut -d'.' -f1 \
  | tr -d '\n')

echo "[+] Flag: netsec{$TOKEN}"

# netsec{ecb491695c97148205ba5d1cae38f64e3bdf9d39c83b65a7}