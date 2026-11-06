#!/bin/bash

PCAP="capture-5.pcap"
C2_DOMAIN="syncbridge.example"

# Estraggo il JA4 della connessione verso il dominio malevolo C2
JA4=$(tshark -r "$PCAP" \
  -Y "tls.handshake.type == 1 && tls.handshake.extensions_server_name contains \"$C2_DOMAIN\"" \
  -T fields -e tls.handshake.ja4 \
  | head -n 1)

if [ -z "$JA4" ]; then
    echo "No packet found with the domain $C2_DOMAIN"
    exit 1
fi

echo "[+] JA4 found for the connection to $C2_DOMAIN: $JA4"

# Unisco i primi 6 caratteri delle 8 connessioni con il JA4 trovato prima per formare la flag
TOKEN=$(tshark -r "$PCAP" \
  -Y "tls.handshake.ja4 == \"$JA4\"" \
  -T fields -e tls.handshake.extensions_server_name \
  | cut -d'.' -f1 \
  | tr -d '\n')

echo "[+] Flag: netsec{$TOKEN}"