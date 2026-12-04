#!/bin/bash

PCAP="capture-5.pcap"
SENSOR_NAME="ENV-MeetingRoom"
CONNECT_IND="0x05"
LOG_UUID="6e400001-b5a3-f393-e0a9-e50e24dc4179"

SENSOR_MAC=$(tshark -r "$PCAP" \
  -Y "btcommon.eir_ad.entry.device_name == $SENSOR_NAME" \
  -T fields -e btle.advertising_address | head -n 1)

echo "Sensor MAC: $SENSOR_MAC"

# Checking manually all the connections in the wireshark GUI I verified that
# only one connection is established to the sensor
ACCESS_ADDR=$(tshark -r "$PCAP" \
  -Y "btle.advertising_header.pdu_type == $CONNECT_IND && btle.advertising_address == $SENSOR_MAC" \
  -T fields -e btle.link_layer_data.access_address | head -n 1)

echo "Access Address: $ACCESS_ADDR"

CONNS=$(tshark -r "$PCAP" \
  -Y "btle.access_address == $ACCESS_ADDR" | wc -l)

echo "Connections: $CONNS"

tshark -r "$PCAP" \
  -Y "btle.access_address == $ACCESS_ADDR && btatt.opcode == 0x1b && btatt.uuid128 == $LOG_UUID" \
  -T fields -e btatt.value | python3 ./decoder.py

# netsec{d099ad383654593d3334e593a0664915}