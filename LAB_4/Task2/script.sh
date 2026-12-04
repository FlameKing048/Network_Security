#!/bin/bash

PCAP="capture-5.pcap"

coproc SOLVER {
    exec 3<&0
    tshark -r "$PCAP" -Y "btatt" -T fields \
        -e btatt.opcode -e btatt.handle -e btatt.value \
        | python3 ./solver.py
}

python3 ./listener.py <&"${SOLVER[0]}" >&"${SOLVER[1]}"

# netsec{cr32_1s_n0t_4_m4c_fad29c72}