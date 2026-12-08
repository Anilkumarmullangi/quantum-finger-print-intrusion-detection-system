# Hardware compatibility
Windows NT build 22631 reported an Intel x64 processor and 12 logical processors. The repository virtual environment uses Python 3.12.4. The system interpreter is 3.14.3 and lacks the core scientific packages. Node is 24.13.1.

Windows reports an active Realtek RTL8822CE 802.11ac PCIe Wi-Fi adapter, an active VirtualBox host-only Ethernet adapter and an active Wi-Fi Direct virtual adapter. Several VPN adapters and the Bluetooth network connection were disconnected. Virtual interfaces represent distinct traffic paths.

The project interpreter imported Scapy but warned that no libpcap provider was available. The service lookup returned no Npcap entry. Live capture remains unverified. For a capture demonstration, install or repair Npcap, select the intended interface, then check packet counts against ordinary traffic from your own machine. Capture permissions and visibility must be checked on the presentation laptop.

The simulator and CPU detector require no additional physical equipment. The current BB84 source models photon events in software. No physical QKD transmitter, receiver, or local QRNG integration was verified. ANU randomness requires network service availability. Physical quantum measurements would require appropriate instruments and a new acquisition adapter. GPU, installed RAM and optical instrument inventory were not measured.
