import socket
import sys


def inventory():
    """Enumerate OS interfaces even when the capture library is unavailable."""
    from .pcap_source import conf
    devices = list(conf.ifaces.values()) if conf is not None else []
    windows = sys.platform == "win32"
    reason = ""
    if conf is None:
        reason = "Scapy is unavailable in the backend Python environment."
    elif windows and not conf.use_pcap:
        reason = "Scapy cannot load a Windows packet capture provider. Check Npcap installation and service availability."
    interfaces = []
    for index, name in socket.if_nameindex():
        device = next((d for d in devices if d.index == index), None)
        interfaces.append({
            "id": str(index), "name": getattr(device, "name", None) or name,
            "device": getattr(device, "network_name", None),
            "eligible": bool(device and not reason)
        })
    return {"interfaces": interfaces, "reason": reason, "platform": sys.platform,
            "permission": "Checked when opening the selected interface"}
