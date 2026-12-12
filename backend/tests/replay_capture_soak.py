"""One simulated hour of Channel D replay. No network or database writes."""
import time
import tracemalloc
from types import SimpleNamespace
from unittest.mock import patch
from scapy.all import IP, UDP
from qfids.core import manager, pcap_source

def run():
    packet = IP(src="192.0.2.7") / UDP()
    ch = manager.Channel("ch-d", "Channel D", -.02, .31, "")
    ts = 1000.
    clock = SimpleNamespace(time=lambda:ts, monotonic=lambda:ts)
    with patch.object(pcap_source.PcapNoiseSource, "start"), patch.object(manager.storage,"save"), \
         patch.object(pcap_source, "time", clock), patch.object(manager,"time",clock):
        ch.switch_mode("pcap","synthetic")
        tracemalloc.start()
        try:
            start = time.perf_counter()
            cpu = time.process_time()
            for tick in range(18000):
                ts = 1000. + tick * .2
                if tick % 5 == 0:
                    for _ in range(8):
                        ts += .001
                        ch.pcap_source._on_packet(packet)
                latest = ch.tick()
                if tick == 8999:
                    midpoint = tracemalloc.get_traced_memory()[0]
            current, peak = tracemalloc.get_traced_memory()
            print(f"18000 ticks, {latest.samples_seen} observations, {latest.pcap_packets} packets; "
                  f"{time.perf_counter()-start:.2f} wall s, {time.process_time()-cpu:.2f} CPU s; "
                  f"traced bytes midpoint={midpoint}, final={current}, peak={peak}")
            assert latest.pcap_packets == 28800 and latest.samples_seen == 3600
            assert len(latest.features)==7 and len(ch.history)==120
        finally:
            tracemalloc.stop()
            ch.pcap_source.stop()

if __name__ == "__main__":
    run()
