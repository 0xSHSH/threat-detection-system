"""Opt-in passive capture on an explicitly authorized interface."""

import argparse, os, httpx
from scapy.all import sniff
from .flows import flows

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", required=True)
    parser.add_argument("--authorized", action="store_true", required=True)
    args = parser.parse_args()
    key = os.environ["SF_SENSOR_KEY"]
    while True:
        frame = flows(
            sniff(iface=args.interface, timeout=10, count=3000, promisc=False)
        )
        if not frame.empty:
            httpx.post(
                "http://127.0.0.1:8000/api/ingest?kind=sensor",
                content=frame.to_csv(index=False).encode(),
                headers={"Authorization": "Bearer " + key},
                timeout=30,
            ).raise_for_status()
