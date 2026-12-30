# Phase 9 — Live Packet Capture & PCAP-to-API Pipeline

`capture/pcap_to_api.py` sends network flows to the local FastAPI backend (`POST /predict/batch`) in chunks (default `50`, capped at `500`).

## Recommended Workflow (Exact CICFlowMeter Parity)
For best accuracy against the Distrinet corrected CICIDS2017 model, extract flows using the **exact same CICFlowMeter version** that produced the dataset:

1. In an isolated VM, capture baseline normal traffic and controlled scan traffic (e.g., `nmap -sS <vm-ip>` in Wireshark/`tcpdump`) to `.pcap`.
2. Convert `.pcap` → flow CSV with CICFlowMeter, then send to the local API:
   ```powershell
   python capture/pcap_to_api.py --csv path\to\vm_flows.csv --source pcap
   ```
   Or invoke CICFlowMeter directly without `shell=True` (safe for paths with spaces like `LLM IDS`):
   ```powershell
   python capture/pcap_to_api.py --pcap path\to\vm.pcap --cicflowmeter-cmd "cicflowmeter -f {input} -c {output}/flows.csv" --source pcap
   ```

## Optional Scapy Fallback (No External Binary)
```powershell
# Offline PCAP (requires `pip install scapy`)
python capture/pcap_to_api.py --pcap path\to\vm.pcap --source pcap

# Live interface capture (requires Npcap on Windows 11 + Administrator shell)
python capture/pcap_to_api.py --live "Ethernet" --duration 15 --source live_capture
```

*Note:* The Scapy fallback outputs `Flow Duration` and all `IAT` features in **microseconds** (matching CICFlowMeter / CICIDS2017) while keeping `Flow Bytes/s` and `Flow Packets/s` in **per-second** units. Any features not produced by the lightweight aggregator are safely imputed with train-only medians by `src/preprocess.py`.

## Guaranteed Viva Demo Fallback
```powershell
python capture/pcap_to_api.py --csv data/sample.csv --source replay
```
