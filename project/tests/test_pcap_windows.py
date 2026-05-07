import tempfile
from pathlib import Path
import unittest

import pandas as pd

from smdevc_project.data.pcap_windows import SeedRun, packets_to_seed_windows


class PcapWindowTests(unittest.TestCase):
    def test_seed_windows_use_active_attack_overlap_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            labels_dir = run_dir / "labels"
            labels_dir.mkdir()
            pd.DataFrame(
                [
                    {
                        "scenario_id": "tc001_seed9",
                        "window_id": "measurement_evaluate",
                        "start_time_epoch": 100.0,
                        "end_time_epoch": 105.0,
                        "role": "evaluate",
                    }
                ]
            ).to_csv(labels_dir / "time_windows.csv", index=False)
            pd.DataFrame(
                [
                    {
                        "seed": 9,
                        "test_case_id": "tc001",
                        "scenario_id": "tc001_seed9",
                        "scenario_type": "attack_idle",
                        "slot": 1,
                        "attack_name": "udp-flood",
                        "attack_category": "DoS",
                        "start_time_epoch": 102.0,
                        "end_time_epoch": 103.0,
                    }
                ]
            ).to_csv(labels_dir / "attack_windows.csv", index=False)
            packets = pd.DataFrame(
                [
                    {
                        "timestamp": 102.2,
                        "byte_count": 90,
                        "src_ip": "1.1.1.1",
                        "dst_ip": "2.2.2.2",
                        "src_port": 50000,
                        "dst_port": 9000,
                        "protocol": 17,
                        "service_name": "OCPP",
                    }
                ]
            )
            seed_run = SeedRun(9, "tc001_seed9", run_dir, run_dir / "pcap.pcap")
            windows = packets_to_seed_windows(packets, seed_run, window_size_sec=1.0, include_empty_windows=True)
            self.assertEqual(len(windows), 5)
            self.assertEqual(int(windows.loc[windows["window_index"] == 2, "binary_label"].iloc[0]), 1)
            self.assertEqual(int(windows["binary_label"].sum()), 1)
            self.assertEqual(int(windows.loc[windows["window_index"] == 2, "packet_count"].iloc[0]), 1)

    def test_seed_windows_include_inbound_charger_port_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            labels_dir = run_dir / "labels"
            labels_dir.mkdir()
            pd.DataFrame(
                [
                    {
                        "scenario_id": "tc001_seed9",
                        "window_id": "measurement_evaluate",
                        "start_time_epoch": 100.0,
                        "end_time_epoch": 101.0,
                        "role": "evaluate",
                    }
                ]
            ).to_csv(labels_dir / "time_windows.csv", index=False)
            packets = pd.DataFrame(
                [
                    {
                        "timestamp": 100.1,
                        "byte_count": 60,
                        "src_ip": "172.28.240.30",
                        "dst_ip": "172.28.240.10",
                        "src_port": 40000,
                        "dst_port": port,
                        "protocol": 6,
                        "service_name": str(port),
                        "tcp_syn": 1,
                        "tcp_ack": 0,
                    }
                    for port in [22, 80, 443, 8080, 8443, 9000]
                ]
                + [
                    {
                        "timestamp": 100.2,
                        "byte_count": 60,
                        "src_ip": "172.28.240.10",
                        "dst_ip": "172.28.240.30",
                        "src_port": 9000,
                        "dst_port": 50000 + index,
                        "protocol": 6,
                        "service_name": "response",
                        "tcp_syn": 0,
                        "tcp_ack": 1,
                    }
                    for index in range(4)
                ]
            )
            seed_run = SeedRun(9, "tc001_seed9", run_dir, run_dir / "pcap.pcap")
            windows = packets_to_seed_windows(packets, seed_run, window_size_sec=1.0, include_empty_windows=True)
            row = windows.iloc[0]
            self.assertEqual(int(row["inbound_unique_dst_ports"]), 6)
            self.assertEqual(int(row["rolling_inbound_unique_dst_ports_5s"]), 6)
            self.assertEqual(int(row["inbound_access_unique_dst_ports"]), 6)
            self.assertEqual(int(row["rolling_inbound_access_unique_dst_ports_5s"]), 6)
            self.assertGreater(int(row["unique_dst_ports"]), int(row["inbound_unique_dst_ports"]))


if __name__ == "__main__":
    unittest.main()
