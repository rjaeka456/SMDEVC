#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${PROJECT_DIR}"

find logs/csms -mindepth 1 ! -name .gitkeep -delete
find logs/evse -mindepth 1 ! -name .gitkeep -delete
find logs/evcc -mindepth 1 ! -name .gitkeep -delete
mkdir -p logs/attacker
find logs/attacker -mindepth 1 ! -name .gitkeep -delete
find pcaps -mindepth 1 ! -name .gitkeep -delete
find shared -mindepth 1 ! -name .gitkeep -delete

cat <<'EOF' > labels/scenario_manifest.csv
scenario_id,scenario_type,pcap_file,capture_point,interface,setup_start_time_epoch,measurement_start_time_epoch,measurement_end_time_epoch,capture_start_time_epoch,capture_end_time_epoch,label_binary,label_coarse,label_fine,role,description
EOF

cat <<'EOF' > labels/time_windows.csv
scenario_id,window_id,start_time_epoch,end_time_epoch,role,label_binary,label_coarse,label_fine,description
EOF

: > labels/event_labels.jsonl

cat <<'EOF' > labels/pcap_index.csv
scenario_id,pcap_file,capture_point,interface,start_time_epoch,end_time_epoch,role
EOF

cat <<'EOF' > labels/flow_labels.csv
scenario_id,flow_id,transport,protocols,src_ip,src_port,dst_ip,dst_port,start_time_epoch,end_time_epoch,label_binary,label_coarse,label_fine,role,mapping_reason
EOF

cat <<'EOF' > labels/slot_manifest.csv
seed,test_case_id,scenario_id,scenario_type,slot,slot_type,event,attack_category,start_time_relative,end_time_relative,start_time_epoch,end_time_epoch,active_start_time_relative,active_end_time_relative,active_start_time_epoch,active_end_time_epoch,duration_sec,guard_interval_sec,target_ip,target_port,label_binary,label_coarse,label_fine,evaluation_role
EOF

cat <<'EOF' > labels/attack_windows.csv
seed,test_case_id,scenario_id,scenario_type,slot,attack_name,attack_category,start_time_relative,end_time_relative,start_time_epoch,end_time_epoch,target_ip,target_port,duration_sec,packet_count,packet_interval_ms,dry_run
EOF

cat <<'EOF' > labels/transition_windows.csv
seed,test_case_id,scenario_id,slot,start_time_relative,end_time_relative,start_time_epoch,end_time_epoch,reason
EOF

cat <<'EOF' > labels/dataset_metadata.json
{
  "dataset_name": "docker-evse-ocpp16-iso15118-testbed",
  "generated_at_epoch": null,
  "generated_at_iso": null,
  "ocpp_version": "1.6J",
  "final_dataset_definition": "The final dataset consists of PCAP files plus label metadata files; PCAP files alone are not sufficient.",
  "label_files": [
    "labels/scenario_manifest.csv",
    "labels/time_windows.csv",
    "labels/event_labels.jsonl",
    "labels/pcap_index.csv",
    "labels/flow_labels.csv",
    "labels/slot_manifest.csv",
    "labels/attack_windows.csv",
    "labels/transition_windows.csv",
    "labels/dataset_metadata.json"
  ],
  "scenarios_present": []
}
EOF
