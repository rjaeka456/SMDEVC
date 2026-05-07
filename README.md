# SMDEVC Dataset And Test Code

This repository contains only the SMDEVC public dataset artifact and the code
needed to test or rerun the detector and baselines. It intentionally excludes
paper PDFs, external reference code, documentation folders, generated result
figures, and precomputed graph/image outputs.

## Included Files

| Path | Purpose |
|---|---|
| `project/smdevc_project/` | SMDEVC detector, data preparation, baseline, evaluation, and native C code. |
| `project/scripts/` | Scripts for generating, validating, labeling, and preparing generated EVSE scenarios. |
| `project/tests/` | Unit tests for detector logic, data handling, native bridge, and PCAP windows. |
| `project/docker/` | Local Docker EVSE/OCPP/ISO 15118 testbed used to regenerate generated scenarios. |
| `project/configs/` | Scenario configuration files. |
| `project/dataset_prepared_coverage_balanced_final/` | Prepared generated-network dataset for coverage-balanced train/validation and seed 1-10 test. |
| `project/dataset_prepared_flow_stats_cnnfix_seq10/` | Prepared generated-network sequence dataset. |
| `project/dataset_prepared_generated_train_cicevse_network_test_flowaware/` | Prepared generated-train and CICEVSE2024 network external-test dataset. |
| `project/dataset_prepared_host_kernel/` | Prepared host/kernel dataset derived from CICEVSE2024. |
| `project/dataset_prepared_power_only_rerun_20260425/` | Prepared power-consumption dataset derived from CICEVSE2024. |
| `project/runs/`, `project/pcaps/`, `project/labels/` | Generated raw scenario archives, PCAP copies, and labels used to rebuild generated-network datasets. |

Not included:

- `code/` external/reference material
- `project/docs/`
- `project/results/`
- graph images, publication figures, and plotting outputs
- paper PDFs and manuscript drafts
- `dataset_origin/` external raw CICEVSE2024 corpus
- local environments, caches, logs, and secrets

## Large Files

The datasets use Git LFS. After cloning:

```bash
git lfs install
git lfs pull
```

## Environment

The artifact was developed on Ubuntu 24.04 with Python 3.12. CPU-only execution
is sufficient for the included tests and evaluation scripts.

Required system tools:

- Python 3.10 or newer
- Git LFS
- `make` and a C compiler for native SMDEVC tests
- `tshark` if regenerating PCAP-derived prepared data
- Docker Engine and Docker Compose if regenerating raw EVSE scenarios

Create the Python environment:

```bash
cd project
python3 -m venv .venv-smdevc
source .venv-smdevc/bin/activate
python -m pip install --upgrade pip
python -m pip install -r smdevc_project/requirements.txt
python -m pip install -r requirements.txt
```

## Run Tests

```bash
cd project
python -m pytest tests
```

Build and test the native detector:

```bash
cd project/smdevc_project/native
make clean all
cd ../..
python -m pytest tests/test_native_smdevc.py
```

## Evaluation From Included Prepared Data

Run commands from `project/`. Each command writes new outputs under
`project/results/`, which is intentionally not tracked.

Generated network dataset:

```bash
python -m smdevc_project.scripts.run_coverage_balanced_comparison \
  --prepared-dir dataset_prepared_coverage_balanced_final \
  --results-dir results/reproduce_coverage_balanced_seed1_10_network_only \
  --skip-prepare \
  --strict-split-check \
  --cnn-epochs 5
```

CICEVSE2024 network external-test dataset:

```bash
python -m smdevc_project.scripts.run_generated_train_cicevse_network_comparison \
  --generated-prepared-dir dataset_prepared_flow_stats_cnnfix_seq10 \
  --prepared-dir dataset_prepared_generated_train_cicevse_network_test_flowaware \
  --results-dir results/reproduce_generated_train_cicevse_network_test_flowaware \
  --skip-prepare \
  --strict-split-check \
  --cnn-epochs 5
```

Host/kernel dataset:

```bash
python -m smdevc_project.scripts.run_host_kernel_comparison \
  --prepared-dir dataset_prepared_host_kernel \
  --output-dir results/reproduce_host_kernel_comparison \
  --skip-prepare \
  --strict-split-check \
  --cnn-epochs 8
```

Power-consumption dataset:

```bash
python -m smdevc_project.scripts.run_power_consumption_comparison \
  --prepared-dir dataset_prepared_power_only_rerun_20260425 \
  --output-dir results/reproduce_power_only_comparison \
  --skip-prepare \
  --strict-split-check \
  --cnn-epochs 8
```

Native SMDEVC on the generated-network dataset:

```bash
python -m smdevc_project.scripts.evaluate_smdevc_native \
  --prepared-dir dataset_prepared_flow_stats_cnnfix_seq10 \
  --track network_only \
  --output-dir results/reproduce_native_seed1_10_network \
  --decision-field confirmed_attack \
  --enabled-rules 1,2,6
```

## Rebuild Generated-Network Prepared Data

The generated-network prepared datasets can be rebuilt from `project/runs/`.
This does not require the external CICEVSE2024 raw corpus.

```bash
cd project
python -m smdevc_project.scripts.smdevc_prepare_seeded_own \
  --runs-dir runs \
  --output-dir dataset_prepared_flow_stats_cnnfix_seq10 \
  --train-seeds 1 2 3 4 \
  --val-seeds 5 \
  --test-seeds 6 7 8 9 10 \
  --window-size-sec 1 \
  --sequence-length 10
```

```bash
python -m smdevc_project.scripts.smdevc_prepare_coverage_balanced \
  --runs-dir runs \
  --output-dir dataset_prepared_coverage_balanced_final \
  --test-seeds 1 2 3 4 5 6 7 8 9 10 \
  --window-size-sec 1 \
  --sequence-length 10
```

## Regenerate Raw Generated Scenarios

Run only in an isolated local experiment environment:

```bash
cd project
docker compose build

for seed in 1 2 3 4 5 6 7 8 9 10; do
  EXECUTE_ATTACKS=1 \
  SEED="${seed}" \
  SCENARIO_ID="tc001_seed${seed}" \
  bash scripts/run_seeded_attack_dataset.sh
done

EXECUTE_ATTACKS=1 \
COVERAGE_REPEAT_START=1 \
COVERAGE_REPEAT_END=2 \
bash scripts/run_coverage_training_dataset.sh
```

The attacker container is for this local Docker testbed only. Do not point the
attack scripts at external systems.

## Regenerate CICEVSE-Derived Prepared Data

The raw CICEVSE2024 corpus is not redistributed here. Download it separately
and set:

```bash
export CICEVSE2024_ORIGIN=/path/to/dataset_origin
```

Host/kernel:

```bash
python -m smdevc_project.scripts.smdevc_prepare_host_kernel \
  --origin "${CICEVSE2024_ORIGIN}" \
  --output-dir dataset_prepared_host_kernel
```

Power consumption:

```bash
python -m smdevc_project.scripts.smdevc_prepare_power_consumption \
  --origin "${CICEVSE2024_ORIGIN}" \
  --output-dir dataset_prepared_power_only_rerun_20260425
```

Network external-test:

```bash
python -m smdevc_project.scripts.run_generated_train_cicevse_network_comparison \
  --origin "${CICEVSE2024_ORIGIN}" \
  --generated-prepared-dir dataset_prepared_flow_stats_cnnfix_seq10 \
  --prepared-dir dataset_prepared_generated_train_cicevse_network_test_flowaware \
  --results-dir results/generated_train_cicevse_network_test_flowaware \
  --strict-split-check
```

## License And Citation

See `LICENSE` for the code license. If you use this artifact, cite the SMDEVC
paper and the external datasets or baseline methods used in your experiment.
