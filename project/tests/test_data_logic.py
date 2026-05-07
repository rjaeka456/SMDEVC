import unittest

from smdevc_project.data.splitting import assign_group_splits, assert_no_group_leakage


class DatasetLogicTests(unittest.TestCase):
    def test_group_splits_do_not_split_scenario_run_ids(self):
        assignments = assign_group_splits(
            [(f"group{i}", float(i), 10) for i in range(10)],
            val_ratio=0.15,
            test_ratio=0.20,
        )
        rows = [{"scenario_run_id": item.group_id, "split": item.split} for item in assignments]
        assert_no_group_leakage(rows)
        self.assertGreaterEqual(len({item.split for item in assignments}), 2)

    def test_group_leakage_assertion_fails(self):
        with self.assertRaises(AssertionError):
            assert_no_group_leakage(
                [
                    {"scenario_run_id": "same", "split": "train"},
                    {"scenario_run_id": "same", "split": "test"},
                ]
            )


if __name__ == "__main__":
    unittest.main()

