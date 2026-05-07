from __future__ import annotations

import unittest

from smdevc_project.native import NativeSMDEVCDetector, native_available
from smdevc_project.smdevc.config import ComplianceConfig, RuleThresholds, SMDEVCConfig


@unittest.skipUnless(native_available(), "native SMDEVC library is not buildable")
class NativeSMDEVCTests(unittest.TestCase):
    def test_satisfied_rule_returns_no_violation(self) -> None:
        thresholds = RuleThresholds()
        thresholds.new_dst_port_threshold = 10
        config = SMDEVCConfig(
            thresholds=thresholds,
            compliance=ComplianceConfig(min_compliance_windows=999, consecutive_abnormal_threshold=999),
            enabled_rules={2},
        )
        detector = NativeSMDEVCDetector(config)
        result = detector.predict_row({"timestamp": 1.0, "unique_dst_ports": 1, "unique_services": 1})
        self.assertFalse(result.raw_abnormal)
        self.assertEqual(result.ASI, 0)

    def test_violation_sets_asi_bit(self) -> None:
        thresholds = RuleThresholds()
        thresholds.packet_rate_threshold = 8
        config = SMDEVCConfig(
            thresholds=thresholds,
            compliance=ComplianceConfig(min_compliance_windows=999, consecutive_abnormal_threshold=999),
            enabled_rules={6},
        )
        detector = NativeSMDEVCDetector(config)
        result = detector.predict_row({"timestamp": 1.0, "packet_rate": 10})
        self.assertTrue(result.raw_abnormal)
        self.assertEqual(result.ASI, 1 << (6 - 1))
        self.assertEqual(result.violated_rules, ["BR-6"])

    def test_not_applicable_rule_returns_no_violation(self) -> None:
        detector = NativeSMDEVCDetector(SMDEVCConfig(enabled_rules={7}))
        result = detector.predict_row({"timestamp": 1.0})
        self.assertFalse(result.raw_abnormal)
        self.assertEqual(result.ASI, 0)


if __name__ == "__main__":
    unittest.main()
