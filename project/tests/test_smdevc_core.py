import math
import unittest

from smdevc_project.smdevc.asi import asi_bit
from smdevc_project.smdevc.compliance import ComplianceFeedback
from smdevc_project.smdevc.config import ComplianceConfig, SMDEVCConfig
from smdevc_project.smdevc.events import Event
from smdevc_project.smdevc.rules import BehaviorRuleEngine
from smdevc_project.smdevc.state_machine import DetectorState, SMDEVCStateMachine


class SMDEVCCoreTests(unittest.TestCase):
    def test_satisfied_rule_returns_violation_false_and_raw_normal(self):
        machine = SMDEVCStateMachine()
        result = machine.process(Event(timestamp=1.0, src_port=50000, dst_port=9000, sample_id="ok"))
        self.assertFalse(result.raw_abnormal)
        self.assertFalse(any(signal.violation for signal in result.rule_signals))

    def test_unsatisfied_rule_returns_violation_true_and_raw_abnormal(self):
        machine = SMDEVCStateMachine()
        result = machine.process(Event(timestamp=1.0, src_port=50000, dst_port=31337, sample_id="bad"))
        self.assertTrue(result.raw_abnormal)
        self.assertIn("BR-1", result.violated_rules)

    def test_not_applicable_rule_returns_violation_false(self):
        engine = BehaviorRuleEngine()
        signal = engine.br8_iso_request_response(Event(timestamp=1.0))
        self.assertFalse(signal.applicable)
        self.assertFalse(signal.violation)

    def test_br1_uses_inbound_charger_ports_when_available(self):
        config = SMDEVCConfig()
        config.thresholds.allowed_dst_ports = {9000, 15118}
        engine = BehaviorRuleEngine(config)
        response_ephemeral = Event(timestamp=1.0, dst_port=50123, raw={"inbound_access_dst_ports": "9000"})
        scan_disallowed = Event(timestamp=2.0, dst_port=9000, raw={"inbound_access_dst_ports": "22,9000"})
        self.assertFalse(engine.br1_allowed_ports(response_ephemeral).violation)
        self.assertTrue(engine.br1_allowed_ports(scan_disallowed).violation)

    def test_br2_uses_inbound_charger_port_counts_when_available(self):
        config = SMDEVCConfig()
        config.thresholds.new_dst_port_threshold = 5
        engine = BehaviorRuleEngine(config)
        response_only = Event(timestamp=1.0, unique_dst_ports=20, raw={"inbound_access_unique_dst_ports": 1})
        scan = Event(timestamp=2.0, unique_dst_ports=20, raw={"inbound_access_unique_dst_ports": 6})
        self.assertFalse(engine.br2_new_accesses(response_only).violation)
        self.assertTrue(engine.br2_new_accesses(scan).violation)

    def test_br6_uses_inbound_rates_when_available(self):
        config = SMDEVCConfig()
        config.thresholds.packet_rate_threshold = 6
        config.thresholds.flow_rate_threshold = 2
        config.thresholds.request_rate_threshold = 10
        engine = BehaviorRuleEngine(config)
        normal_chatter = Event(timestamp=1.0, packet_rate=40, flow_rate=12, raw={"inbound_packet_rate": 1, "inbound_flow_rate": 1})
        inbound_flood = Event(timestamp=2.0, packet_rate=12, flow_rate=3, raw={"inbound_packet_rate": 10, "inbound_flow_rate": 3})
        self.assertFalse(engine.br6_rate_limits(normal_chatter).violation)
        self.assertTrue(engine.br6_rate_limits(inbound_flood).violation)

    def test_asi_bit_is_one_based(self):
        self.assertEqual(asi_bit(1), 1)
        self.assertEqual(asi_bit(6), 1 << 5)
        self.assertEqual(asi_bit(12), 1 << 11)

    def test_beta_compliance_is_finite_and_decreases_with_abnormal_windows(self):
        feedback = ComplianceFeedback(ComplianceConfig(min_compliance_windows=1))
        feedback.observe("w1", False)
        feedback.close_active()
        high = feedback.mean_compliance
        feedback.active = None
        feedback.observe("w2", True)
        feedback.close_active()
        self.assertTrue(math.isfinite(feedback.mean_compliance))
        self.assertLess(feedback.mean_compliance, high)

    def test_confirmation_waits_for_compliance(self):
        config = SMDEVCConfig()
        config.compliance.min_compliance_windows = 2
        config.compliance.compliance_threshold = 0.5
        config.compliance.window_size_sec = 1.0
        machine = SMDEVCStateMachine(config)
        r1 = machine.process(Event(timestamp=0.1, dst_port=31337))
        self.assertEqual(r1.state, DetectorState.SUSPICIOUS)
        self.assertFalse(r1.confirmed_attack)
        machine.process(Event(timestamp=1.1, dst_port=31337))
        r3 = machine.process(Event(timestamp=2.1, dst_port=31337))
        self.assertEqual(r3.state, DetectorState.ATTACK_CONFIRMED)
        self.assertTrue(r3.confirmed_attack)


if __name__ == "__main__":
    unittest.main()
