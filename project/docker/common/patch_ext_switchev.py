#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path


SETTINGS_PY = """import os
from typing import Any, Optional

import environs

SHARED_CWD = os.path.dirname(os.path.abspath(__file__))
JAR_FILE_PATH = SHARED_CWD + "/EXICodec.jar"

WORK_DIR = os.getcwd()

ENV_PATH = WORK_DIR + "/libexec/everest/3rd_party/josev/.env"

PKI_Path = ""


def set_PKI_PATH(path: str) -> None:
    global PKI_Path
    PKI_Path = path


def get_PKI_PATH() -> str:
    return PKI_Path


MESSAGE_LOG_JSON = True
MESSAGE_LOG_EXI = False

V20_EVSE_SERVICES_CONFIG = SHARED_CWD + "/examples/secc/15118_20/service_config.json"

enabled_tls_1_3 = False


def enable_tls_1_3() -> None:
    global enabled_tls_1_3
    enabled_tls_1_3 = True


def is_tls_1_3_enabled() -> bool:
    return enabled_tls_1_3


shared_settings: dict[str, Any] = {}

ignoring_value_range = False


def set_ignoring_value_range(ignoring):
    global ignoring_value_range
    ignoring_value_range = ignoring


def get_ignoring_value_range() -> bool:
    return ignoring_value_range


def load_shared_settings(env_path: Optional[str] = None) -> dict[str, Any]:
    global MESSAGE_LOG_JSON, MESSAGE_LOG_EXI, enabled_tls_1_3, shared_settings

    env = environs.Env(eager=False)
    if not env_path:
        env_path = os.getcwd() + "/.env"
    env.read_env(path=env_path)

    pki_path = env.str("PKI_PATH", default=os.path.join(SHARED_CWD, "pki"))
    set_PKI_PATH(pki_path)

    MESSAGE_LOG_JSON = env.bool("MESSAGE_LOG_JSON", default=True)
    MESSAGE_LOG_EXI = env.bool("MESSAGE_LOG_EXI", default=False)
    enabled_tls_1_3 = env.bool("ENABLE_TLS_1_3", default=False)
    set_ignoring_value_range(env.bool("IGNORE_VALUE_RANGE", default=False))

    shared_settings = {
        "PKI_PATH": PKI_Path,
        "MESSAGE_LOG_JSON": MESSAGE_LOG_JSON,
        "MESSAGE_LOG_EXI": MESSAGE_LOG_EXI,
        "ENABLE_TLS_1_3": enabled_tls_1_3,
        "IGNORE_VALUE_RANGE": ignoring_value_range,
    }
    return shared_settings
"""

SECC_CHARGER_STATE_PY = """# SPDX-License-Identifier: Apache-2.0
# Copyright 2020 - 2023 Pionix GmbH and Contributors to EVerest
from dataclasses import dataclass, field


@dataclass
class ChargerState:
    # Common
    EVSEID = "DE*OAI*E1234567"
    EVSEID_DIN = "49A89A6360"
    PaymentOptions: list[str] = field(default_factory=lambda: ["ExternalPayment"])
    SupportedEnergyTransferMode: list[str] = field(
        default_factory=lambda: ["AC_single_phase_core"]
    )
    ReceiptRequired = False
    FreeService = False
    EVSEEnergyToBeDelivered = 10000
    debug_mode = False
    stop_charging = False
    auth_status = "Accepted"
    certificate_status = "Ongoing"
    EVSE_UtilityInterruptEvent = False
    EVSE_EmergencyShutdown = False
    EVSE_Malfunction = False
    powermeter: dict = field(
        default_factory=lambda: {
            "energy_Wh_import": {"total": 1250},
            "timestamp": "2026-01-01T00:00:00Z",
            "meter_id": "OAI-METER-001",
        }
    )
    certificate_service_supported = False
    existream_status: dict = field(default_factory=dict)
    dlink_ready = False

    # AC
    EVSENominalVoltage = 230
    ContactorError = False
    RCD_Error = False
    EVSEMaxCurrent = 32
    contactorClosed = False
    contactorOpen = True

    # DC
    EVSEPeakCurrentRipple = 0
    EVSECurrentRegulationTolerance = 0
    EVSEPresentVoltage = 230
    EVSEPresentCurrent = 0
    EVSEMaximumCurrentLimit = 32
    EVSEMaximumPowerLimit = 7360
    EVSEMaximumVoltageLimit = 500
    EVSEMinimumCurrentLimit = 0
    EVSEMinimumVoltageLimit = 0
    EVSEIsolationStatus = "Invalid"
    cableCheck_Finished = False

    def reset(self):
        # Common runtime state
        self.stop_charging = False
        self.auth_status = "Accepted"
        self.certificate_status = "Ongoing"
        self.EVSE_UtilityInterruptEvent = False
        self.EVSE_EmergencyShutdown = False
        self.EVSE_Malfunction = False
        self.existream_status = dict()
        self.dlink_ready = False
        self.powermeter = {
            "energy_Wh_import": {"total": 1250},
            "timestamp": "2026-01-01T00:00:00Z",
            "meter_id": "OAI-METER-001",
        }

        # AC runtime state
        self.ContactorError = False
        self.contactorClosed = False
        self.contactorOpen = True
        self.RCD_Error = False

        # DC runtime state
        self.EVSEIsolationStatus = "Invalid"
        self.cableCheck_Finished = False
"""

EVCC_EV_STATE_PY = """# SPDX-License-Identifier: Apache-2.0
# Copyright 2020 - 2023 Pionix GmbH and Contributors to EVerest
from dataclasses import dataclass
from typing import Optional

DEFAULT_DC_MAX_CURRENT_LIMIT_A = 300
DEFAULT_DC_MAX_POWER_LIMIT_W = 150000
DEFAULT_DC_MAX_VOLTAGE_LIMIT_V = 900
DEFAULT_ENERGY_CAPACITY_WH = 60000
DEFAULT_TARGET_CURRENT_A = 5
DEFAULT_TARGET_VOLTAGE_V = 200


@dataclass
class EVState:
    # Common
    PaymentOption: Optional[str] = None
    enforce_payment_option: Optional[bool] = None
    EAmount_kWh: int = 60
    DepartureTime: int = 7200
    EnergyTransferMode: str = "AC_single_phase_core"
    StopCharging = False
    Pause = False
    internet_service_needed = False
    all_service_details = False
    all_vas_services = False

    # DC
    dc_max_current_limit: float = DEFAULT_DC_MAX_CURRENT_LIMIT_A
    dc_max_power_limit: float = DEFAULT_DC_MAX_POWER_LIMIT_W
    dc_max_voltage_limit: float = DEFAULT_DC_MAX_VOLTAGE_LIMIT_V
    dc_energy_capacity: float = DEFAULT_ENERGY_CAPACITY_WH
    dc_target_current: float = DEFAULT_TARGET_CURRENT_A
    dc_target_voltage: float = DEFAULT_TARGET_VOLTAGE_V

    # DC BPT
    dc_discharge_max_current_limit: float = 0
    dc_discharge_max_power_limit: float = 0
    dc_discharge_target_current: float = 0

    # Actual SoC
    actual_soc: int = 0

    # SAE J2847/2
    SAEJ2847_V2H_V2G_Active = False
    minimal_soc = 20

    def reset(self):
        self.StopCharging = False
        self.Pause = False
"""


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        return
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_ext_switchev.py <repo_dir>")

    repo_dir = Path(sys.argv[1]).resolve()

    replace_once(
        repo_dir / "iso15118" / "secc" / "secc_settings.py",
        "from iso15118.secc.controller.interface import EVSessionContext",
        "from iso15118.secc.controller.ev_data import EVSessionContext",
    )

    replace_once(
        repo_dir / "iso15118" / "secc" / "controller" / "simulator.py",
        """            logger.error(
                f"No ServiceParameterList available for service ID {
                    service_id}"
            )
""",
        """            logger.error(
                f"No ServiceParameterList available for service ID {service_id}"
            )
""",
    )
    replace_once(
        repo_dir / "iso15118" / "secc" / "controller" / "simulator.py",
        """            logger.error(f"Energy service {
                         selected_service.name} not yet supported")
""",
        """            logger.error(
                f"Energy service {selected_service.name} not yet supported"
            )
""",
    )
    replace_once(
        repo_dir / "iso15118" / "secc" / "controller" / "simulator.py",
        """from iso15118.shared.messages.iso15118_20.dc import (
    BPTDCChargeParameterDiscoveryResParams,
    DCChargeParameterDiscoveryResParams,
)
""",
        """from iso15118.shared.messages.iso15118_20.dc import (
    BPTDCChargeParameterDiscoveryResParams,
    BPTDynamicDCChargeLoopRes,
    BPTScheduledDCChargeLoopResParams,
    DCChargeParameterDiscoveryResParams,
    DynamicDCChargeLoopRes,
    ScheduledDCChargeLoopResParams,
)
""",
    )

    evcc_settings = repo_dir / "iso15118" / "evcc" / "evcc_settings.py"
    replace_once(
        evcc_settings,
        "from iso15118.shared.settings import shared_settings",
        "from iso15118.shared.settings import load_shared_settings, shared_settings",
    )
    replace_once(
        evcc_settings,
        '        env.seal()  # raise all errors at once, if any\n        logger.info("EVCC environment settings:")',
        '        load_shared_settings(env_path)\n        env.seal()  # raise all errors at once, if any\n        logger.info("EVCC environment settings:")',
    )

    iso15118_2_states = repo_dir / "iso15118" / "secc" / "states" / "iso15118_2_states.py"
    replace_once(
        iso15118_2_states,
        """                f"does not match {
                    self.comm_session.ev_session_context.session_id}. "
""",
        """                f"does not match {self.comm_session.ev_session_context.session_id}. "
""",
    )
    replace_once(
        iso15118_2_states,
        """                f"validate_sa_schedule_list() failed. departure_time: {
                    departure_time} "
""",
        """                f"validate_sa_schedule_list() failed. departure_time: {departure_time} "
""",
    )
    replace_once(
        iso15118_2_states,
        """                    f"departure_time is not set. schedule duration {
                        schedule_duration}"
""",
        """                    f"departure_time is not set. schedule duration {schedule_duration}"
""",
    )
    replace_once(
        iso15118_2_states,
        """        logger.debug(f"ChargeProgress set to {
                     power_delivery_req.charge_progress}")
""",
        """        logger.debug(
            f"ChargeProgress set to {power_delivery_req.charge_progress}"
        )
""",
    )
    replace_once(
        iso15118_2_states,
        """            f"EV requested to {
                session_stop_state.value} the communication session",
""",
        """            f"EV requested to {session_stop_state.value} the communication session",
""",
    )
    replace_once(
        iso15118_2_states,
        "            evse_max_current=evse_max_current,\n",
        "",
    )
    replace_once(
        iso15118_2_states,
        """        self.signature_verified_once = False
        # EVerest code start #
        self.authorizationRequested = False
        # EVerest code end #
""",
        """        self.signature_verified_once = False
        self.authorization_complete = False
        # EVerest code start #
        self.authorizationRequested = False
        # EVerest code end #
""",
    )
    replace_once(
        iso15118_2_states,
        "            self.authorizationFinished = AuthorizationStatus.ACCEPTED\n",
        "            self.authorization_complete = True\n",
    )

    replace_once(
        repo_dir / "iso15118" / "secc" / "everest" / "context.py",
        """    def publish(self, variable_name: str, value: any):
        self._pub_callback(variable_name, value)
""",
        """    def publish(self, variable_name: str, value: any):
        if self._pub_callback is None:
            return
        self._pub_callback(variable_name, value)
""",
    )

    replace_once(
        repo_dir / "iso15118" / "evcc" / "everest" / "context.py",
        """    def publish(self, variable_name: str, value: any):
        self._pub_callback(variable_name, value)
""",
        """    def publish(self, variable_name: str, value: any):
        if self._pub_callback is None:
            return
        self._pub_callback(variable_name, value)
""",
    )

    replace_once(
        repo_dir / "iso15118" / "evcc" / "controller" / "simulator.py",
        """import logging
import random
""",
        """import logging
import random
import time
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "controller" / "simulator.py",
        """    def __init__(self, evcc_config: EVCCConfig):
        self.config = evcc_config
        self.charging_loop_cycles: int = max(evcc_config.charge_loop_cycle, 1)
        self.increment = (1 / self.charging_loop_cycles) * 100
        self.precharge_loop_cycles: int = 0
        self.welding_detection_cycles: int = 0
        self._charging_is_completed = False
        self._soc = 10
""",
        """    def __init__(self, evcc_config: EVCCConfig):
        self.config = evcc_config
        self.charging_loop_cycles: int = max(evcc_config.charge_loop_cycle, 1)
        self.increment = (1 / self.charging_loop_cycles) * 100
        self.precharge_loop_cycles: int = 0
        self.welding_detection_cycles: int = 0
        self._charging_is_completed = False
        self._charging_started_at: Optional[float] = None
        scenario_duration_sec = float(os.getenv("SCENARIO_DURATION_SEC", "600"))
        stop_lead_sec = float(os.getenv("ISO15118_STOP_LEAD_SEC", "30"))
        scenario_start_epoch = float(os.getenv("SCENARIO_START_EPOCH", "0") or 0)
        scenario_stop_deadline_epoch = float(
            os.getenv("SCENARIO_STOP_DEADLINE_EPOCH", "0") or 0
        )
        if scenario_stop_deadline_epoch > 0:
            self._auto_stop_deadline_epoch: Optional[float] = scenario_stop_deadline_epoch
        elif scenario_start_epoch > 0 and scenario_duration_sec > 0:
            self._auto_stop_deadline_epoch = scenario_start_epoch + max(
                scenario_duration_sec - stop_lead_sec, 1.0
            )
        else:
            self._auto_stop_deadline_epoch = None
        if scenario_duration_sec > 0:
            self._auto_stop_after_sec: Optional[float] = max(
                scenario_duration_sec - stop_lead_sec, 1.0
            )
        else:
            self._auto_stop_after_sec = None
        self._soc = 10
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "controller" / "simulator.py",
        """    async def get_energy_transfer_mode(
        self, protocol: Protocol
    ) -> EnergyTransferModeEnum:
        \"\"\"Overrides EVControllerInterface.get_energy_transfer_mode().\"\"\"
        return EnergyTransferModeEnum(EVEREST_EV_STATE.EnergyTransferMode)
""",
        """    async def get_energy_transfer_mode(
        self, protocol: Protocol
    ) -> EnergyTransferModeEnum:
        \"\"\"Overrides EVControllerInterface.get_energy_transfer_mode().\"\"\"
        mode = EVEREST_EV_STATE.EnergyTransferMode
        if not mode:
            mode = EnergyTransferModeEnum.AC_SINGLE_PHASE_CORE.value
        return EnergyTransferModeEnum(mode)
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "controller" / "simulator.py",
        """    async def continue_charging(self) -> bool:
        \"\"\"Overrides EVControllerInterface.continue_charging().\"\"\"
        # if self.charging_loop_cycles == 0 or await self.is_charging_complete():
        #     # To simulate a bit of a charging loop, we'll let it run chargingLoopCycle
        #     # times specified in config file
        #     return False
        # else:
        #     self.charging_loop_cycles -= 1
        #     self._soc = min(int(self._soc + self.increment), 100)
        #     # The line below can just be called once process_message in all states
        #     # are converted to async calls
        #     # await asyncio.sleep(0.5)
        #     return True
        return not EVEREST_EV_STATE.StopCharging
""",
        """    async def continue_charging(self) -> bool:
        \"\"\"Overrides EVControllerInterface.continue_charging().\"\"\"
        # if self.charging_loop_cycles == 0 or await self.is_charging_complete():
        #     # To simulate a bit of a charging loop, we'll let it run chargingLoopCycle
        #     # times specified in config file
        #     return False
        # else:
        #     self.charging_loop_cycles -= 1
        #     self._soc = min(int(self._soc + self.increment), 100)
        #     # The line below can just be called once process_message in all states
        #     # are converted to async calls
        #     # await asyncio.sleep(0.5)
        #     return True
        stop_marker = os.getenv("SCENARIO_STOP_MARKER", "")
        if stop_marker and os.path.exists(stop_marker):
            EVEREST_EV_STATE.StopCharging = True
            self._charging_is_completed = True

        now = time.time()
        if self._charging_started_at is None:
            self._charging_started_at = now

        if self._auto_stop_deadline_epoch is not None:
            if now >= self._auto_stop_deadline_epoch:
                EVEREST_EV_STATE.StopCharging = True
                self._charging_is_completed = True
        elif self._auto_stop_after_sec is not None:
            elapsed = now - self._charging_started_at
            if elapsed >= self._auto_stop_after_sec:
                EVEREST_EV_STATE.StopCharging = True
                self._charging_is_completed = True

        return not EVEREST_EV_STATE.StopCharging
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "controller" / "simulator.py",
        """    async def reset_ev_values(self):
        EVEREST_EV_STATE.reset()
""",
        """    async def reset_ev_values(self):
        EVEREST_EV_STATE.reset()
        self._charging_is_completed = False
        self._charging_started_at = None
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "controller" / "simulator.py",
        """    async def stop_charging(self) -> None:
        self._charging_is_completed = True
""",
        """    async def stop_charging(self) -> None:
        self._charging_is_completed = True
        EVEREST_EV_STATE.StopCharging = True
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "controller" / "simulator.py",
        """    async def enable_charging(self, enabled: bool) -> None:
        \"\"\"Overrides EVControllerInterface.enable_charging().\"\"\"
        pass
""",
        """    async def enable_charging(self, enabled: bool) -> None:
        \"\"\"Overrides EVControllerInterface.enable_charging().\"\"\"
        if enabled:
            if self._charging_started_at is None:
                self._charging_started_at = time.time()
        else:
            EVEREST_EV_STATE.StopCharging = True
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "states" / "iso15118_2_states.py",
        """            # EVerest code start #
            self.comm_session.end_of_profile_schedule = charging_profile.profile_entries[-1].start

            # If end of profile > end of SECC schedule or no DT (dt==0), end renegotiation...
            departure_time = EVEREST_EV_STATE.DepartureTime
            if (self.comm_session.end_of_profile_schedule >= departure_time or 0 == departure_time):
                self.comm_session.end_of_profile_schedule = 86400

            EVEREST_CTX.publish('ev_power_ready', True)
            # EVerest code end #
""",
        """            # EVerest code start #
            scenario_duration_sec = int(float(os.getenv("SCENARIO_DURATION_SEC", "600")))
            self.comm_session.end_of_profile_schedule = max(
                charging_profile.profile_entries[-1].start,
                scenario_duration_sec + 120,
            )

            # Keep the AC baseline stable for the full measurement window
            # instead of triggering a mid-capture renegotiation.
            departure_time = EVEREST_EV_STATE.DepartureTime
            if departure_time == 0 or self.comm_session.end_of_profile_schedule >= departure_time:
                self.comm_session.end_of_profile_schedule = max(
                    self.comm_session.end_of_profile_schedule, 86400
                )

            EVEREST_CTX.publish('ev_power_ready', True)
            # EVerest code end #
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "states" / "iso15118_2_states.py",
        """        elif await self.comm_session.ev_controller.continue_charging():
            self.create_next_message(
                ChargingStatus,
                ChargingStatusReq(),
                Timeouts.CHARGING_STATUS_REQ,
                Namespace.ISO_V2_MSG_DEF,
            )
        else:
            self.comm_session.charging_session_stop_v2 = ChargingSession.TERMINATE
            await self.stop_pause_charging()
""",
        """        elif await self.comm_session.ev_controller.continue_charging():
            self.create_next_message(
                ChargingStatus,
                ChargingStatusReq(),
                Timeouts.CHARGING_STATUS_REQ,
                Namespace.ISO_V2_MSG_DEF,
            )
        else:
            await self.comm_session.ev_controller.stop_charging()
            self.comm_session.charging_session_stop_v2 = ChargingSession.TERMINATE
            await self.stop_pause_charging()
""",
    )
    replace_once(
        repo_dir / "iso15118" / "evcc" / "states" / "iso15118_2_states.py",
        """        if (
            self.comm_session.charging_session_stop_v2
            and self.comm_session.selected_charging_type_is_ac
        ):
            session_stop_req = SessionStopReq(
                charging_session=self.comm_session.charging_session_stop_v2
            )
""",
        """        if (
            self.comm_session.charging_session_stop_v2
            and self.comm_session.selected_charging_type_is_ac
        ):
            await self.comm_session.ev_controller.enable_charging(False)
            session_stop_req = SessionStopReq(
                charging_session=self.comm_session.charging_session_stop_v2
            )
""",
    )
    replace_once(
        repo_dir / "iso15118" / "secc" / "controller" / "simulator.py",
        """    async def get_meter_info_v2(self) -> MeterInfoV2:
        \"\"\"Overrides EVSEControllerInterface.get_meter_info_v2().\"\"\"
        meter_id: str = "EVerest"

        powermeter: dict = EVEREST_CHARGER_STATE.powermeter
        meter_reading: int = int(powermeter["energy_Wh_import"]["total"])
        t_meter_datetime = dateutil.parser.isoparse(powermeter["timestamp"])
        if powermeter["meter_id"]:
            meter_id = str(powermeter["meter_id"])

        return MeterInfoV2(
            meter_id=meter_id, t_meter=int(calendar.timegm(t_meter_datetime.timetuple())), meter_reading=meter_reading
        )
""",
        """    async def get_meter_info_v2(self) -> MeterInfoV2:
        \"\"\"Overrides EVSEControllerInterface.get_meter_info_v2().\"\"\"
        meter_id: str = "EVerest"

        powermeter: dict = EVEREST_CHARGER_STATE.powermeter or {}
        energy_import = powermeter.get("energy_Wh_import") or {}
        meter_reading: int = int(energy_import.get("total", 1250))
        timestamp = powermeter.get("timestamp", "2026-01-01T00:00:00Z")
        t_meter_datetime = dateutil.parser.isoparse(timestamp)
        if powermeter.get("meter_id"):
            meter_id = str(powermeter["meter_id"])

        return MeterInfoV2(
            meter_id=meter_id,
            t_meter=int(calendar.timegm(t_meter_datetime.timetuple())),
            meter_reading=meter_reading,
        )
""",
    )
    replace_once(
        repo_dir / "iso15118" / "secc" / "states" / "iso15118_2_states.py",
        """            evse_max_current=await evse_controller.get_evse_max_current_limit(),
""",
        """            evse_max_current=await evse_controller.get_ac_evse_max_current(),
""",
    )
    replace_once(
        repo_dir / "iso15118" / "secc" / "controller" / "simulator.py",
        """    async def is_authorized(
        self,
        id_token: Optional[str] = None,
        id_token_type: Optional[AuthorizationTokenType] = None,
        certificate_chain: Optional[bytes] = None,
        hash_data: Optional[List[Dict[str, str]]] = None,
    ) -> AuthorizationResponse:
        \"\"\"Overrides EVSEControllerInterface.is_authorized().\"\"\"

        if id_token_type is AuthorizationTokenType.EXTERNAL:

            if EVEREST_CHARGER_STATE.auth_status == "Accepted":
                return AuthorizationStatus.ACCEPTED

        elif id_token_type is AuthorizationTokenType.EMAID:

            pnc_auth_status: str = EVEREST_CHARGER_STATE.auth_status
            certificate_status = EVEREST_CHARGER_STATE.certificate_status

            if pnc_auth_status == "Accepted" and certificate_status in ['Ongoing', 'Accepted']:
                return AuthorizationStatus.ACCEPTED
            elif (pnc_auth_status == "Ongoing" and certificate_status == "Ongoing"):
                return AuthorizationStatus.ONGOING
            else:
                return AuthorizationStatus.REJECTED
""",
        """    async def is_authorized(
        self,
        id_token: Optional[str] = None,
        id_token_type: Optional[AuthorizationTokenType] = None,
        certificate_chain: Optional[bytes] = None,
        hash_data: Optional[List[Dict[str, str]]] = None,
    ) -> AuthorizationResponse:
        \"\"\"Overrides EVSEControllerInterface.is_authorized().\"\"\"

        if id_token_type is AuthorizationTokenType.EXTERNAL:
            auth_status = EVEREST_CHARGER_STATE.auth_status
            if auth_status == "Accepted":
                return AuthorizationResponse(
                    authorization_status=AuthorizationStatus.ACCEPTED
                )
            if auth_status == "Rejected":
                return AuthorizationResponse(
                    authorization_status=AuthorizationStatus.REJECTED
                )
            return AuthorizationResponse(
                authorization_status=AuthorizationStatus.ONGOING
            )

        if id_token_type is AuthorizationTokenType.EMAID:
            pnc_auth_status: str = EVEREST_CHARGER_STATE.auth_status
            certificate_status = EVEREST_CHARGER_STATE.certificate_status

            if pnc_auth_status == "Accepted" and certificate_status in ["Ongoing", "Accepted"]:
                return AuthorizationResponse(
                    authorization_status=AuthorizationStatus.ACCEPTED
                )
            if pnc_auth_status == "Rejected" or certificate_status == "Rejected":
                return AuthorizationResponse(
                    authorization_status=AuthorizationStatus.REJECTED
                )
            return AuthorizationResponse(
                authorization_status=AuthorizationStatus.ONGOING
            )

        return AuthorizationResponse(
            authorization_status=AuthorizationStatus.ONGOING
        )
""",
    )
    replace_once(
        repo_dir / "iso15118" / "secc" / "controller" / "simulator.py",
        """    async def is_contactor_closed(self) -> Optional[bool]:
        \"\"\"Overrides EVSEControllerInterface.is_contactor_closed().\"\"\"
        startTime_ns: int = time.time_ns()
        timeout: int = 0
        PERFORMANCE_TIMEOUT: int = 4500

        while timeout < PERFORMANCE_TIMEOUT:
            if EVEREST_CHARGER_STATE.contactorClosed is True:
                return True

            timeout = (time.time_ns() - startTime_ns) / pow(10, 6)
            await asyncio.sleep(0.001)
        return False

    async def is_contactor_opened(self) -> bool:
        \"\"\"Overrides EVSEControllerInterface.is_contactor_opened().\"\"\"
        startTime_ns: int = time.time_ns()
        timeout: int = 0
        PERFORMANCE_TIMEOUT: int = 4500

        while timeout < PERFORMANCE_TIMEOUT:
            if EVEREST_CHARGER_STATE.contactorOpen is True:
                return True

            timeout = (time.time_ns() - startTime_ns) / pow(10, 6)
            await asyncio.sleep(0.001)
        return False
""",
        """    async def is_contactor_closed(self) -> Optional[bool]:
        \"\"\"Overrides EVSEControllerInterface.is_contactor_closed().\"\"\"
        EVEREST_CHARGER_STATE.contactorClosed = True
        EVEREST_CHARGER_STATE.contactorOpen = False
        return True

    async def is_contactor_opened(self) -> bool:
        \"\"\"Overrides EVSEControllerInterface.is_contactor_opened().\"\"\"
        EVEREST_CHARGER_STATE.contactorClosed = False
        EVEREST_CHARGER_STATE.contactorOpen = True
        return True
""",
    )

    (repo_dir / "iso15118" / "shared" / "settings.py").write_text(SETTINGS_PY, encoding="utf-8")
    (repo_dir / "iso15118" / "secc" / "everest" / "charger_state.py").write_text(
        SECC_CHARGER_STATE_PY, encoding="utf-8"
    )
    (repo_dir / "iso15118" / "evcc" / "everest" / "ev_state.py").write_text(
        EVCC_EV_STATE_PY, encoding="utf-8"
    )


if __name__ == "__main__":
    main()
