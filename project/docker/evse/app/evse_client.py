import asyncio
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import websockets
from ocpp.v16 import ChargePoint as ChargePointBase
from ocpp.v16 import call


def current_timestamp() -> tuple[float, str]:
    epoch = time.time()
    iso = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return epoch, iso


def env_flag(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def normalize_enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


class JsonlLogger:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = asyncio.Lock()

    async def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=True)
        async with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(f"{line}\n")


class OcppLoggingConnection:
    def __init__(
        self,
        websocket: Any,
        logger: JsonlLogger,
        charge_point_id: str,
        peer_role: str,
        scenario_id: str,
        scenario_type: str,
    ) -> None:
        self._websocket = websocket
        self._logger = logger
        self._charge_point_id = charge_point_id
        self._peer_role = peer_role
        self._scenario_id = scenario_id
        self._scenario_type = scenario_type
        self._call_actions: dict[str, str] = {}

    async def recv(self) -> Any:
        message = await self._websocket.recv()
        await self._log_message("received", message)
        return message

    async def send(self, message: Any) -> None:
        await self._log_message("sent", message)
        await self._websocket.send(message)

    async def _log_message(self, direction: str, message: Any) -> None:
        timestamp_epoch, timestamp_iso = current_timestamp()
        text = message.decode("utf-8", errors="replace") if isinstance(message, bytes) else str(message)
        frame_type = "UNKNOWN"
        unique_id: Optional[str] = None
        action: Optional[str] = None
        payload: Any = None
        error_code: Optional[str] = None
        error_description: Optional[str] = None

        try:
            parsed = json.loads(text)
            if isinstance(parsed, list) and parsed:
                message_type = parsed[0]
                if message_type == 2:
                    frame_type = "CALL"
                    unique_id = parsed[1]
                    action = parsed[2]
                    payload = parsed[3] if len(parsed) > 3 else None
                    self._call_actions[str(unique_id)] = str(action)
                elif message_type == 3:
                    frame_type = "CALLRESULT"
                    unique_id = parsed[1]
                    payload = parsed[2] if len(parsed) > 2 else None
                    action = self._call_actions.pop(str(unique_id), None)
                elif message_type == 4:
                    frame_type = "CALLERROR"
                    unique_id = parsed[1]
                    error_code = parsed[2] if len(parsed) > 2 else None
                    error_description = parsed[3] if len(parsed) > 3 else None
                    payload = parsed[4] if len(parsed) > 4 else None
                    action = self._call_actions.pop(str(unique_id), None)
        except json.JSONDecodeError:
            payload = None

        await self._logger.write(
            {
                "timestamp": timestamp_iso,
                "timestamp_iso": timestamp_iso,
                "timestamp_epoch": timestamp_epoch,
                "scenario_id": self._scenario_id,
                "scenario_type": self._scenario_type,
                "direction": direction,
                "peer_role": self._peer_role,
                "charge_point_id": self._charge_point_id,
                "frame_type": frame_type,
                "action": action,
                "unique_id": unique_id,
                "payload": payload,
                "error_code": error_code,
                "error_description": error_description,
                "raw": text,
            }
        )

    def __getattr__(self, item: str) -> Any:
        return getattr(self._websocket, item)


class EVSEChargePoint(ChargePointBase):
    def __init__(
        self,
        charge_point_id: str,
        connection: OcppLoggingConnection,
        ocpp_logger: JsonlLogger,
        scenario_logger: JsonlLogger,
        shared_dir: str,
    ) -> None:
        super().__init__(charge_point_id, connection)
        self.ocpp_logger = ocpp_logger
        self.scenario_logger = scenario_logger
        self.shared_dir = Path(shared_dir)
        self.heartbeat_interval_sec = int(os.getenv("HEARTBEAT_INTERVAL_SEC", "30"))
        self.meter_interval_sec = int(os.getenv("METER_INTERVAL_SEC", "60"))
        self.scenario_duration_sec = int(os.getenv("SCENARIO_DURATION_SEC", "600"))
        self.scenario_mode = os.getenv("SCENARIO_MODE", "idle").strip().lower()
        self.scenario_id = os.getenv("SCENARIO_ID", self.scenario_mode or "baseline")
        self.scenario_type = os.getenv("SCENARIO_TYPE", self.scenario_mode or "baseline")
        self.enable_idle_status_notification = env_flag("ENABLE_STATUS_NOTIFICATION", "0")
        self.enable_authorize = env_flag("ENABLE_AUTHORIZE", "1")
        self.auto_start = env_flag("AUTO_START_SCENARIO", "0")
        self.id_tag = os.getenv("ID_TAG", "TEST_TAG_001")
        self.connector_id = int(os.getenv("CONNECTOR_ID", "1"))
        self.charge_point_vendor = os.getenv("CHARGE_POINT_VENDOR", "OpenAI")
        self.charge_point_model = os.getenv("CHARGE_POINT_MODEL", "DockerEVSE")

    async def log_scenario(self, event: str, **details: Any) -> None:
        timestamp_epoch, timestamp_iso = current_timestamp()
        payload = {
            "timestamp": timestamp_iso,
            "timestamp_iso": timestamp_iso,
            "timestamp_epoch": timestamp_epoch,
            "event": event,
            "scenario_id": self.scenario_id,
            "scenario_type": self.scenario_type,
            "scenario_mode": self.scenario_mode,
            "charge_point_id": self.id,
        }
        payload.update(details)
        await self.scenario_logger.write(payload)

    def write_marker(self, name: str) -> None:
        timestamp_epoch, timestamp_iso = current_timestamp()
        self.shared_dir.mkdir(parents=True, exist_ok=True)
        (self.shared_dir / name).write_text(
            json.dumps(
                {
                    "marker": name,
                    "scenario_id": self.scenario_id,
                    "scenario_type": self.scenario_type,
                    "timestamp_epoch": timestamp_epoch,
                    "timestamp_iso": timestamp_iso,
                },
                ensure_ascii=True,
            )
            + "\n",
            encoding="utf-8",
        )

    async def send_boot_notification(self) -> None:
        request = call.BootNotification(
            charge_point_model=self.charge_point_model,
            charge_point_vendor=self.charge_point_vendor,
        )
        response = await self.call(request)
        status = str(normalize_enum_value(getattr(response, "status", ""))).lower()
        await self.log_scenario(
            "boot_notification_completed",
            status=normalize_enum_value(getattr(response, "status", "")),
            interval=getattr(response, "interval", None),
        )
        if status != "accepted":
            raise RuntimeError(f"BootNotification was not accepted: {normalize_enum_value(getattr(response, 'status', ''))}")
        self.write_marker("evse_boot_accepted")

    async def send_heartbeat(self) -> None:
        await self.call(call.Heartbeat())

    async def send_status_notification(self, status: str) -> None:
        _, timestamp_iso = current_timestamp()
        await self.call(
            call.StatusNotification(
                connector_id=self.connector_id,
                error_code="NoError",
                status=status,
                timestamp=timestamp_iso,
            )
        )

    async def send_authorize(self) -> None:
        await self.call(call.Authorize(id_tag=self.id_tag))

    async def send_start_transaction(self, meter_start: int) -> int:
        _, timestamp_iso = current_timestamp()
        response = await self.call(
            call.StartTransaction(
                connector_id=self.connector_id,
                id_tag=self.id_tag,
                meter_start=meter_start,
                timestamp=timestamp_iso,
            )
        )
        transaction_id = int(getattr(response, "transaction_id"))
        await self.log_scenario("transaction_started", transaction_id=transaction_id, meter_start=meter_start)
        return transaction_id

    async def send_meter_values(self, transaction_id: int, energy_wh: int, power_w: int) -> None:
        _, timestamp_iso = current_timestamp()
        await self.call(
            call.MeterValues(
                connector_id=self.connector_id,
                transaction_id=transaction_id,
                meter_value=[
                    {
                        "timestamp": timestamp_iso,
                        "sampledValue": [
                            {
                                "value": str(energy_wh),
                                "context": "Sample.Periodic",
                                "measurand": "Energy.Active.Import.Register",
                                "unit": "Wh",
                            },
                            {
                                "value": str(power_w),
                                "context": "Sample.Periodic",
                                "measurand": "Power.Active.Import",
                                "unit": "W",
                            },
                        ],
                    }
                ],
            )
        )

    async def send_stop_transaction(self, transaction_id: int, meter_stop: int) -> None:
        _, timestamp_iso = current_timestamp()
        await self.call(
            call.StopTransaction(
                meter_stop=meter_stop,
                timestamp=timestamp_iso,
                transaction_id=transaction_id,
                reason="Local",
            )
        )
        await self.log_scenario("transaction_stopped", transaction_id=transaction_id, meter_stop=meter_stop)

    async def wait_for_scenario_start(self) -> None:
        start_marker = self.shared_dir / "scenario_start.json"
        if self.auto_start:
            await self.log_scenario("scenario_start_signal_observed", marker="AUTO_START_SCENARIO=1")
            return

        await self.log_scenario("waiting_for_start_signal", marker_path=str(start_marker))
        while not start_marker.exists():
            await asyncio.sleep(1)
        while True:
            try:
                marker_payload = json.loads(start_marker.read_text(encoding="utf-8"))
                break
            except (json.JSONDecodeError, OSError) as exc:
                await self.log_scenario(
                    "scenario_start_signal_pending",
                    marker_path=str(start_marker),
                    reason=str(exc),
                )
                await asyncio.sleep(0.5)

        await self.log_scenario("scenario_start_signal_observed", marker=marker_payload)

    async def wait_for_scenario_end(self) -> dict[str, Any] | None:
        end_marker = self.shared_dir / "scenario_end.json"
        timeout_sec = max(self.scenario_duration_sec + 120, 30)
        started_at = time.monotonic()

        while not end_marker.exists():
            if time.monotonic() - started_at >= timeout_sec:
                await self.log_scenario(
                    "scenario_end_signal_timeout",
                    marker_path=str(end_marker),
                    timeout_sec=timeout_sec,
                )
                return None
            await asyncio.sleep(0.5)

        while True:
            try:
                marker_payload = json.loads(end_marker.read_text(encoding="utf-8"))
                await self.log_scenario("scenario_end_signal_observed", marker=marker_payload)
                return marker_payload
            except (json.JSONDecodeError, OSError) as exc:
                await self.log_scenario(
                    "scenario_end_signal_pending",
                    marker_path=str(end_marker),
                    reason=str(exc),
                )
                await asyncio.sleep(0.5)

    async def periodic_heartbeat_loop(self, stop_event: asyncio.Event) -> None:
        next_run = time.monotonic()
        while not stop_event.is_set():
            now = time.monotonic()
            if now >= next_run:
                await self.send_heartbeat()
                next_run += self.heartbeat_interval_sec
                continue
            timeout = min(1.0, next_run - now)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=timeout)
            except asyncio.TimeoutError:
                pass

    async def periodic_meter_values_loop(self, stop_event: asyncio.Event, transaction_id: int, meter_state: dict[str, int]) -> None:
        next_run = time.monotonic()
        while not stop_event.is_set():
            now = time.monotonic()
            if now >= next_run:
                meter_state["energy_wh"] += 250
                await self.send_meter_values(
                    transaction_id=transaction_id,
                    energy_wh=meter_state["energy_wh"],
                    power_w=meter_state["power_w"],
                )
                next_run += self.meter_interval_sec
                continue
            timeout = min(1.0, next_run - now)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=timeout)
            except asyncio.TimeoutError:
                pass

    async def run_idle_scenario(self) -> None:
        await self.log_scenario(
            "scenario_measurement_started",
            duration_sec=self.scenario_duration_sec,
            measurement_type="B1",
        )
        if self.enable_idle_status_notification:
            await self.send_status_notification("Available")

        stop_event = asyncio.Event()
        heartbeat_task = asyncio.create_task(self.periodic_heartbeat_loop(stop_event))
        try:
            await self.wait_for_scenario_end()
        finally:
            stop_event.set()
            await asyncio.gather(heartbeat_task, return_exceptions=True)

        await self.log_scenario(
            "scenario_measurement_completed",
            duration_sec=self.scenario_duration_sec,
            measurement_type="B1",
        )

    async def run_charging_scenario(self) -> None:
        meter_state = {"energy_wh": 1000, "power_w": 7200}

        await self.log_scenario(
            "scenario_measurement_started",
            duration_sec=self.scenario_duration_sec,
            measurement_type="charging",
        )
        await self.send_status_notification("Preparing")
        if self.enable_authorize:
            await self.send_authorize()
        transaction_id = await self.send_start_transaction(meter_state["energy_wh"])
        await self.send_status_notification("Charging")

        stop_event = asyncio.Event()
        heartbeat_task = asyncio.create_task(self.periodic_heartbeat_loop(stop_event))
        meter_task = asyncio.create_task(self.periodic_meter_values_loop(stop_event, transaction_id, meter_state))

        try:
            await self.wait_for_scenario_end()
        finally:
            stop_event.set()
            await asyncio.gather(heartbeat_task, meter_task, return_exceptions=True)

        meter_state["energy_wh"] += 100
        await self.send_stop_transaction(transaction_id=transaction_id, meter_stop=meter_state["energy_wh"])
        await self.send_status_notification("Available")
        await self.log_scenario(
            "scenario_measurement_completed",
            duration_sec=self.scenario_duration_sec,
            measurement_type="charging",
        )


async def run_client() -> None:
    log_dir = os.getenv("LOG_DIR", "/logs")
    shared_dir = os.getenv("SHARED_DIR", "/shared")
    charge_point_id = os.getenv("CHARGE_POINT_ID", "CP_001")
    csms_url = os.getenv("CSMS_URL", "ws://csms:9000/CP_001")
    scenario_id = os.getenv("SCENARIO_ID", os.getenv("SCENARIO_MODE", "baseline"))
    scenario_type = os.getenv("SCENARIO_TYPE", os.getenv("SCENARIO_MODE", "baseline"))
    ocpp_logger = JsonlLogger(f"{log_dir}/evse_ocpp.jsonl")
    scenario_logger = JsonlLogger(f"{log_dir}/evse_scenario.jsonl")

    startup_epoch, startup_iso = current_timestamp()
    await scenario_logger.write(
        {
            "timestamp": startup_iso,
            "timestamp_iso": startup_iso,
            "timestamp_epoch": startup_epoch,
            "event": "evse_process_started",
            "scenario_id": scenario_id,
            "scenario_type": scenario_type,
            "charge_point_id": charge_point_id,
            "csms_url": csms_url,
            "scenario_mode": os.getenv("SCENARIO_MODE", "idle"),
            "scenario_duration_sec": int(os.getenv("SCENARIO_DURATION_SEC", "600")),
            "exclude_boot_from_scenario": env_flag("EXCLUDE_BOOT_FROM_SCENARIO", "1"),
        }
    )

    async with websockets.connect(
        csms_url,
        subprotocols=["ocpp1.6"],
        ping_interval=None,
        compression=None,
    ) as websocket:
        wrapped_connection = OcppLoggingConnection(
            websocket=websocket,
            logger=ocpp_logger,
            charge_point_id=charge_point_id,
            peer_role="evse",
            scenario_id=scenario_id,
            scenario_type=scenario_type,
        )
        charge_point = EVSEChargePoint(
            charge_point_id=charge_point_id,
            connection=wrapped_connection,
            ocpp_logger=ocpp_logger,
            scenario_logger=scenario_logger,
            shared_dir=shared_dir,
        )
        start_task = asyncio.create_task(charge_point.start())

        try:
            if env_flag("SETUP_BOOT_NOTIFICATION", "1"):
                await charge_point.send_boot_notification()
            else:
                await charge_point.log_scenario("boot_notification_skipped", reason="SETUP_BOOT_NOTIFICATION=0")

            await charge_point.send_heartbeat()
            charge_point.write_marker("evse_ready_for_capture")
            await charge_point.log_scenario("ready_for_capture")

            await charge_point.wait_for_scenario_start()

            if charge_point.scenario_mode == "idle":
                await charge_point.run_idle_scenario()
            elif charge_point.scenario_mode == "charging":
                await charge_point.run_charging_scenario()
            else:
                raise RuntimeError(f"Unsupported SCENARIO_MODE={charge_point.scenario_mode}")
        finally:
            await websocket.close()
            if not start_task.done():
                start_task.cancel()
            await asyncio.gather(start_task, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(run_client())
