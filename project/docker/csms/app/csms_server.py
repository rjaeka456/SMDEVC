import asyncio
import json
import os
import time
from datetime import datetime, timezone
from itertools import count
from pathlib import Path
from typing import Any, Optional

import websockets
from ocpp.routing import on
from ocpp.v16 import ChargePoint as ChargePointBase
from ocpp.v16 import call_result


def current_timestamp() -> tuple[float, str]:
    epoch = time.time()
    iso = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return epoch, iso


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


TRANSACTION_IDS = count(1000)


class CentralSystemChargePoint(ChargePointBase):
    def __init__(self, charge_point_id: str, connection: OcppLoggingConnection, heartbeat_interval: int) -> None:
        super().__init__(charge_point_id, connection)
        self.heartbeat_interval = heartbeat_interval

    @on("BootNotification")
    def on_boot_notification(self, charge_point_vendor: str, charge_point_model: str, **kwargs: Any) -> call_result.BootNotification:
        _, timestamp_iso = current_timestamp()
        return call_result.BootNotification(
            current_time=timestamp_iso,
            interval=self.heartbeat_interval,
            status="Accepted",
        )

    @on("Heartbeat")
    def on_heartbeat(self, **kwargs: Any) -> call_result.Heartbeat:
        _, timestamp_iso = current_timestamp()
        return call_result.Heartbeat(current_time=timestamp_iso)

    @on("StatusNotification")
    def on_status_notification(self, connector_id: int, error_code: str, status: str, **kwargs: Any) -> call_result.StatusNotification:
        return call_result.StatusNotification()

    @on("Authorize")
    def on_authorize(self, id_tag: str, **kwargs: Any) -> call_result.Authorize:
        return call_result.Authorize(id_tag_info={"status": "Accepted"})

    @on("StartTransaction")
    def on_start_transaction(
        self,
        connector_id: int,
        id_tag: str,
        meter_start: int,
        timestamp: str,
        **kwargs: Any,
    ) -> call_result.StartTransaction:
        return call_result.StartTransaction(
            transaction_id=next(TRANSACTION_IDS),
            id_tag_info={"status": "Accepted"},
        )

    @on("MeterValues")
    def on_meter_values(
        self,
        connector_id: int,
        meter_value: list[dict[str, Any]],
        transaction_id: Optional[int] = None,
        **kwargs: Any,
    ) -> call_result.MeterValues:
        return call_result.MeterValues()

    @on("StopTransaction")
    def on_stop_transaction(
        self,
        meter_stop: int,
        timestamp: str,
        transaction_id: int,
        **kwargs: Any,
    ) -> call_result.StopTransaction:
        return call_result.StopTransaction()


def get_request_path(connection: Any) -> str:
    request = getattr(connection, "request", None)
    if request is not None and getattr(request, "path", None):
        return str(request.path)
    return str(getattr(connection, "path", "/unknown"))


async def on_connect(connection: Any) -> None:
    if getattr(connection, "subprotocol", None) != "ocpp1.6":
        await connection.close(code=1002, reason="Unsupported subprotocol")
        return

    charge_point_id = get_request_path(connection).strip("/") or "unknown"
    logger = JsonlLogger(f"{os.getenv('LOG_DIR', '/logs')}/csms_ocpp.jsonl")
    wrapped_connection = OcppLoggingConnection(
        websocket=connection,
        logger=logger,
        charge_point_id=charge_point_id,
        peer_role="csms",
        scenario_id=os.getenv("SCENARIO_ID", "baseline"),
        scenario_type=os.getenv("SCENARIO_TYPE", "baseline"),
    )
    charge_point = CentralSystemChargePoint(
        charge_point_id=charge_point_id,
        connection=wrapped_connection,
        heartbeat_interval=int(os.getenv("HEARTBEAT_INTERVAL_SEC", "30")),
    )
    await charge_point.start()


async def main() -> None:
    startup_epoch, startup_iso = current_timestamp()
    logger = JsonlLogger(f"{os.getenv('LOG_DIR', '/logs')}/csms_ocpp.jsonl")
    await logger.write(
        {
            "timestamp": startup_iso,
            "timestamp_iso": startup_iso,
            "timestamp_epoch": startup_epoch,
            "scenario_id": os.getenv("SCENARIO_ID", "baseline"),
            "scenario_type": os.getenv("SCENARIO_TYPE", "baseline"),
            "direction": "internal",
            "peer_role": "csms",
            "charge_point_id": None,
            "frame_type": "EVENT",
            "action": "csms_server_started",
            "unique_id": None,
            "payload": {"listen_host": "0.0.0.0", "listen_port": 9000},
            "error_code": None,
            "error_description": None,
            "raw": "csms_server_started",
        }
    )
    server = await websockets.serve(
        on_connect,
        host="0.0.0.0",
        port=9000,
        subprotocols=["ocpp1.6"],
        ping_interval=None,
        compression=None,
    )
    print(f"{startup_iso} CSMS listening on 0.0.0.0:9000")
    await server.wait_closed()


if __name__ == "__main__":
    asyncio.run(main())
