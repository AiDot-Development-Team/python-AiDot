"""The aidot integration."""

import ctypes
import socket
import struct
import time
import json
import asyncio
import logging
from ipaddress import ip_address
from typing import TYPE_CHECKING, Any

from .aes_utils import aes_encrypt, aes_decrypt_to_json
from .models.device_client_model import (
    PingRequest,
    LoginRequest,
    LoginPayload,
    DeviceResponse,
    DeviceAttr,
    DeviceActionRequest,
)
from .const import (
    CONF_AES_KEY,
    CONF_CCT,
    CONF_EFFECTS,
    CONF_HARDWARE_VERSION,
    CONF_ID,
    CONF_IDENTITY,
    CONF_MAC,
    CONF_MAXVALUE,
    CONF_MINVALUE,
    CONF_MODEL_ID,
    CONF_NAME,
    CONF_ON_OFF,
    CONF_DIMMING,
    CONF_PASSWORD,
    CONF_PRESETS,
    CONF_PRODUCT,
    CONF_PROPERTIES,
    CONF_RGBW,
    CONF_SERVICE_MODULES,
    CONF_GET_DEV_ATTR_REQ,
    CONF_SET_DEV_ATTR_REQ,
    Identity,
    CONF_EFFECT_MODE,
)

_LOGGER = logging.getLogger(__name__)

if TYPE_CHECKING:
    from .client import AidotClient


class DeviceStatusData:
    online: bool = False
    on: bool = False
    rgdb: int = 0xFF000000
    rgbw: tuple[int, int, int, int] = (255, 0, 0, 0)
    cct: int = 2700
    dimming: int = 100
    effect: str = ""

    def update(self, attr: DeviceAttr) -> None:
        """Update status from DeviceAttr model."""
        if attr is None:
            return
        if attr.OnOff is not None:
            self.on = attr.OnOff
        if attr.Dimming is not None:
            self.dimming = int(attr.Dimming * 255 / 100)
        if attr.RGBW is not None:
            self.effect = ""
            rgbw_value = attr.RGBW
            # If RGBW is 0, set default red color (255, 0, 0, 0)
            if rgbw_value == 0:
                self.rgdb = 0xFF000000  # Red in int: 4278190080
            else:
                self.rgdb = rgbw_value

            rgbw = ctypes.c_uint32(self.rgdb).value
            r = (rgbw >> 24) & 0xFF
            g = (rgbw >> 16) & 0xFF
            b = (rgbw >> 8) & 0xFF
            w = rgbw & 0xFF
            self.rgbw = (r, g, b, w)
        if attr.CCT is not None:
            self.effect = ""
            self.cct = attr.CCT


class DeviceInformation:
    enable_rgbw: bool = False
    enable_dimming: bool = True
    enable_cct: bool = False
    cct_min: int
    cct_max: int
    dev_id: str
    mac: str
    model_id: str
    name: str
    hw_version: str
    presets: dict[str, Any]
    preset_names: list[str]

    def __init__(self, device: dict[str, Any]) -> None:
        self.dev_id = device.get(CONF_ID)
        self.mac = device.get(CONF_MAC) if device.get(CONF_MAC) is not None else ""
        self.model_id = device.get(CONF_MODEL_ID)
        self.name = device.get(CONF_NAME)
        self.hw_version = device.get(CONF_HARDWARE_VERSION)
        self.presets = device.get(CONF_EFFECTS, device.get(CONF_PRESETS, {}))
        self.preset_names = list(self.presets)
        if CONF_PRODUCT in device and CONF_SERVICE_MODULES in device[CONF_PRODUCT]:
            for service in device[CONF_PRODUCT][CONF_SERVICE_MODULES]:
                if service[CONF_IDENTITY] == Identity.RGBW:
                    self.enable_rgbw = True
                    self.enable_cct = True
                elif service[CONF_IDENTITY] == Identity.CCT:
                    self.cct_min = int(service[CONF_PROPERTIES][0][CONF_MINVALUE])
                    self.cct_max = int(service[CONF_PROPERTIES][0][CONF_MAXVALUE])
                    self.enable_cct = True


class DeviceClient(object):
    status: DeviceStatusData
    info: DeviceInformation
    _login_uuid = 0
    _connect_and_login: bool = False
    _connecting: bool = False
    _simpleVersion: str = ""
    _ip_address: str = None
    device_id: str
    _is_close: bool = False
    on_status_update: Any = None
    _receive_task: Any = None
    _login_task: Any = None
    _reconnect_handle: Any = None
    _ping_timer: Any = None
    writer: Any = None
    reader: Any = None
    # syncProperties = [CONF_ON_OFF, CONF_DIMMING, CONF_RGBW, CONF_CCT, CONF_EFFECT_MODE]
    syncProperties: Any = None
    heart_time = 30
    ping_data = PingRequest().to_dict()
    _TAG: str = "DeviceClient"

    @property
    def connect_and_login(self) -> bool:
        return self._connect_and_login

    @property
    def connecting(self) -> bool:
        return self._connecting

    def __init__(
        self,
        device: dict[str, Any],
        user_info: dict[str, Any],
        client: "AidotClient",
    ) -> None:
        self.ping_count = 0
        self._pending_replies: dict[str, asyncio.Future] = {}
        self.status = DeviceStatusData()
        self.info = DeviceInformation(device)
        self.client = client
        self.user_id = user_info.get(CONF_ID)

        if CONF_AES_KEY in device:
            key_string = device[CONF_AES_KEY][0]
            if key_string is not None:
                self.aes_key = bytearray(16)
                key_bytes = key_string.encode()
                self.aes_key[: len(key_bytes)] = key_bytes

        self.password = device.get(CONF_PASSWORD)
        self.device_id = device.get(CONF_ID)
        self._simpleVersion = device.get("simpleVersion")
        self._TAG = f"{self.device_id}"
        self.syncProperties = []
        if self.info.model_id == "lk.WIFI-RGBWLight-D0006":  # 一代灯
            self.syncProperties = [CONF_ON_OFF, CONF_DIMMING, CONF_RGBW, CONF_CCT]
            self.ping_data = None
            self.heart_time = 10
        else:
            properties = device.get(CONF_PROPERTIES)
            if properties is not None:
                ip_address = self._get_valid_ip(properties.get("ipAddress"))
                self.update_ip_address(ip_address)

        # _LOGGER.warning(f"{self._TAG}:{device}")

    @staticmethod
    def _get_valid_ip(ip: str | None) -> str | None:
        """Return a valid IP address string."""
        if not ip:
            return None
        try:
            return str(ip_address(ip))
        except ValueError:
            return None

    async def connect(self, ip_address) -> None:
        _LOGGER.warning(f"{self._TAG}:connect device: {ip_address}")
        self.reader = self.writer = None
        self._connecting = True
        try:
            self.reader, self.writer = await asyncio.open_connection(ip_address, 10000)
            sock: socket.socket = self.writer.get_extra_info("socket")
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.seq_num = 1
            await self.login()
            self._connect_and_login = self.status.online
        except Exception as e:
            self._connect_and_login = False
            _LOGGER.warning(f"{self._TAG}:connect device error: {e}")
        finally:
            self._connecting = False

    def update_ip_address(self, ip: str) -> None:
        if ip is None:
            return
        self._ip_address = ip
        if self._connecting is not True and self._connect_and_login is not True:
            self._login_task = asyncio.create_task(self.async_login())

    async def async_login(self) -> None:
        if self._ip_address is None:
            return
        if self._connecting is not True and self._connect_and_login is not True:
            await self.connect(self._ip_address)

    def get_send_packet(self, message, msgtype):
        magic = struct.pack(">H", 0x1EED)
        _msgtype = struct.pack(">h", msgtype)

        if self.aes_key is not None:
            send_data = aes_encrypt(message, self.aes_key)
        else:
            send_data = message

        bodysize = struct.pack(">i", len(send_data))
        packet = magic + _msgtype + bodysize + send_data

        return packet

    def _notify_status_update(self) -> None:
        if self.on_status_update:
            self.on_status_update(self.status)

    async def login(self) -> None:
        login_seq = str(int(time.time() * 1000) + self._login_uuid)[-9:]
        self._login_uuid += 1

        login_request = LoginRequest(
            seq=login_seq,
            srcAddr=self.user_id,
            deviceId=self.device_id,
            payload=LoginPayload(
                userId=self.user_id,
                password=self.password,
            ),
        )
        message = login_request.to_dict()
        try:
            self.writer.write(self.get_send_packet(json.dumps(message).encode(), 1))
            await self.writer.drain()
            header = await self.reader.readexactly(8)
            magic, msgtype, bodysize = struct.unpack(">HHI", header)
            body = await self.reader.readexactly(bodysize)
            json_data = aes_decrypt_to_json(body, self.aes_key)
            _LOGGER.warning(f"{self._TAG}:login result: {json_data}")

            response = DeviceResponse.from_json(json_data)
            if response.ack.code != 200:
                # 登录失败
                _LOGGER.error(f"{self._TAG}:login error, code: {response.ack.code}")
                await self.reset()
                return

            self.ascNumber = response.payload.ascNumber + 1
            self.status.online = True
            self._notify_status_update()
            self._receive_task = asyncio.create_task(
                self.receive_data(), name=f"aidot_receive_{self.device_id}"
            )
            if self._ping_timer:
                self._ping_timer.cancel()
            if self._reconnect_handle:
                self._reconnect_handle.cancel()
                self._reconnect_handle = None
            self._schedule_ping()
            _LOGGER.warning(f"{self._TAG}:connect success: {self._ip_address}")
            await self.send_action(self.syncProperties, CONF_GET_DEV_ATTR_REQ)
        except (BrokenPipeError, ConnectionResetError, Exception) as e:
            _LOGGER.error(f"{self.device_id} login read status error {e}")

    # TCP容易拼包，需要谨慎处理
    async def receive_data(self) -> None:
        while True:
            try:
                header = await self.reader.readexactly(8)
                magic, msgtype, bodysize = struct.unpack(">HHI", header)
                self.ping_count = 0  # 有读到数据就把ping清零
                body = await self.reader.readexactly(bodysize)
                json_data = aes_decrypt_to_json(body, self.aes_key)
                _LOGGER.warning(f"{self._TAG}:reveive_data : {json_data}")
            except asyncio.CancelledError:
                _LOGGER.debug(f"{self._TAG}:Receive task cancelled")
                raise
            except (
                BrokenPipeError,
                ConnectionResetError,
                asyncio.IncompleteReadError,
            ) as e:
                _LOGGER.error(f"{self._TAG}:read status error {e}")
                asyncio.get_running_loop().call_soon(
                    lambda: asyncio.create_task(self.reset())
                )
                return
            except Exception as e:
                # A body that can't be decrypted means the stream can no longer be trusted (seen as "Invalid
                # padding bytes": after it, no further reply was ever read). Reconnect, as for read errors.
                _LOGGER.error(f"{self._TAG}:recv error: {e}; reconnecting")
                asyncio.get_running_loop().call_soon(
                    lambda: asyncio.create_task(self.reset())
                )
                return

            self._handle_reply(json_data)
            response = DeviceResponse.from_json(json_data)
            if response.service == "test":
                continue

            if response.payload:
                if response.payload.ascNumber:
                    self.ascNumber = response.payload.ascNumber
                if response.payload.attr:
                    self.status.update(response.payload.attr)
                    effect_name = self._get_effect_name_by_unique_id(
                        response.payload.attr.effectUniqueID
                    )
                    if effect_name is not None:
                        self.status.effect = effect_name
                    self._notify_status_update()

    def _handle_reply(self, json_data: Any) -> None:
        """Hand a reply to the caller waiting for its seq (see async_send_device_action)."""
        if not isinstance(json_data, dict) or json_data.get("seq") is None:
            return
        future = self._pending_replies.pop(str(json_data["seq"]), None)
        if future is not None and not future.done():
            future.set_result(json_data)

    def _get_effect_name_by_unique_id(self, effect_unique_id: str | None) -> str | None:
        """Get effect display name by primitive effect id."""
        if not effect_unique_id:
            return None

        for effect_name, effect in self.info.presets.items():
            if (
                effect.primitiveEffectId == effect_unique_id
                or effect.favoriteId == effect_unique_id
            ):
                return effect_name
        return None

    def _schedule_ping(self):
        loop = asyncio.get_running_loop()
        loop.create_task(self.send_ping_action())
        self._ping_timer = loop.call_later(self.heart_time, self._schedule_ping)

    async def send_dev_attr(self, dev_attr) -> None:
        if not self._connect_and_login:
            raise ConnectionError("Device offline")
        if not self.status.on and CONF_ON_OFF not in dev_attr:
            self.status.on = True
            dev_attr[CONF_ON_OFF] = 1
        await self.send_action(dev_attr, CONF_SET_DEV_ATTR_REQ)

    async def async_turn_off(self) -> None:
        await self.send_dev_attr({CONF_ON_OFF: 0})

    async def async_turn_on(self) -> None:
        await self.send_dev_attr({CONF_ON_OFF: 1})

    async def async_set_brightness(self, brightness: int) -> None:
        final_dimming = int(brightness * 100 / 255)
        await self.send_dev_attr({CONF_DIMMING: final_dimming})

    async def async_set_rgbw(self, rgbw: tuple[int, int, int, int]) -> None:
        final_rgbw = (rgbw[0] << 24) | (rgbw[1] << 16) | (rgbw[2] << 8) | rgbw[3]
        await self.send_dev_attr({CONF_RGBW: ctypes.c_int32(final_rgbw).value})

    async def async_set_effect(self, effect: str) -> None:
        effect_item = self.info.presets.get(effect)
        if effect_item is None:
            raise ValueError(f"Unknown effect: {effect}")
        if effect_item.primitiveEffectId is None:
            raise ValueError(f"Effect has no primitiveEffectId: {effect}")

        await self.client.async_execute_diff_command(
            device_id=self.device_id, primitive=effect_item
        )

    async def async_set_cct(self, cct: int) -> None:
        await self.send_dev_attr({CONF_CCT: cct})

    async def send_action(self, attr, method) -> None:
        self.seq_num += 1
        action_request = DeviceActionRequest.from_params(
            method=method,
            user_id=self.user_id,
            device_id=self.device_id,
            password=self.password,
            ascNumber=self.ascNumber,
            attr=attr,
            seq="ha93" + str(self.seq_num).zfill(5),
            simpleVersion=self._simpleVersion,
        )

        action = action_request.to_dict()
        _LOGGER.warning(f"{self.device_id} send_action {action}")
        try:
            self.writer.write(self.get_send_packet(json.dumps(action).encode(), 1))
            await self.writer.drain()
        except (BrokenPipeError, ConnectionResetError) as e:
            _LOGGER.error(f"{self._TAG}:send action error {e}")
            await self.reset()
        except Exception as e:
            _LOGGER.error(f"{self._TAG}:send action error {e}")

    async def async_send_device_action(
        self, action: str, args: Any, timeout: float = 2.0
    ) -> dict[str, Any]:
        """Send a device action (devActionReq) and return the light's reply (devActionResp).

        The reply's ack code is 200 when the light accepted the action and -1 when it refused it.
        Raises ConnectionError when the device isn't connected, and asyncio.TimeoutError when no
        reply arrives within `timeout` seconds. The request carries the device password, so it is
        not logged.
        """
        if not self._connect_and_login or self.writer is None:
            raise ConnectionError("Device offline")
        self.seq_num += 1
        seq = "ha93" + str(self.seq_num).zfill(5)
        request = DeviceActionRequest.from_params(
            method="devActionReq",
            user_id=self.user_id,
            device_id=self.device_id,
            password=self.password,
            ascNumber=self.ascNumber,
            attr={},
            seq=seq,
            simpleVersion=self._simpleVersion,
        ).to_dict()
        payload = request["payload"]
        payload.pop("attr", None)
        payload["action"] = action
        payload["in"] = args
        future = asyncio.get_running_loop().create_future()
        self._pending_replies[seq] = future
        try:
            self.writer.write(self.get_send_packet(json.dumps(request).encode(), 1))
            await self.writer.drain()
            return await asyncio.wait_for(future, timeout)
        finally:
            self._pending_replies.pop(seq, None)

    async def async_color_config(
        self,
        indexes: list[int],
        rgb: tuple[int, int, int] | None = None,
        cct: int | None = None,
        on: bool = True,
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        """Paint pixels (bulbs) of an RGBIC light, as the AiDot app's paint screen does.

        Sends the `colorConfig` action. Pixel indexes run from 0 to the device's
        `stripAdjustCount` minus 1. Returns the light's reply (see async_send_device_action).
        """
        return await self.async_send_device_action(
            "colorConfig", build_color_config(indexes, rgb=rgb, cct=cct, on=on), timeout
        )

    async def send_ping_action(self) -> int:
        if self._is_close:
            return -1
        try:
            if self.ping_count >= 3:
                _LOGGER.error(
                    f"{self._TAG}:Device unresponsive within 90 seconds, disconnecting."
                )
                await self.reset()
                return -1
            if self._connect_and_login is False:
                return -1

            self.ping_count += 1
            if self.ping_data is not None:
                _LOGGER.warning(f"{self.device_id} send_ping {self.ping_data}")
                self.writer.write(
                    self.get_send_packet(json.dumps(self.ping_data).encode(), 2)
                )
                await self.writer.drain()
            else:
                _LOGGER.warning(f"{self.device_id} send_ping {self.syncProperties}")
                await self.send_action(self.syncProperties, CONF_GET_DEV_ATTR_REQ)
            return 1
        except Exception as e:
            _LOGGER.error(f"{self.device_id} ping error {e}")
            await self.reset()
            return -1

    async def reset(self) -> None:
        if self._ping_timer:
            self._ping_timer.cancel()
        if self._reconnect_handle:
            self._reconnect_handle.cancel()
            self._reconnect_handle = None

        if self._receive_task and not self._receive_task.done():
            self._receive_task.cancel()
            try:
                await self._receive_task
            except asyncio.CancelledError as e:
                _LOGGER.error(f"{self.device_id} writer close error {e}")
                pass
        try:
            if self.writer:
                self.writer.close()
                await self.writer.wait_closed()
        except Exception as e:
            _LOGGER.error(f"{self.device_id} writer/reader close error {e}")
        self.writer = self.reader = None

        self._connect_and_login = False
        self.status.online = False
        self.ping_count = 0
        self._notify_status_update()
        # 自动重连（如果没有主动关闭）
        if not self._is_close and self._ip_address:
            self._schedule_reconnect()

    async def close(self) -> None:
        self._is_close = True
        await self.reset()
        _LOGGER.info(f"{self.device_id} connect close by user")

    def _schedule_reconnect(self) -> None:
        """延迟重连"""
        _LOGGER.info(f"{self.device_id} _schedule_reconnect")
        loop = asyncio.get_running_loop()
        self._reconnect_handle = loop.call_later(60, self._schedule_reconnect)
        self._login_task = asyncio.create_task(self.async_login())


def build_color_config(
    indexes: list[int],
    rgb: tuple[int, int, int] | None = None,
    cct: int | None = None,
    on: bool = True,
) -> str:
    """The `colorConfig` argument: a hex string, one head and then one byte per pixel index.

    Head: RRGGBB + "0000" for a color, "000000" + the Kelvin value (4 hex digits) for white,
    or "0000000000" for off. A lone "ff" in place of the indexes means "all pixels" to the app,
    but some lights (Linkind HT4) acknowledge it and ignore it, so a lone 255 is repeated.
    """
    if not on:
        head = "0000000000"
    elif cct is not None:
        head = "000000" + f"{int(cct):04x}"
    elif rgb is not None:
        head = "".join(f"{max(0, min(255, int(c))):02x}" for c in rgb) + "0000"
    else:
        raise ValueError("give rgb, cct or on=False")
    indexes = list(indexes)
    if not indexes or any(not 0 <= i <= 255 for i in indexes):
        raise ValueError("indexes must be 1 or more values from 0 to 255")
    if indexes == [255]:
        indexes = [255, 255]
    return head + "".join(f"{i:02x}" for i in indexes)
