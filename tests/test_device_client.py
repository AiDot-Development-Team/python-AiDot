"""Tests for the AiDot device client."""

import asyncio
import struct
import unittest
from unittest.mock import AsyncMock, patch

from aidot.const import (
    CONF_AES_KEY,
    CONF_ID,
    CONF_MODEL_ID,
    CONF_NAME,
    CONF_PASSWORD,
    CONF_PROPERTIES,
)
from aidot.device_client import DeviceClient, build_color_config


class DeviceClientTest(unittest.TestCase):
    """Test device client helpers."""

    def test_get_valid_ip(self) -> None:
        """Validate IP address strings."""
        self.assertEqual(DeviceClient._get_valid_ip("192.168.1.10"), "192.168.1.10")
        self.assertEqual(DeviceClient._get_valid_ip("2001:db8::1"), "2001:db8::1")
        self.assertIsNone(DeviceClient._get_valid_ip(""))
        self.assertIsNone(DeviceClient._get_valid_ip(None))
        self.assertIsNone(DeviceClient._get_valid_ip("999.168.1.10"))
        self.assertIsNone(DeviceClient._get_valid_ip("not-an-ip"))

    def test_build_color_config(self) -> None:
        """colorConfig arguments: a head, then one byte per pixel index."""
        self.assertEqual(build_color_config([0, 2, 4], rgb=(255, 0, 0)), "ff00000000000204")
        self.assertEqual(build_color_config([7], cct=2700), "0000000a8c07")
        self.assertEqual(build_color_config([1, 255], on=False), "000000000001ff")
        # A lone 255 would read as "all pixels", so it is repeated.
        self.assertEqual(build_color_config([255], rgb=(0, 0, 255)), "0000ff0000ffff")
        with self.assertRaises(ValueError):
            build_color_config([256], rgb=(1, 2, 3))
        with self.assertRaises(ValueError):
            build_color_config([0])


class AsyncDeviceClientTest(unittest.IsolatedAsyncioTestCase):
    """Test async device client behavior."""

    def _create_device(self, ip_address: str) -> dict:
        """Create a test device."""
        return {
            CONF_ID: "device-id",
            CONF_NAME: "Test Light",
            CONF_MODEL_ID: "aidot.light.rgbw",
            CONF_AES_KEY: ["mock_aes_key"],
            CONF_PASSWORD: "password",
            CONF_PROPERTIES: {"ipAddress": ip_address},
        }

    async def test_init_with_valid_ip_schedules_login(self) -> None:
        """A valid IP from cloud properties triggers an initial login attempt."""
        with patch.object(DeviceClient, "async_login", new=AsyncMock()) as mock_login:
            device_client = DeviceClient(self._create_device("192.168.1.10"), {}, None)
            await asyncio.sleep(0)

        self.assertEqual(device_client._ip_address, "192.168.1.10")
        mock_login.assert_awaited_once()

    async def test_init_with_invalid_ip_does_not_schedule_login(self) -> None:
        """An invalid IP from cloud properties is ignored."""
        with patch.object(DeviceClient, "async_login", new=AsyncMock()) as mock_login:
            device_client = DeviceClient(self._create_device("not-an-ip"), {}, None)
            await asyncio.sleep(0)

        self.assertIsNone(device_client._ip_address)
        mock_login.assert_not_awaited()

    async def test_reply_resolves_the_waiting_action(self) -> None:
        """A reply with a known seq is handed to the caller waiting for it."""
        with patch.object(DeviceClient, "async_login", new=AsyncMock()):
            device_client = DeviceClient(self._create_device("192.168.1.10"), {}, None)
        future = asyncio.get_running_loop().create_future()
        device_client._pending_replies["ha9300007"] = future
        device_client._handle_reply({"seq": "ha9300007", "method": "devActionResp", "ack": {"code": 200}})
        self.assertEqual((await future)["ack"]["code"], 200)
        device_client._handle_reply({"seq": "unknown"})  # ignored
        device_client._handle_reply(None)  # ignored

    async def test_undecryptable_reply_reconnects(self) -> None:
        """A body that can't be decrypted resets the connection instead of reading on out of step."""
        with patch.object(DeviceClient, "async_login", new=AsyncMock()):
            device_client = DeviceClient(self._create_device("192.168.1.10"), {}, None)
        reader = AsyncMock()
        reader.readexactly.side_effect = [struct.pack(">HHI", 0x1EED, 1, 4), b"junk"]
        device_client.reader = reader
        with patch("aidot.device_client.aes_decrypt_to_json", side_effect=ValueError("Invalid padding bytes.")),                 patch.object(DeviceClient, "reset", new=AsyncMock()) as mock_reset:
            await device_client.receive_data()
            await asyncio.sleep(0)
            await asyncio.sleep(0)
        mock_reset.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
