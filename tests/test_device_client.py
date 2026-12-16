"""Tests for the AiDot device client."""

import asyncio
import unittest
import unittest.mock
from unittest.mock import AsyncMock, patch

from aidot.const import (
    CONF_AES_KEY,
    CONF_ID,
    CONF_MODEL_ID,
    CONF_NAME,
    CONF_PASSWORD,
    CONF_PROPERTIES,
)
from aidot.device_client import DeviceClient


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

    async def test_send_action_keeps_the_password_out_of_the_log(self) -> None:
        """The action carries the device password, so its log line must not."""
        device = self._create_device("not-an-ip")
        device[CONF_PASSWORD] = "secret-device-password"
        device_client = DeviceClient(device, {CONF_ID: "user-id"}, None)
        device_client.writer = unittest.mock.MagicMock(drain=AsyncMock())
        device_client.seq_num = 0  # set by a login, which this test skips
        device_client.ascNumber = 1

        with self.assertLogs("aidot.device_client", level="DEBUG") as logs:
            await device_client.send_action({"OnOff": 0}, "setDevAttrReq")

        self.assertTrue(logs.records)
        self.assertTrue(all(record.levelname == "DEBUG" for record in logs.records))
        self.assertNotIn("secret-device-password", "\n".join(logs.output))
        device_client.writer.write.assert_called_once()


if __name__ == "__main__":
    unittest.main()
