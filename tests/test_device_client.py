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
from aidot.device_client import DeviceClient


class _ReadLoopSpun(BaseException):
    """Stops a receive loop that keeps reading a failed stream.

    A BaseException, so the loop's own ``except Exception`` cannot swallow it.
    The loop never yields to the event loop, so a timeout could never fire.
    """


def _stop_after_repeated_errors(limit: int = 20):
    """Return a logger.error stand-in that ends a loop logging without end."""
    calls = 0

    def error(*_args, **_kwargs) -> None:
        nonlocal calls
        calls += 1
        if calls > limit:
            raise _ReadLoopSpun(f"receive_data logged {calls} errors without returning")

    return error


def _frame(body: bytes) -> bytes:
    """Build one wire frame: magic, message type, body size, body."""
    return struct.pack(">HHI", 0x1EED, 1, len(body)) + body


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

    def _create_client_reading(self, reader: asyncio.StreamReader) -> DeviceClient:
        """Create a client whose receive loop reads the given stream."""
        device_client = DeviceClient(self._create_device("not-an-ip"), {}, None)
        device_client.reader = reader
        return device_client

    async def _run_receive_data(self, device_client: DeviceClient) -> AsyncMock:
        """Run the receive loop until it returns; return the patched reset."""
        reset = AsyncMock()
        with (
            patch.object(device_client, "reset", new=reset),
            patch(
                "aidot.device_client._LOGGER.error",
                side_effect=_stop_after_repeated_errors(),
            ),
        ):
            try:
                await device_client.receive_data()
            except _ReadLoopSpun as spun:
                self.fail(str(spun))
            # The reset is scheduled with call_soon, then runs as a task.
            for _ in range(3):
                await asyncio.sleep(0)
        return reset

    async def test_receive_data_resets_when_read_times_out(self) -> None:
        """A read timeout (ETIMEDOUT) ends the loop and reconnects."""
        reader = asyncio.StreamReader()
        reader.set_exception(TimeoutError(60, "Operation timed out"))
        device_client = self._create_client_reading(reader)

        reset = await self._run_receive_data(device_client)

        reset.assert_awaited_once()

    async def test_receive_data_resets_when_stream_holds_any_error(self) -> None:
        """Any error the stream holds ends the loop: every read raises it again."""
        reader = asyncio.StreamReader()
        reader.set_exception(RuntimeError("transport failed"))
        device_client = self._create_client_reading(reader)

        reset = await self._run_receive_data(device_client)

        reset.assert_awaited_once()

    async def test_receive_data_keeps_reading_after_a_frame_it_cannot_decrypt(
        self,
    ) -> None:
        """An undecryptable frame is skipped and the next frame is still read."""
        reader = asyncio.StreamReader()
        reader.feed_data(_frame(b"first") + _frame(b"second"))
        reader.feed_eof()
        device_client = self._create_client_reading(reader)

        with patch(
            "aidot.device_client.aes_decrypt_to_json",
            side_effect=ValueError("bad padding"),
        ) as decrypt:
            reset = await self._run_receive_data(device_client)

        self.assertEqual(decrypt.call_count, 2)
        reset.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
