"""Tests for the AiDot device client."""

import asyncio
import json
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from aidot.const import (
    CONF_AES_KEY,
    CONF_EFFECTS,
    CONF_ID,
    CONF_MODEL_ID,
    CONF_NAME,
    CONF_PASSWORD,
    CONF_PROPERTIES,
)
from aidot.device_client import DeviceClient, DeviceStatusData
from aidot.models.device_client_model import DeviceAttr
from aidot.models.device_model import FavoriteEffectPrimitive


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


class DeviceStatusDataTest(unittest.TestCase):
    """Test how reported attributes update the status."""

    def test_color_report_kind(self) -> None:
        """The status keeps whether the light last reported white or color."""
        status = DeviceStatusData()
        self.assertFalse(status.is_cct)

        status.update(DeviceAttr(OnOff=1, Dimming=100, CCT=3000))
        self.assertTrue(status.is_cct)
        self.assertEqual(status.cct, 3000)

        status.update(DeviceAttr(Dimming=50))
        self.assertTrue(status.is_cct)

        status.update(DeviceAttr(RGBW=0x00FF3900))
        self.assertFalse(status.is_cct)
        self.assertEqual(status.rgbw, (0, 255, 57, 0))

    def test_report_with_both_values_keeps_kind(self) -> None:
        """A report with both values doesn't say which one is active."""
        for attr, is_cct in ((DeviceAttr(CCT=3000), True), (DeviceAttr(RGBW=255), False)):
            with self.subTest(is_cct=is_cct):
                status = DeviceStatusData()
                status.update(attr)
                status.update(DeviceAttr(RGBW=0x00FF3900, CCT=4000))
                self.assertEqual(status.is_cct, is_cct)
                self.assertEqual(status.cct, 4000)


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

    def _create_legacy_client(self, params: dict, primary_key: str | None = "pk_1"):
        """Create a device client holding one legacy effect."""
        device = self._create_device("not-an-ip")
        device[CONF_EFFECTS] = {
            "Twinkle": FavoriteEffectPrimitive(
                name="Twinkle", legacyId=175, primaryKey=primary_key
            )
        }
        client = AsyncMock()
        client.async_get_legacy_effect_params.return_value = params
        device_client = DeviceClient(device, {}, client)
        device_client.send_dev_attr = AsyncMock()
        device_client.send_dev_action = AsyncMock()
        return device_client

    async def test_legacy_hex_effect_is_sent_as_attr(self) -> None:
        """A hex value is sent through setDevAttrReq with presetType 2."""
        device_client = self._create_legacy_client(
            {"id": 175, "value": "00ff", "params": []}
        )

        await device_client.async_set_effect("Twinkle")

        device_client.send_dev_attr.assert_awaited_once_with(
            {
                "presetType": 2,
                "presetValue": "00ff",
                "EffectMode": 175,
                "primaryKey": "pk_1",
            }
        )
        device_client.send_dev_action.assert_not_awaited()

    async def test_legacy_json_effect_is_sent_as_preset_effect_action(self) -> None:
        """JSON params are sent through devActionReq presetEffect."""
        step = {"effectModeId": 30, "loop": -2, "params": [{"Dimming": 100}]}
        device_client = self._create_legacy_client({"id": 30, "params": [step]})
        device_client.status.on = True

        await device_client.async_set_effect("Twinkle")

        device_client.send_dev_action.assert_awaited_once_with(
            "presetEffect", {"0": {**step, "primaryKey": "pk_1"}}
        )
        device_client.send_dev_attr.assert_not_awaited()

    async def test_legacy_json_effect_turns_light_on_first(self) -> None:
        """A light that is off is switched on before the preset action."""
        step = {"effectModeId": 30, "params": [{"Dimming": 100}]}
        device_client = self._create_legacy_client({"id": 30, "params": [step]})
        device_client.status.on = False

        await device_client.async_set_effect("Twinkle")

        device_client.send_dev_attr.assert_awaited_once_with({"OnOff": 1})
        device_client.send_dev_action.assert_awaited_once()

    async def test_legacy_effect_without_steps_sends_effect_id(self) -> None:
        """Params without steps only send the built-in effect id."""
        device_client = self._create_legacy_client(
            {"id": 175, "params": [{"effectModeId": 175}]}, primary_key=None
        )

        await device_client.async_set_effect("Twinkle")

        device_client.send_dev_attr.assert_awaited_once_with({"EffectMode": 175})

    async def test_legacy_effect_without_params_raises(self) -> None:
        """A legacy effect with neither value nor params cannot be executed."""
        device_client = self._create_legacy_client({"id": 175, "params": []})

        with self.assertRaisesRegex(ValueError, "no params"):
            await device_client.async_set_effect("Twinkle")

    def test_legacy_effect_mode_updates_current_effect(self) -> None:
        """EffectMode is mapped to the display name through legacyId."""
        device_client = self._create_legacy_client({})
        attr = DeviceAttr(CCT=1800, EffectMode=175)

        device_client.status.update(attr)
        device_client._update_effect_status(attr)

        self.assertEqual(device_client.status.cct, 1800)
        self.assertEqual(device_client.status.effect, "Twinkle")

    def test_legacy_effect_mode_accepts_string_id(self) -> None:
        """EffectMode string and numeric legacyId values are matched."""
        device_client = self._create_legacy_client({})

        device_client._update_effect_status(DeviceAttr(EffectMode="175"))

        self.assertEqual(device_client.status.effect, "Twinkle")

    def test_legacy_effect_mode_zero_is_valid(self) -> None:
        """Legacy id zero is mapped instead of being treated as missing."""
        device_client = self._create_legacy_client({})
        device_client.info.presets["Sunset"] = FavoriteEffectPrimitive(
            name="Sunset", legacyId=0
        )

        device_client._update_effect_status(DeviceAttr(EffectMode=0))

        self.assertEqual(device_client.status.effect, "Sunset")

    def test_primitive_effect_status_takes_priority(self) -> None:
        """A non-empty effectUniqueID takes priority over EffectMode."""
        device_client = self._create_legacy_client({})
        device_client.info.presets["New effect"] = FavoriteEffectPrimitive(
            name="New effect", primitiveEffectId="p_1"
        )

        device_client._update_effect_status(
            DeviceAttr(effectUniqueID="p_1", EffectMode=175)
        )

        self.assertEqual(device_client.status.effect, "New effect")

    def test_empty_primitive_effect_status_clears_current_effect(self) -> None:
        """An explicit empty effectUniqueID without EffectMode clears the effect."""
        device_client = self._create_legacy_client({})
        device_client.status.effect = "Twinkle"

        device_client._update_effect_status(DeviceAttr(effectUniqueID=""))

        self.assertEqual(device_client.status.effect, "")

    def test_unknown_legacy_effect_mode_clears_current_effect(self) -> None:
        """An unknown EffectMode does not leave a stale effect name."""
        device_client = self._create_legacy_client({})
        device_client.status.effect = "Twinkle"

        device_client._update_effect_status(DeviceAttr(EffectMode=999))

        self.assertEqual(device_client.status.effect, "")

    async def test_send_dev_action_builds_dev_action_req(self) -> None:
        """devActionReq carries action and in, without attr."""
        device = self._create_device("not-an-ip")
        device_client = DeviceClient(device, {}, None)
        device_client._connect_and_login = True
        device_client.user_id = "user"
        device_client.seq_num = 0
        device_client.password = "pwd"
        device_client.ascNumber = 1
        device_client.writer = MagicMock()
        device_client.writer.drain = AsyncMock()
        sent: list[bytes] = []
        device_client.get_send_packet = lambda data, _type: sent.append(data) or data

        await device_client.send_dev_action("presetEffect", {"0": {"a": 1}})

        request = json.loads(sent[0])
        self.assertEqual(request["method"], "devActionReq")
        self.assertEqual(request["payload"]["action"], "presetEffect")
        self.assertEqual(request["payload"]["in"], {"0": {"a": 1}})
        self.assertNotIn("attr", request["payload"])

    async def test_send_dev_action_requires_connection(self) -> None:
        """Sending an action to an offline device raises."""
        device_client = DeviceClient(self._create_device("not-an-ip"), {}, None)

        with self.assertRaises(ConnectionError):
            await device_client.send_dev_action("presetEffect", {})


if __name__ == "__main__":
    unittest.main()
