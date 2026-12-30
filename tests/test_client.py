"""Tests for the AiDot client."""

import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import AsyncMock, patch

import aiohttp

from aidot.client import AidotClient
from aidot.const import (
    CONF_ACCESS_TOKEN,
    CONF_COUNTRY,
    CONF_DIYS,
    CONF_EFFECTS,
    CONF_EFFECT_SELECTION,
    CONF_EFFECT_SOURCE,
    CONF_FAV_PRESETS,
    CONF_ID,
    CONF_PASSWORD,
    CONF_PRESETS,
    CONF_REFRESH_TOKEN,
    CONF_REGION,
    CONF_USERNAME,
    EFFECT_SOURCE_MANUAL,
    EFFECT_SOURCE_RECOMMENDED,
)
from aidot.models.device_model import FavoriteEffectPrimitive


class FakeResponse:
    """Minimal aiohttp response test double."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    async def json(self) -> dict[str, Any]:
        """Return the response payload."""
        return self._data

    def raise_for_status(self) -> None:
        """Represent a successful response."""


class FakeSession:
    """Record requests made by one client."""

    def __init__(self, response: dict[str, Any]) -> None:
        self._response = response
        self.post_calls: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    async def post(
        self,
        url: str,
        *,
        headers: dict[str, str],
        json: dict[str, Any],
    ) -> FakeResponse:
        """Record a POST request."""
        self.post_calls.append((url, headers, json))
        return FakeResponse(self._response)


class FailingSession:
    """Raise a typed connection error for every request."""

    async def post(
        self,
        url: str,
        *,
        headers: dict[str, str],
        json: dict[str, Any],
    ) -> FakeResponse:
        """Simulate a network failure."""
        raise aiohttp.ClientConnectionError


def create_token(
    *, username: str, region: str, access_token: str, refresh_token: str
) -> dict[str, Any]:
    """Create stored login data for a client."""
    return {
        CONF_ID: None,
        CONF_USERNAME: username,
        CONF_PASSWORD: "password",
        CONF_COUNTRY: "United States",
        CONF_REGION: region,
        CONF_ACCESS_TOKEN: access_token,
        CONF_REFRESH_TOKEN: refresh_token,
    }


class AidotClientTest(unittest.IsolatedAsyncioTestCase):
    """Verify client state is isolated by account."""

    async def test_multiple_accounts_keep_state_isolated(self) -> None:
        """Refreshing one account does not update another account."""
        first_session = FakeSession(
            {
                CONF_ACCESS_TOKEN: "first-new-access",
                CONF_REFRESH_TOKEN: "first-new-refresh",
            }
        )
        second_session = FakeSession(
            {
                CONF_ACCESS_TOKEN: "second-new-access",
                CONF_REFRESH_TOKEN: "second-new-refresh",
            }
        )
        first_client = AidotClient(
            session=first_session,
            token=create_token(
                username="first@example.com",
                region="us",
                access_token="first-access",
                refresh_token="first-refresh",
            ),
        )
        second_client = AidotClient(
            session=second_session,
            token=create_token(
                username="second@example.com",
                region="eu",
                access_token="second-access",
                refresh_token="second-refresh",
            ),
        )
        refreshed: list[str] = []
        first_client.set_token_fresh_cb(lambda: refreshed.append("first"))
        second_client.set_token_fresh_cb(lambda: refreshed.append("second"))

        await first_client.async_refresh_token()

        self.assertIsNot(first_client.login_info, second_client.login_info)
        self.assertEqual(first_client.login_info[CONF_ACCESS_TOKEN], "first-new-access")
        self.assertEqual(
            first_client.login_info[CONF_REFRESH_TOKEN], "first-new-refresh"
        )
        self.assertEqual(second_client.login_info[CONF_ACCESS_TOKEN], "second-access")
        self.assertEqual(second_client.login_info[CONF_REFRESH_TOKEN], "second-refresh")
        self.assertEqual(second_session.post_calls, [])
        self.assertEqual(refreshed, ["first"])

    async def test_login_preserves_connection_error(self) -> None:
        """Login keeps aiohttp connection errors typed for callers."""
        client = AidotClient(
            session=FailingSession(),
            country_code="US",
            username="user@example.com",
            password="password",
        )

        with self.assertRaises(aiohttp.ClientConnectionError):
            await client.async_post_login()

    async def test_login_sends_own_terminal_id(self) -> None:
        """A terminal id passed by the caller replaces the shared one."""
        session = FakeSession({CONF_ACCESS_TOKEN: "access"})
        client = AidotClient(
            session=session,
            username="user@example.com",
            password="password",
            terminal_id="my-app",
        )

        await client.async_post_login()

        self.assertEqual(session.post_calls[0][2]["terminalId"], "my-app")

    async def test_login_uses_shared_terminal_id_by_default(self) -> None:
        """Without a terminal id the login keeps using the one of the machine."""
        session = FakeSession({CONF_ACCESS_TOKEN: "access"})
        client = AidotClient(
            session=session, username="user@example.com", password="password"
        )

        with TemporaryDirectory() as home:
            Path(home, ".aidot_terminal_id").write_text("machine")
            with patch("aidot.client.Path.home", return_value=Path(home)):
                await client.async_post_login()

        self.assertEqual(
            session.post_calls[0][2]["terminalId"],
            hashlib.md5(b"machine").hexdigest(),
        )

    def test_recommended_effect_source_keeps_tagged_presets(self) -> None:
        """Recommended effect source keeps tagged presets except New."""
        client = AidotClient(session=None, effect_source=EFFECT_SOURCE_RECOMMENDED)
        presets = [
            FavoriteEffectPrimitive(name="Calm", primitiveEffectId="p_1"),
            FavoriteEffectPrimitive(
                name="Spark",
                primitiveEffectId="p_3",
                tag=" New ",
            ),
            FavoriteEffectPrimitive(
                name="Wave",
                primitiveEffectId="p_4",
                tag="Hot",
            ),
            FavoriteEffectPrimitive(
                name="Blank tag",
                primitiveEffectId="p_5",
                tag="",
            ),
            FavoriteEffectPrimitive(
                name="Space tag",
                primitiveEffectId="p_6",
                tag=" ",
            ),
        ]

        filtered = client._filter_preset_list(presets)

        self.assertEqual(
            [effect.name for effect in filtered],
            ["Wave", "Space tag"],
        )

    def test_options_effect_source_takes_precedence(self) -> None:
        """Options effect source takes precedence over legacy argument."""
        client = AidotClient(
            session=None,
            options={CONF_EFFECT_SOURCE: EFFECT_SOURCE_RECOMMENDED},
        )

        self.assertEqual(client.effect_source, EFFECT_SOURCE_RECOMMENDED)

    def test_recommended_effect_source_falls_back_to_top_ten(self) -> None:
        """Recommended effect source falls back to the first ten presets."""
        client = AidotClient(session=None, effect_source=EFFECT_SOURCE_RECOMMENDED)
        presets = [
            FavoriteEffectPrimitive(
                name=f"Effect {index}", primitiveEffectId=f"p_{index}"
            )
            for index in range(12)
        ]

        filtered = client._filter_preset_list(presets)

        self.assertEqual(len(filtered), 10)
        self.assertEqual(filtered[-1].name, "Effect 9")

    def test_all_effect_source_keeps_all_presets(self) -> None:
        """All effect source keeps all preset effects."""
        client = AidotClient(session=None)
        device = {
            CONF_DIYS: [
                FavoriteEffectPrimitive(name="DIY", primitiveEffectId="d_1")
            ],
            CONF_FAV_PRESETS: [
                FavoriteEffectPrimitive(name="Favorite", primitiveEffectId="f_1")
            ],
            CONF_PRESETS: [
                FavoriteEffectPrimitive(name="Hot", primitiveEffectId="p_1", tag=" "),
                FavoriteEffectPrimitive(
                    name="New", primitiveEffectId="p_2", tag="New"
                ),
                FavoriteEffectPrimitive(name="Plain", primitiveEffectId="p_3"),
            ],
        }

        effects = client.get_filtered_effects(device)

        self.assertEqual(list(effects), ["DIY", "Favorite", "Hot", "New", "Plain"])

    def test_manual_effect_source_filters_selected_device_effects(self) -> None:
        """Manual effect source keeps selected effects for one device."""
        client = AidotClient(
            session=None,
            options={
                CONF_EFFECT_SOURCE: EFFECT_SOURCE_MANUAL,
                CONF_EFFECT_SELECTION: {
                    "device_id_1": ["d_1", "f_1", "p_2"],
                    "device_id_2": ["p_3"],
                },
            },
        )
        device = {
            CONF_ID: "device_id_1",
            CONF_DIYS: [
                FavoriteEffectPrimitive(name="DIY", primitiveEffectId="d_1"),
                FavoriteEffectPrimitive(name="Other DIY", primitiveEffectId="d_2"),
            ],
            CONF_FAV_PRESETS: [
                FavoriteEffectPrimitive(
                    name="Favorite",
                    primitiveEffectId="p_1",
                    favoriteId="f_1",
                )
            ],
            CONF_PRESETS: [
                FavoriteEffectPrimitive(name="Preset 2", primitiveEffectId="p_2"),
                FavoriteEffectPrimitive(name="Preset 3", primitiveEffectId="p_3"),
            ],
        }

        effects = client.get_filtered_effects(device)

        self.assertEqual(list(effects), ["DIY", "Favorite", "Preset 2"])

    def test_manual_effect_source_returns_empty_without_selection(self) -> None:
        """Manual effect source returns no effects when device has no selection."""
        client = AidotClient(
            session=None,
            options={
                CONF_EFFECT_SOURCE: EFFECT_SOURCE_MANUAL,
                CONF_EFFECT_SELECTION: {
                    "other_device_id": ["p_1"],
                },
            },
        )
        device = {
            CONF_ID: "device_id",
            CONF_PRESETS: [
                FavoriteEffectPrimitive(name="Preset", primitiveEffectId="p_1"),
            ],
        }

        effects = client.get_filtered_effects(device)

        self.assertEqual(effects, {})

    def test_get_all_cached_effects_ignores_effect_source(self) -> None:
        """All cached effects ignores the configured effect source."""
        client = AidotClient(
            session=None,
            options={
                CONF_EFFECT_SOURCE: EFFECT_SOURCE_MANUAL,
                CONF_EFFECT_SELECTION: {"device_id": ["p_1"]},
            },
        )
        device = {
            CONF_ID: "device_id",
            CONF_PRESETS: [
                FavoriteEffectPrimitive(name="Selected", primitiveEffectId="p_1"),
                FavoriteEffectPrimitive(name="Available", primitiveEffectId="p_2"),
            ],
        }

        effects = client.get_all_cached_effects(device)

        self.assertEqual(list(effects), ["Selected", "Available"])

    async def test_get_all_effects_stores_raw_lists_before_filtering(self) -> None:
        """All effect sources are stored on the device before final filtering."""
        client = AidotClient(session=None, effect_source=EFFECT_SOURCE_RECOMMENDED)
        diy = [FavoriteEffectPrimitive(name="DIY", primitiveEffectId="d_1")]
        favorite = [
            FavoriteEffectPrimitive(name="Favorite", primitiveEffectId="p_1")
        ]
        presets = [
            FavoriteEffectPrimitive(
                name=f"Preset {index}", primitiveEffectId=f"p_{index}"
            )
            for index in range(12)
        ]
        device = {CONF_ID: "device_id"}
        client.async_get_diy_list = AsyncMock(return_value=diy)
        client.async_get_fav_presets = AsyncMock(return_value=favorite)
        client.async_get_presets = AsyncMock(return_value=presets)

        effects = await client.async_get_all_effects(device)

        self.assertEqual(device[CONF_DIYS], diy)
        self.assertEqual(device[CONF_FAV_PRESETS], favorite)
        self.assertEqual(
            [effect.primitiveEffectId for effect in device[CONF_PRESETS]],
            ["p_0", *[f"p_{index}" for index in range(2, 12)]],
        )
        self.assertEqual(
            list(effects),
            [
                "DIY",
                "Favorite",
                "Preset 0",
                "Preset 2",
                "Preset 3",
                "Preset 4",
                "Preset 5",
                "Preset 6",
                "Preset 7",
                "Preset 8",
                "Preset 9",
                "Preset 10",
            ],
        )

    async def test_effect_getters_include_legacy_data_items(self) -> None:
        """Legacy items of the response data field are returned after primitives."""
        client = AidotClient(session=None)
        client.async_session_get = AsyncMock(
            return_value={
                "primitive": [{"primitiveEffectId": "p_1", "name": "New"}],
                "data": [
                    {"id": 175, "name": "Twinkle", "icon": "i", "tag": ""},
                    {"id": 0, "name": "Sunset"},
                    {"name": "No id"},
                ],
            }
        )
        device = {CONF_ID: "device_id", "modelId": "model"}

        for getter in (
            client.async_get_diy_list,
            client.async_get_fav_presets,
            client.async_get_presets,
        ):
            effects = await getter(device)

            self.assertEqual([e.name for e in effects], ["New", "Twinkle", "Sunset"])
            self.assertIsNone(effects[0].legacyId)
            self.assertEqual([e.legacyId for e in effects[1:]], [175, 0])
            self.assertIsNone(effects[1].tag)

    async def test_get_presets_url_sends_version_independent_of_flags(self) -> None:
        """Firmware version is sent whenever present, flags only when present."""
        client = AidotClient(session=None)
        client.async_session_get = AsyncMock(return_value={})
        base = "/models/model/v3.0/effectModes?libraryId=aidot.preset"
        cases = [
            (
                {"firmwareVersion": "3.30.15", "properties": {"lightScriptFlags": "ab"}},
                f"{base}&version=3.30.15&lightScriptFlags=ab",
            ),
            (
                {"firmwareVersion": "3.30.15", "properties": {}},
                f"{base}&version=3.30.15",
            ),
            (
                {"firmwareVersion": "3.30.15", "properties": {"lightScriptFlags": ""}},
                f"{base}&version=3.30.15",
            ),
            ({"properties": {"lightScriptFlags": "ab"}}, f"{base}&lightScriptFlags=ab"),
            ({}, base),
        ]

        for extra, expected in cases:
            client.async_session_get.reset_mock()
            await client.async_get_presets({CONF_ID: "device_id", "modelId": "model", **extra})

            client.async_session_get.assert_awaited_once_with(expected)

    async def test_get_diy_list_hides_gif_and_word_libraries(self) -> None:
        """DIY effects of the gif and word libraries are not listed like the app."""
        client = AidotClient(session=None)
        client.async_session_get = AsyncMock(
            return_value={
                "primitive": [
                    {"primitiveEffectId": "p_1", "name": "Diy", "libraryId": "aidot.diy"},
                    {"primitiveEffectId": "p_2", "name": "Gif", "libraryId": "aidot.diy.gif"},
                    {"primitiveEffectId": "p_3", "name": "Word", "libraryId": "aidot.diy.word"},
                    {"primitiveEffectId": "p_4", "name": "Other", "libraryId": "aidot.diy.new"},
                ],
                "data": [{"id": 175, "name": "Twinkle"}],
            }
        )

        effects = await client.async_get_diy_list({CONF_ID: "device_id"})

        self.assertEqual([e.name for e in effects], ["Diy", "Other", "Twinkle"])

    async def test_get_presets_orders_like_app_by_category(self) -> None:
        """Presets are grouped by category and ordered by categorySort."""
        client = AidotClient(session=None)
        client.async_session_get = AsyncMock(
            return_value={
                "primitive": [
                    {"primitiveEffectId": "p_1", "name": "Match", "categoryId": 20,
                     "categoryName": "Match Night", "categorySort": 20},
                    {"primitiveEffectId": "p_2", "name": "Match 2", "categoryId": 20,
                     "categoryName": "Match Night", "categorySort": 20},
                    {"primitiveEffectId": "p_3", "name": "No category"},
                ],
                "data": [
                    {"id": 1, "name": "Natural 1", "categoryId": 9, "categorySort": 9},
                    {"id": 2, "name": "Festival 1", "categoryId": 3, "categorySort": 3},
                    {"id": 3, "name": "Natural 2", "categoryId": 9, "categorySort": 9},
                    {"id": 4, "name": "Festival 2", "categoryId": 3, "categorySort": 3},
                ],
            }
        )

        effects = await client.async_get_presets({CONF_ID: "d", "modelId": "m"})

        self.assertEqual(
            [e.name for e in effects],
            ["Festival 1", "Festival 2", "Natural 1", "Natural 2", "Match",
             "Match 2", "No category"],
        )
        self.assertEqual(effects[0].categoryName, None)
        self.assertEqual(effects[4].categoryName, "Match Night")

    def test_sort_keeps_groups_contiguous_for_equal_category_sort(self) -> None:
        """Categories with the same categorySort keep their first-seen order."""
        effects = [
            FavoriteEffectPrimitive(name="a1", categoryId=1, categorySort=5),
            FavoriteEffectPrimitive(name="b1", categoryId=2, categorySort=5),
            FavoriteEffectPrimitive(name="a2", categoryId=1, categorySort=5),
        ]

        result = AidotClient._sort_effects_by_category(effects)

        self.assertEqual([e.name for e in result], ["a1", "a2", "b1"])

    async def test_get_diy_list_orders_by_create_time_desc(self) -> None:
        """DIY effects are ordered newest first like the app."""
        client = AidotClient(session=None)
        client.async_session_get = AsyncMock(
            return_value={
                "primitive": [
                    {"primitiveEffectId": "p_1", "name": "Old", "createTime": 100},
                    {"primitiveEffectId": "p_2", "name": "New", "createTime": 300},
                    {"primitiveEffectId": "p_3", "name": "No time"},
                    {"primitiveEffectId": "p_4", "name": "Mid", "createTime": 200},
                ],
                "data": [{"id": 9, "name": "Legacy", "createTime": 250}],
            }
        )

        effects = await client.async_get_diy_list({CONF_ID: "device_id"})

        self.assertEqual(
            [e.name for e in effects], ["New", "Legacy", "Mid", "Old", "No time"]
        )

    async def test_effect_getters_handle_null_data(self) -> None:
        """A null data field does not break the effect getters."""
        client = AidotClient(session=None)
        client.async_session_get = AsyncMock(
            return_value={"primitive": [{"primitiveEffectId": "p_1"}], "data": None}
        )

        effects = await client.async_get_diy_list({CONF_ID: "device_id"})

        self.assertEqual([e.primitiveEffectId for e in effects], ["p_1"])

    async def test_get_all_effects_dedupes_legacy_effects_across_lists(self) -> None:
        """A legacy effect repeated in several lists is shown once."""
        client = AidotClient(session=None)
        legacy = FavoriteEffectPrimitive.from_legacy
        client.async_get_diy_list = AsyncMock(
            return_value=[legacy({"id": 175, "name": "Twinkle"})]
        )
        client.async_get_fav_presets = AsyncMock(
            return_value=[
                legacy({"id": 175, "name": "Twinkle"}),
                legacy({"id": 3, "name": "Family"}),
            ]
        )
        client.async_get_presets = AsyncMock(
            return_value=[
                legacy({"id": 3, "name": "Family"}),
                legacy({"id": 0, "name": "Sunset"}),
                FavoriteEffectPrimitive(name="Prim", primitiveEffectId="p_1"),
            ]
        )
        device = {CONF_ID: "device_id"}

        effects = await client.async_get_all_effects(device)

        self.assertEqual(list(effects), ["Twinkle", "Family", "Sunset", "Prim"])
        self.assertEqual([e.legacyId for e in device[CONF_DIYS]], [175])
        self.assertEqual([e.legacyId for e in device[CONF_FAV_PRESETS]], [3])
        self.assertEqual(len(device[CONF_PRESETS]), 2)

    def test_device_information_reads_final_effects(self) -> None:
        """Device information uses final effects instead of raw preset list."""
        from aidot.device_client import DeviceInformation

        device = {
            CONF_ID: "device_id",
            "mac": "00:11:22:33:44:55",
            "modelId": "model",
            "name": "Light",
            "hardwareVersion": "1",
            CONF_PRESETS: [
                FavoriteEffectPrimitive(name="Raw", primitiveEffectId="p_raw")
            ],
            CONF_EFFECTS: {
                "Final": FavoriteEffectPrimitive(
                    name="Final", primitiveEffectId="p_final"
                )
            },
        }

        info = DeviceInformation(device)

        self.assertEqual(info.preset_names, ["Final"])


if __name__ == "__main__":
    unittest.main()
