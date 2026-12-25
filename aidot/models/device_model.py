"""Models for AiDot device."""

from dataclasses import dataclass, asdict, field
from typing import Any, Optional, List

from dacite import Config, from_dict


@dataclass
class DeviceFading:
    """Device fading config."""

    in_value: Optional[int] = field(default=None, metadata={"alias": "in"})
    out: Optional[int] = None


@dataclass
class DeviceProperties:
    """Device properties."""

    ssidName: str = None
    ipAddress: str = None
    macAddress: str = None
    networkRssi: str = None
    networkSecurity: str = None
    wifiChannel: str = None
    OnOff: str = None
    Dimming: str = None
    CCT: str = None
    RGBW: str = None
    EffectMode: str = None
    Area: str = None
    city: str = None
    CityTimezone: str = None
    lastNotifyCctRgbw: str = None


@dataclass
class DeviceProduct:
    """Device product info."""

    id: str = None
    name: str = None
    type: str = None
    modelId: str = None
    picture: str = None
    icon: str = None
    isDirectDevice: int = None


@dataclass
class DeviceInformation:
    """Device information."""

    id: str = None
    name: str = None
    mac: str = None
    type: str = None
    modelId: str = None
    productId: str = None
    houseId: str = None
    roomId: str = None
    online: bool = None
    firmwareVersion: str = None
    hardwareVersion: str = None
    protocolVersion: str = None
    picture: str = None
    aesKey: List[str] = field(default_factory=list)
    password: str = None
    fading: Optional[DeviceFading] = None
    properties: Optional[DeviceProperties] = None
    product: Optional[DeviceProduct] = None

    @staticmethod
    def from_json(data: dict[str, Any]) -> "DeviceInformation":
        """Create DeviceInformation from JSON dict."""
        return from_dict(
            data_class=DeviceInformation, data=data, config=Config(check_types=False)
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class FavoriteEffectTags:
    """Favorite effect tags."""

    advanced: str = None
    directional: str = None


@dataclass
class FavoriteEffectPrimitive:
    """Favorite primitive effect mode."""

    primitiveEffectId: str = None
    favoriteId: str = None
    icon: str = None
    libraryId: str = "aidot.preset"
    name: str = None
    tag: str = None
    tags: Optional[FavoriteEffectTags] = None
    scriptSize: int = None
    secondShareFlag: bool = None
    changeFlag: bool = None
    createTime: int = None
    imageUrl: str = None
    videoUrl: str = None
    sharedUserName: str = None
    sharedUserHeadImg: str = None
    sharedTime: int = None
    shareId: str = None
    isOldParams: bool = False
    # 旧格式灯效只有数字 id，没有 primitiveEffectId，来自响应的 data 字段
    legacyId: Any = None
    # 旧格式灯效下发时需要带上的云端主键
    primaryKey: str = None
    # 预设库的分类信息，新旧格式的条目都带这些字段
    categoryId: Any = None
    categoryName: str = None
    categorySort: int = None
    sort: int = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)

    @classmethod
    def from_legacy(cls, item: dict[str, Any]) -> "FavoriteEffectPrimitive":
        """Create an effect from a legacy item of the response data field."""
        return cls(
            name=item.get("name"),
            icon=item.get("icon"),
            tag=item.get("tag") or None,
            createTime=item.get("createTime"),
            legacyId=item["id"],
            primaryKey=item.get("primaryKey"),
            categoryId=item.get("categoryId"),
            categoryName=item.get("categoryName"),
            categorySort=item.get("categorySort"),
            sort=item.get("sort"),
        )


@dataclass
class FavoriteEffectMode:
    """Favorite effect mode response."""

    data: list[Any] = field(default_factory=list)
    primitive: list[FavoriteEffectPrimitive] = field(default_factory=list)

    @staticmethod
    def from_json(data: dict[str, Any]) -> "FavoriteEffectMode":
        """Create FavoriteEffectMode from JSON dict."""
        return from_dict(
            data_class=FavoriteEffectMode, data=data, config=Config(check_types=False)
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)

    def get_effects(self) -> list[FavoriteEffectPrimitive]:
        """Return primitive effects followed by legacy effects."""
        legacy = [
            FavoriteEffectPrimitive.from_legacy(item)
            for item in self.data or []
            if isinstance(item, dict) and item.get("id") is not None
        ]
        return [*(self.primitive or []), *legacy]


EffectResp = FavoriteEffectMode
