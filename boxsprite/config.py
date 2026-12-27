from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# Official Fly.io Sprites gateway origins (Sprites 2 internal, Sprites 1 fallback)
SPRITES_V2_GATEWAY_ORIGIN = "http://sprite.internal"
SPRITES_V1_GATEWAY_ORIGIN = "https://api.sprites.dev"

# Official Box Sprites Connector limits documented at https://fly.io/sprites/ecosystem/
BOX_CONNECTOR_MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MiB including multipart overhead
BOX_CONNECTOR_MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024  # 64 MiB per response


@dataclass
class SentinelConfig:
    """Runtime configuration for BoxSprite Sentinel.

    Notice what is intentionally ABSENT: there is no BOX_ACCESS_TOKEN, no
    BOX_REFRESH_TOKEN, and no BOX_CLIENT_SECRET field. All Box API requests
    flow through the Fly Sprites Box Connector gateway without credentials
    ever entering this Sprite.
    """

    box_connector_base_url: str = field(
        default_factory=lambda: os.environ.get("BOX_CONNECTOR_BASE_URL", "").rstrip("/")
    )
    gateway_origin: str = field(
        default_factory=lambda: os.environ.get(
            "SPRITES_GATEWAY_ORIGIN", SPRITES_V2_GATEWAY_ORIGIN
        ).rstrip("/")
    )
    box_inbox_folder_id: str = field(
        default_factory=lambda: os.environ.get("BOX_INBOX_FOLDER_ID", "0")
    )
    box_digest_folder_id: str = field(
        default_factory=lambda: os.environ.get("BOX_DIGEST_FOLDER_ID", "0")
    )
    db_path: str = field(
        default_factory=lambda: os.environ.get(
            "BOXSPRITE_DB_PATH",
            str(Path.cwd() / "data" / "boxsprite_sentinel.db"),
        )
    )
    sprite_name: str = field(
        default_factory=lambda: os.environ.get(
            "SPRITE_NAME",
            os.environ.get("FLY_APP_NAME", "boxsprite-sentinel-local"),
        )
    )
    llm_connector_base_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("LLM_CONNECTOR_BASE_URL") or None
    )
    llm_model: str = field(
        default_factory=lambda: os.environ.get("LLM_MODEL", "openai/gpt-4o-mini")
    )
    http_timeout_seconds: float = field(
        default_factory=lambda: float(os.environ.get("BOX_HTTP_TIMEOUT", "15.0"))
    )
    max_retries: int = field(
        default_factory=lambda: int(os.environ.get("BOX_MAX_RETRIES", "3"))
    )
    workspace_root: str = field(
        default_factory=lambda: os.environ.get("BOXSPRITE_WORKSPACE_ROOT", str(Path.cwd()))
    )

    @property
    def is_local_mock(self) -> bool:
        url = self.box_connector_base_url or self.gateway_origin
        return "127.0.0.1" in url or "localhost" in url or url.startswith("http://test")
