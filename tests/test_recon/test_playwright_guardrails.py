"""Unit tests for Stage 3 Task 3.1 — Playwright Recon Guardrails & Safe UI Triggers."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from mcp_servers.websec_tools.recon.browser import explore_browser
from mcp_servers.websec_tools.recon.browser_rules import (
    classify_interactive_element,
    is_navigable_link,
)


@pytest.mark.parametrize(
    "href",
    [
        "/logout",
        "/signout",
        "/users/sign-out",
        "/auth/log_out",
        "/api/users/1/delete",
        "/items/remove?id=5",
        "/account/reset",
        "/admin/drop",
        "/session/destroy",
    ],
)
def test_is_navigable_link_blocks_all_destructive_and_logout_paths(href: str) -> None:
    target = "http://127.0.0.1:9090"
    url = f"{target}{href}"
    assert is_navigable_link(url, href, target, []) is False


def test_is_navigable_link_blocks_sign_out_phrase_in_link_text() -> None:
    target = "http://127.0.0.1:9090"
    assert (
        is_navigable_link(f"{target}/exit", "/exit", target, [], link_text="Sign Out")
        is False
    )
    assert (
        is_navigable_link(f"{target}/exit", "/exit", target, [], link_text="Log Out")
        is False
    )


def test_is_navigable_link_blocks_out_of_scope_origin_and_allows_safe_app_routes() -> None:
    target = "http://127.0.0.1:9090"
    assert (
        is_navigable_link("https://evil.example/app", "https://evil.example/app", target, [])
        is False
    )
    assert is_navigable_link(f"{target}/app/usersearch", "/app/usersearch", target, []) is True
    assert is_navigable_link(f"{target}/app/products", "/app/products", target, []) is True


def test_classify_interactive_allows_safe_navbar_sidenav_dropdown_and_modal_triggers() -> None:
    sidenav_btn = {
        "tag": "button",
        "type": "button",
        "aria_label": "Open Sidenav",
        "class_name": "mat-icon-button",
        "text": "menu",
    }
    dropdown_toggle = {
        "tag": "a",
        "class_name": "dropdown-toggle",
        "data_toggle": "dropdown",
        "text": "Vulnerabilities",
        "href": "#",
    }
    modal_trigger = {
        "tag": "button",
        "type": "button",
        "aria_haspopup": "dialog",
        "text": "Quick Search",
    }

    assert classify_interactive_element(sidenav_btn)[0] == "allow_disclosure"
    assert classify_interactive_element(dropdown_toggle)[0] == "allow_disclosure"
    assert classify_interactive_element(modal_trigger)[0] == "allow_disclosure"


@pytest.mark.parametrize(
    "el",
    [
        {"tag": "button", "type": "button", "aria_label": "Logout", "text": "Sign out"},
        {"tag": "button", "type": "button", "class_name": "dropdown-toggle", "text": "Delete item"},
        {"tag": "a", "data_toggle": "modal", "href": "/admin/reset", "text": "Reset DB"},
        {"tag": "button", "type": "button", "aria_haspopup": "dialog", "text": "Drop table"},
    ],
)
def test_classify_interactive_denies_destructive_controls_even_with_disclosure_attrs(
    el: dict[str, Any],
) -> None:
    assert classify_interactive_element(el)[0] == "deny"


def test_explore_browser_enforces_max_interactions_per_page_and_storage_state() -> None:
    """Verify explore_browser accepts max_interactions_per_page & storage_state_path."""
    import inspect

    sig = inspect.signature(explore_browser)
    assert "max_interactions_per_page" in sig.parameters
    assert "storage_state_path" in sig.parameters

    # Invalid max_interactions_per_page < 0 fails closed
    from mcp_servers.websec_tools.errors import ToolError

    with pytest.raises(ToolError):
        asyncio.run(
            explore_browser(
                "http://127.0.0.1:9090",
                max_interactions_per_page=-1,
            )
        )

    # Missing storage_state_path fails closed
    with pytest.raises(ToolError):
        asyncio.run(
            explore_browser(
                "http://127.0.0.1:9090",
                storage_state_path="nonexistent-storage-state.json",
            )
        )
