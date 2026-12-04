from __future__ import annotations

from unittest.mock import MagicMock, patch

from app.services.scanner import load_builtin_patterns_from_db


def test_policy_rule_loading_succeeds_without_category_column() -> None:
    client = MagicMock()

    def select(table: str, *, columns: str | None = None, filters: dict | None = None) -> list[dict]:
        if table == "scan_patterns":
            return []
        if table == "policy_rules":
            assert "category" not in (columns or "")
            return [
                {
                    "id": "policy-test-rule",
                    "target_match": "blocked-test-pattern",
                    "severity": "high",
                }
            ]
        return []

    client.select.side_effect = select

    with (
        patch("app.supabaseclient.is_supabase_configured", return_value=True),
        patch("app.supabaseclient.get_supabase_client", return_value=client),
    ):
        loaded = load_builtin_patterns_from_db()

    assert loaded == 1
