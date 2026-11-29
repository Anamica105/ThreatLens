"""Applicability editions, feed dates, webhook secret from settings."""
from datetime import datetime, timezone
from types import SimpleNamespace

import feedparser
import pytest

from app import sources
from app.config import get_settings
from app.records import applicability
from app.routers import intake


def _ws(*products):
    return SimpleNamespace(id="w", products=list(products))


def _rec(*affected):
    return {"affected_technologies": list(affected)}


@pytest.mark.parametrize("product,affected,expected", [
    ("Microsoft 365 (SharePoint Online)", "SharePoint Server 2019", "not_exposed"),
    ("Confluence Cloud", "Confluence Data Center", "not_exposed"),
    ("SharePoint Server 2019", "SharePoint Server 2016", "exposed"),
    ("SharePoint Server 2019", "SharePoint Online", "exposed"),
    ("Microsoft 365 (SharePoint Online)", "SharePoint Online", "exposed"),
    ("Microsoft 365 Apps", "Microsoft Office 2019", "exposed"),
    ("Citrix NetScaler ADC", "NetScaler Gateway", "exposed"),
    ("Fortinet FortiGate", "SharePoint Server 2019", "not_exposed"),
])
def test_applicability_editions(product, affected, expected):
    assert applicability(_rec(affected), _ws(product))["status"] == expected


def test_applicability_mixed_editions_and_reason_case():
    got = applicability(_rec("SharePoint Server 2019", "SharePoint Online"), _ws("Microsoft 365 (SharePoint Online)"))
    assert got["status"] == "exposed" and got["reason"] == "Runs Microsoft 365 (SharePoint Online)"


def test_crowdstrike_style_date_is_parsed():
    assert sources.feedparser is feedparser
    xml = "<rss version='2.0'><channel><item><title>t</title><link>https://x.example/a</link><pubDate>Nov 24, 2026 00:00:00-0800</pubDate></item></channel></rss>"
    got = feedparser.parse(xml).entries[0].published_parsed
    assert datetime(*got[:6], tzinfo=timezone.utc) == datetime(2026, 11, 24, 8, tzinfo=timezone.utc)


def test_html_page_is_not_a_feed(monkeypatch):
    resp = SimpleNamespace(content=b"<!doctype html><html><body><p>Blog</body></html>", raise_for_status=lambda: None)
    monkeypatch.setattr(sources, "guarded_get", lambda client, url: (resp, url))
    (_, feed, err), = sources.pull_feeds([{"id": "x", "feed": "https://x.example/rss"}])
    assert feed is None and err.kind == "not_a_feed"  # feeds.FeedFailure, classified


def test_webhook_secret_comes_from_settings(monkeypatch):
    monkeypatch.delenv("INTAKE_WEBHOOK_SECRET", raising=False)
    monkeypatch.setattr(get_settings(), "intake_webhook_secret", "from-dotenv")
    assert intake._webhook_secret() == "from-dotenv"
    monkeypatch.setenv("INTAKE_WEBHOOK_SECRET", "from-env")
    assert intake._webhook_secret() == "from-env"
