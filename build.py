#!/usr/bin/env python3
"""Build sanitised full-text RSS feeds from a site's summary-only feed.

The source domain comes from the SOURCE_DOMAIN environment variable. Per run:
  1. Load the previously published all.xml. It is the only state.
  2. Read the source's summary feed for the latest article list.
  3. Fetch each article not already published and extract summary + body.
  4. Route images through an image proxy, because the source CDN rejects
     foreign Referers.
  5. Sanitise with an allowlist (nh3) and write all.xml plus one feed per section.
"""

from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import ipaddress
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from html import escape
from pathlib import Path

import nh3
from bs4 import BeautifulSoup

SECTIONS = {
    "tech": "科技",
    "science": "科学",
    "movie": "影视",
    "game": "游戏",
    "comic": "动漫",
    "music": "音乐",
    "funny": "趣闻",
    "soft": "软件",
}
USER_AGENT = "fulltext-rss/1.0 (personal feed reader)"
SOURCE_TZ = dt.timezone(dt.timedelta(hours=8))

# wsrv.nl is an open-source image cache/resizer. It fetches without the reader's
# Referer and re-encodes the image, so only image bytes ever reach the reader.
# {url} is replaced by the percent-encoded original URL. Pass "none" to hotlink.
DEFAULT_IMAGE_PROXY = "https://wsrv.nl/?url={url}&w=1600&we&n=-1"

MAX_PAGE_BYTES = 5 * 1024 * 1024
MAX_FEED_BYTES = 16 * 1024 * 1024
REQUEST_DELAY = 1.0  # seconds between article requests, to be polite
FALLBACK_AFTER_HOURS = 6  # still failing after this long: publish the summary instead

# Set by set_source().
SITE = SOURCE_FEED = ""
ARTICLE_RE = re.compile(r"(?!)")


def set_source(domain: str) -> None:
    global SITE, SOURCE_FEED, ARTICLE_RE
    domain = domain.strip().lower()
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        raise ValueError("SOURCE_DOMAIN must be a bare domain like example.com")
    SITE = f"https://www.{domain}"
    SOURCE_FEED = f"https://rss.{domain}/"
    ARTICLE_RE = re.compile(rf"^{re.escape(SITE)}/articles/([a-z]+)/(\d+)\.htm$")


# --------------------------------------------------------------------------- #
# Sanitiser: everything not listed here is removed.
# --------------------------------------------------------------------------- #
ALLOWED_TAGS = {
    "p", "br", "hr", "div", "span", "strong", "b", "em", "i", "u", "s", "del",
    "sub", "sup", "small", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote",
    "ul", "ol", "li", "a", "img", "figure", "figcaption", "pre", "code",
    "table", "caption", "thead", "tbody", "tfoot", "tr", "th", "td",
}
REMOVE_WITH_CONTENT = {
    "script", "style", "iframe", "object", "embed", "noscript", "template",
    "form", "svg", "math", "video", "audio", "canvas", "select", "textarea",
    "button", "input",
}
ALLOWED_ATTRS = {
    "a": {"href", "title"},
    "img": {"src", "alt", "title", "width", "height"},
    "td": {"colspan", "rowspan"},
    "th": {"colspan", "rowspan"},
}
NUMERIC_ATTRS = {"width", "height", "colspan", "rowspan"}


def _attr_filter(tag: str, attr: str, value: str) -> str | None:
    if attr in NUMERIC_ATTRS:
        return value if value.isdigit() and len(value) <= 5 else None
    return value


SANITIZER = nh3.Cleaner(
    tags=ALLOWED_TAGS,
    clean_content_tags=REMOVE_WITH_CONTENT,
    attributes=ALLOWED_ATTRS,
    attribute_filter=_attr_filter,
    url_schemes={"http", "https"},
    url_relative="deny",
    link_rel="noopener noreferrer nofollow",
    # Only these exact values; extract_article() adds them. (nh3's
    # set_tag_attribute_values would emit them in a random order per process.)
    tag_attribute_values={"img": {"loading": {"lazy"}, "referrerpolicy": {"no-referrer"}}},
    strip_comments=True,
)

# XML 1.0 forbids most control characters; strip them so the feed always parses.
_XML_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def xml_text(s: str) -> str:
    return _XML_BAD.sub("", s or "")


def _gha() -> bool:
    return bool(os.environ.get("GITHUB_ACTIONS"))


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def warn(msg: str) -> None:
    # Shows up as an annotation in GitHub Actions; plain text elsewhere.
    print(("::warning::" if _gha() else "WARNING: ") + msg, file=sys.stderr, flush=True)


def error(msg: str) -> None:
    print(("::error::" if _gha() else "ERROR: ") + msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- #
# Networking
# --------------------------------------------------------------------------- #
def _check_public_url(url: str) -> None:
    """Refuse non-http(s) URLs and hosts resolving to private/internal addresses."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("refusing non-http(s) URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    for info in socket.getaddrinfo(parts.hostname, port, proto=socket.IPPROTO_TCP):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("refusing non-public address")


class _SafeRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SafeRedirects())


def fetch(url: str, max_bytes: int = MAX_PAGE_BYTES) -> bytes:
    _check_public_url(url)
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept-Language": "zh-CN,zh;q=0.9",
    })
    with _OPENER.open(req, timeout=30) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("response too large")
    return data


def parse_xml(raw: bytes) -> ET.Element:
    # No DOCTYPE means no entity declarations, which rules out entity-expansion
    # attacks against the XML parser.
    head = raw.upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise ValueError("XML contains a DOCTYPE/ENTITY; refusing to parse")
    return ET.fromstring(raw)


def _ts(rfc822: str | None) -> float | None:
    try:
        return email.utils.parsedate_to_datetime(rfc822).timestamp() if rfc822 else None
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# Inputs: source feed and previously published feed
# --------------------------------------------------------------------------- #
def read_source_feed() -> list[dict]:
    root = parse_xml(fetch(SOURCE_FEED))
    items, skipped = [], 0
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        m = ARTICLE_RE.match(link)
        if not m:
            skipped += 1
            continue
        items.append({
            "id": m.group(2),
            "section": m.group(1),
            "url": link,
            "title": (it.findtext("title") or "").strip(),
            "pub": _ts(it.findtext("pubDate")),
            "rss_summary": it.findtext("description") or "",
        })
    if skipped:
        warn(f"skipped {skipped} source items with unexpected links")
    if not items:
        raise ValueError("source feed has no usable items")
    return items


NS = {
    "content": "http://purl.org/rss/1.0/modules/content/",
    "atom": "http://www.w3.org/2005/Atom",
    "dc": "http://purl.org/dc/elements/1.1/",
}
for _p, _u in NS.items():
    ET.register_namespace(_p, _u)


def load_previous(src: str | None) -> tuple[dict[str, dict], bytes | None]:
    """Rebuild state from the last published all.xml (https URL or file path).

    Returns ({}, None) when there is no previous feed yet. Network errors other
    than 404 propagate, so a hiccup never publishes a truncated feed.
    """
    if not src:
        return {}, None
    try:
        if src.startswith("https://"):
            raw = fetch(f"{src}?t={int(time.time())}", MAX_FEED_BYTES)  # skip CDN cache
        else:
            raw = Path(src).read_bytes()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            log("no previous feed; starting fresh")
            return {}, None
        raise
    except FileNotFoundError:
        log("no previous feed; starting fresh")
        return {}, None
    try:
        root = parse_xml(raw)
    except (ET.ParseError, ValueError) as e:
        warn(f"previous feed unreadable ({e}); starting fresh")
        return {}, None
    known = {}
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        m = ARTICLE_RE.match(link)
        pub = _ts(it.findtext("pubDate"))
        if not m or pub is None:
            continue
        known[m.group(2)] = {
            "id": m.group(2), "section": m.group(1), "url": link,
            "title": it.findtext("title") or "",
            "pub": pub,
            "source": it.findtext(f"{{{NS['dc']}}}creator") or "",
            "summary": it.findtext("description") or "",
            # Our own earlier output, but sanitise again anyway.
            "content": SANITIZER.clean(it.findtext(f"{{{NS['content']}}}encoded") or ""),
        }
    return known, raw


# --------------------------------------------------------------------------- #
# Article extraction
# --------------------------------------------------------------------------- #
def _abs(url: str, base: str) -> str:
    return urllib.parse.urljoin(base, url.strip())


def _video_link(src: str) -> str:
    m = re.match(r"^https?://(?:www\.)?youtube(?:-nocookie)?\.com/embed/([\w-]+)", src)
    if m:
        return f"https://www.youtube.com/watch?v={m.group(1)}"
    return src


def image_url(src: str, proxy: str) -> str:
    return proxy.replace("{url}", urllib.parse.quote(src, safe="")) if proxy else src


def extract_article(page: bytes, url: str, proxy: str) -> dict:
    soup = BeautifulSoup(page, "html.parser", from_encoding="utf-8")
    body = soup.select_one("#artibody")
    if body is None:
        raise ValueError("article body not found; page layout may have changed")
    summary = soup.select_one(".article-summary")

    for junk in soup.select(".topic, .article-topic, .article-global, script, style, ins"):
        junk.decompose()

    # Replace embedded players with plain links (iframes are not allowed in the output).
    for frame in body.find_all(["iframe", "video", "embed"]):
        src = frame.get("src") or ""
        if not src and frame.find("source"):
            src = frame.find("source").get("src") or ""
        if src:
            link = _video_link(_abs(src, url))
            p = soup.new_tag("p")
            a = soup.new_tag("a", href=link)
            a.string = f"▶ 视频：{link}"
            p.append(a)
            frame.replace_with(p)
        else:
            frame.decompose()

    for container in (summary, body):
        if container is None:
            continue
        for a in container.find_all("a", href=True):
            a["href"] = _abs(a["href"], url)
        for img in container.find_all("img"):
            src = img.get("data-original") or img.get("data-src") or img.get("src") or ""
            src = _abs(src, url) if src else ""
            if urllib.parse.urlsplit(src).scheme not in ("http", "https"):
                img.decompose()
                continue
            img["src"] = image_url(src, proxy)
            img["loading"] = "lazy"
            img["referrerpolicy"] = "no-referrer"

    def text_of(sel: str) -> str:
        el = soup.select_one(sel)
        return el.get_text(" ", strip=True) if el else ""

    source = text_of("header.title .meta .source span")
    pub = None
    m = re.search(r"(\d{4})年(\d{2})月(\d{2})日 (\d{2}):(\d{2})", text_of("header.title .meta span"))
    if m:
        pub = dt.datetime(*map(int, m.groups()), tzinfo=SOURCE_TZ).timestamp()

    summary_html = summary.decode_contents() if summary else ""
    footer = f'<p>稿源：{escape(source or "原站")} · <a href="{escape(url)}">原文链接</a></p>'
    return {
        "title": text_of("header.title h1"),
        "source": source,
        "page_pub": pub,
        "summary": summary.get_text(" ", strip=True) if summary else "",
        "content": SANITIZER.clean(summary_html + body.decode_contents() + footer),
    }


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def build_feed(items: list[dict], *, title: str, link: str, self_url: str | None) -> bytes:
    rss = ET.Element("rss", version="2.0")
    ch = ET.SubElement(rss, "channel")
    ET.SubElement(ch, "title").text = title
    ET.SubElement(ch, "link").text = link
    ET.SubElement(ch, "description").text = "全文 RSS（非官方，经过净化）"
    ET.SubElement(ch, "language").text = "zh-cn"
    ET.SubElement(ch, "ttl").text = "30"
    if self_url:
        ET.SubElement(ch, f"{{{NS['atom']}}}link", href=self_url, rel="self",
                      type="application/rss+xml")
    if items:
        # Deterministic (newest item time, not "now") so unchanged runs produce
        # identical files and nothing needs to be redeployed.
        ET.SubElement(ch, "lastBuildDate").text = email.utils.formatdate(items[0]["pub"], usegmt=True)
    for it in items:
        e = ET.SubElement(ch, "item")
        ET.SubElement(e, "title").text = xml_text(it["title"])
        ET.SubElement(e, "link").text = it["url"]
        ET.SubElement(e, "guid", isPermaLink="true").text = it["url"]
        ET.SubElement(e, "pubDate").text = email.utils.formatdate(it["pub"], usegmt=True)
        ET.SubElement(e, "category").text = SECTIONS.get(it["section"], it["section"])
        if it.get("source"):
            ET.SubElement(e, f"{{{NS['dc']}}}creator").text = xml_text(it["source"])
        ET.SubElement(e, "description").text = xml_text(it.get("summary", ""))
        ET.SubElement(e, f"{{{NS['content']}}}encoded").text = xml_text(it["content"])
    ET.indent(rss, space=" ")
    return ET.tostring(rss, encoding="utf-8", xml_declaration=True)


def write_file(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def set_output(name: str, value: str) -> None:
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"{name}={value}\n")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=Path("work/public"))
    ap.add_argument("--site-url", default=os.environ.get("SITE_URL"),
                    help="public base URL of --out (feeds' self links; previous all.xml is read from here)")
    ap.add_argument("--previous", help="previous all.xml as https URL or file path "
                                       "(default: <site-url>/all.xml)")
    ap.add_argument("--image-proxy", default=os.environ.get("IMAGE_PROXY") or DEFAULT_IMAGE_PROXY,
                    help='image URL template containing {url}, or "none" to hotlink originals')
    ap.add_argument("--retention-days", type=float, default=7)
    ap.add_argument("--max-items", type=int, default=1000,
                    help="max items per feed (safety cap; some readers reject feeds over ~8 MB)")
    ap.add_argument("--max-fetch", type=int, default=200, help="max new articles fetched per run")
    args = ap.parse_args()

    try:
        set_source(os.environ.get("SOURCE_DOMAIN", ""))
    except ValueError as e:
        error(str(e))
        return 1
    if args.image_proxy == "none":
        args.image_proxy = ""
    if args.image_proxy and not (args.image_proxy.startswith("https://") and "{url}" in args.image_proxy):
        error("--image-proxy must start with https:// and contain {url}")
        return 1
    base_url = args.site_url.rstrip("/") + "/" if args.site_url else None
    previous = args.previous or (base_url + "all.xml" if base_url else None)
    args.out.mkdir(parents=True, exist_ok=True)

    try:
        known, previous_raw = load_previous(previous)
        source_items = read_source_feed()
    except Exception as e:  # noqa: BLE001 - fatal; nothing is written
        error(f"cannot read inputs: {type(e).__name__}: {e}")
        return 1
    log(f"previous feed: {len(known)} items; source feed: {len(source_items)} items")

    fetched = failed = 0
    for src in source_items:
        if src["id"] in known:
            continue
        if fetched >= args.max_fetch:
            break
        fetched += 1
        time.sleep(REQUEST_DELAY)
        try:
            art = extract_article(fetch(src["url"]), src["url"], args.image_proxy)
            known[src["id"]] = {
                "id": src["id"], "section": src["section"], "url": src["url"],
                "title": src["title"] or art["title"],
                "pub": src["pub"] or art["page_pub"] or time.time(),
                "source": art["source"], "summary": art["summary"], "content": art["content"],
            }
        except Exception as e:  # noqa: BLE001 - one bad article must not break the run
            failed += 1
            age_h = (time.time() - (src["pub"] or time.time())) / 3600
            if age_h < FALLBACK_AFTER_HOURS:
                warn(f"article {src['id']}: {type(e).__name__}: {e}; will retry next run")
                continue
            warn(f"article {src['id']}: {type(e).__name__}: {e}; publishing summary instead")
            known[src["id"]] = {
                "id": src["id"], "section": src["section"], "url": src["url"],
                "title": src["title"], "pub": src["pub"] or time.time(), "source": "",
                "summary": BeautifulSoup(src["rss_summary"], "html.parser").get_text(" ", strip=True),
                "content": SANITIZER.clean(src["rss_summary"]),
            }

    # Retention: drop old items, except ones still in the source feed (they would
    # just be fetched again on the next run).
    cutoff = time.time() - args.retention_days * 86400
    in_source = {s["id"] for s in source_items}
    items = sorted(
        (v for k, v in known.items() if v["pub"] >= cutoff or k in in_source),
        key=lambda v: (v["pub"], v["id"]), reverse=True,
    )[: args.max_items]

    feeds = {"all.xml": ("全文 · 全部", SITE, items)}
    for sec, name in SECTIONS.items():
        feeds[f"{sec}.xml"] = (f"全文 · {name}", f"{SITE}/category/{sec}.htm",
                               [v for v in items if v["section"] == sec])
    outputs = {
        fname: build_feed(its, title=title, link=link, self_url=base_url + fname if base_url else None)
        for fname, (title, link, its) in feeds.items()
    }
    for fname, data in outputs.items():
        write_file(args.out / fname, data)

    changed = outputs["all.xml"] != previous_raw
    set_output("changed", "true" if changed else "false")
    log(f"done: fetched {fetched}, failed {failed}, published {len(items)}, changed {changed}")
    if fetched >= 3 and failed == fetched:
        error("every article fetch failed this run (blocked?)")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
