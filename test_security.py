"""Offline checks: hostile HTML cannot survive into the feed, and the published
feed round-trips as state.

Run:  .venv/bin/python test_security.py
"""

import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import build as m

m.set_source("example.com")
ARTICLE = "https://www.example.com/articles/tech/9.htm"

PAYLOADS = [
    '<script>alert(1)</script>',
    '<img src="x" onerror="alert(1)">',
    '<img src="javascript:alert(1)">',
    '<a href="javascript:alert(1)">x</a>',
    '<a href="  JaVaScRiPt:alert(1)">x</a>',
    '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>',
    '<a href="vbscript:msgbox(1)">x</a>',
    '<iframe src="https://evil.example/"></iframe>',
    '<object data="https://evil.example/x.swf"></object>',
    '<embed src="https://evil.example/x.swf">',
    '<svg onload="alert(1)"><script>alert(1)</script></svg>',
    '<math><mtext><img src=x onerror=alert(1)></mtext></math>',
    '<form action="https://evil.example/"><input name="pw"></form>',
    '<div style="background:url(javascript:alert(1))">x</div>',
    '<p style="position:fixed;top:0;left:0;width:100%;height:100%">overlay</p>',
    '<meta http-equiv="refresh" content="0;url=https://evil.example/">',
    '<link rel="stylesheet" href="https://evil.example/x.css">',
    '<base href="https://evil.example/">',
    '<img src="https://ok.example/a.jpg" width="100" height="100%;x">',
    '<noscript><p title="</noscript><img src=x onerror=alert(1)>"></noscript>',
    '<!--<img src=x onerror=alert(1)>-->',
    '<a href="/relative">relative</a>',
    ']]></content:encoded><script>alert(1)</script>',
]

FORBIDDEN = [
    "<script", "onerror", "onload", "javascript:", "vbscript:", "data:text",
    "<iframe", "<object", "<embed", "<svg", "<math", "<form", "<input", "style=",
    "<meta", "<link", "<base", 'height="100%', "<video", "<audio",
]


def test_sanitizer():
    for p in PAYLOADS:
        out = m.SANITIZER.clean(p).lower()
        for bad in FORBIDDEN:
            assert bad not in out, f"{bad!r} survived in {out!r} (from {p!r})"
    assert 'href="/relative"' not in m.SANITIZER.clean('<a href="/relative">r</a>')
    ok = m.SANITIZER.clean('<p><a href="https://a.example/">a</a><img src="https://a.example/i.png" alt="i"></p>')
    assert 'href="https://a.example/"' in ok and 'src="https://a.example/i.png"' in ok


def test_feed_is_well_formed_with_hostile_text():
    item = {
        "id": "1", "section": "tech", "url": ARTICLE,
        "title": "a]]>b<script>\x00\x1f", "pub": 0, "source": "x&y",
        "summary": "s", "content": m.SANITIZER.clean("".join(PAYLOADS)),
    }
    xml = m.build_feed([item], title="t", link="https://x.example/", self_url=None)
    root = ET.fromstring(xml)  # raises if malformed
    assert root.find("./channel/item/title").text == "a]]>b<script>"


HOSTILE_PAGE = """<html><body><header class="title"><h1>T</h1><div class="meta">
<span>2026年12月04日 05:23</span><span class="source">稿源：<span>S</span></span></div></header>
<div class="article-summary"><div class="topic"><img src="https://img.example.com/t.png"></div>
<p onclick="x()">lead</p></div>
<div id="artibody"><script>alert(1)</script>
<p><img src="//img.example.com/a.jpg" onerror="alert(1)"></p>
<p><img src="javascript:alert(1)"><img src="data:image/png;base64,AAAA"></p>
<p><iframe src="//www.youtube.com/embed/abcDEF12345" onload="alert(1)" sandbox="allow-top-navigation"></iframe></p>
<iframe src="https://www.youtube.com.evil.example/embed/abcDEF12345"></iframe>
<iframe src="javascript:alert(1)"></iframe>
<iframe src="https://platform.twitter.com/embed/Tweet.html?dnt=true&amp;id=123456789&amp;lang=en"></iframe>
<video autoplay onplay="x()"><source src="https://v.example.com/clip.mp4"></video>
<video src="https://v.example.com/live/index.m3u8"></video>
<audio src="https://a.example.com/pod.mp3" autoplay controls></audio>
<object data="https://o.example.com/x.swf"></object>
<object data="data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;"></object>
<p><a href="/articles/tech/1.htm" onmouseover="x()">rel</a></p>
<div style="position:fixed">x</div></div></body></html>"""

YT_IFRAME = ('<iframe src="https://www.youtube.com/embed/abcDEF12345" width="640" height="360" '
             'title="视频（YouTube）" loading="lazy" referrerpolicy="strict-origin-when-cross-origin" '
             f'sandbox="{m.IFRAME_SANDBOX}" allowfullscreen=""></iframe>')


def test_extract_hostile_page():
    proxy = "https://wsrv.nl/?url={url}&w=1600"
    art = m.extract_article(HOSTILE_PAGE.encode(), ARTICLE, proxy)
    c = art["content"]
    allowed_here = {"<iframe"}  # exactly one, rebuilt by us (checked below)
    for bad in [b for b in FORBIDDEN if b not in allowed_here] + ["onclick", "onmouseover", "t.png",
                                                                 "autoplay", "allow-top-navigation"]:
        assert bad not in c.lower(), f"{bad!r} survived: {c}"
    assert 'src="https://wsrv.nl/?url=https%3A%2F%2Fimg.example.com%2Fa.jpg&amp;w=1600"' in c, c
    assert c.count("<img") == 1, c  # javascript:/data: images dropped
    # Players: YouTube rebuilt from its ID; the look-alike host and javascript: are not embedded.
    assert c.count("<iframe") == 1 and YT_IFRAME in c, c
    assert '<a href="https://www.youtube.com/watch?v=abcDEF12345" rel="noopener noreferrer nofollow">▶ 视频（YouTube）</a>' in c
    assert "▶ 嵌入内容（www.youtube.com.evil.example）" in c
    assert '<a href="https://x.com/i/status/123456789" rel="noopener noreferrer nofollow">▶ X 帖子</a>' in c
    # Files from arbitrary hosts are linked, never embedded.
    assert '<a href="https://v.example.com/clip.mp4" rel="noopener noreferrer nofollow">▶ 视频</a>' in c
    assert '<a href="https://v.example.com/live/index.m3u8" rel="noopener noreferrer nofollow">▶ 视频</a>' in c
    assert '<a href="https://a.example.com/pod.mp3" rel="noopener noreferrer nofollow">▶ 音频</a>' in c
    assert '<a href="https://o.example.com/x.swf" rel="noopener noreferrer nofollow">▶ 嵌入内容（o.example.com）</a>' in c
    assert "data:" not in c and "<object" not in c
    assert "MEDIA" not in c  # every placeholder was replaced
    assert 'href="https://www.example.com/articles/tech/1.htm"' in c
    assert art["source"] == "S" and art["title"] == "T"
    # Hotlink mode keeps the original URL.
    art2 = m.extract_article(HOSTILE_PAGE.encode(), ARTICLE, "")
    assert 'src="https://img.example.com/a.jpg"' in art2["content"]


def test_previous_feed_round_trips():
    """The published feed is the only state: reading it back and rebuilding must
    give byte-identical output, or every run would redeploy."""
    art = m.extract_article(HOSTILE_PAGE.encode(), ARTICLE, m.DEFAULT_IMAGE_PROXY)
    items = [
        {"id": "9", "section": "tech", "url": ARTICLE, "title": "标题 & <x>", "pub": int(time.time()),
         "source": art["source"], "summary": art["summary"], "content": art["content"]},
        {"id": "7", "section": "science", "url": "https://www.example.com/articles/science/7.htm",
         "title": "t2", "pub": int(time.time()) - 60, "source": "", "summary": "", "content": "<p>x</p>"},
    ]
    first = m.build_feed(items, title="t", link="https://x.example/", self_url="https://s.example/all.xml")
    m.log = m.warn = lambda msg: None  # expected messages; keep CI annotations clean
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "all.xml"
        path.write_bytes(first)
        known, raw = m.load_previous(str(path))
        assert raw == first
        assert set(known) == {"9", "7"} and known["9"]["section"] == "tech"
        again = sorted(known.values(), key=lambda v: (v["pub"], v["id"]), reverse=True)
        second = m.build_feed(again, title="t", link="https://x.example/", self_url="https://s.example/all.xml")
        assert first == second, "feed does not round-trip"
        assert m.load_previous(str(Path(d) / "missing.xml")) == ({}, None)
        path.write_bytes(b'<!DOCTYPE x [<!ENTITY a "b">]><rss/>')
        assert m.load_previous(str(path)) == ({}, None)


def test_sanitizer_is_deterministic_across_processes():
    import subprocess
    import sys
    code = ("import build as m; m.set_source('example.com'); "
            "print(m.extract_article(open(0, 'rb').read(), 'https://www.example.com/articles/tech/9.htm', "
            "m.DEFAULT_IMAGE_PROXY)['content'])")
    outs = {subprocess.run([sys.executable, "-c", code], input=HOSTILE_PAGE.encode(), capture_output=True,
                           check=True, cwd=Path(__file__).parent).stdout for _ in range(6)}
    assert len(outs) == 1, "sanitised output differs between processes"
    assert b'loading="lazy" referrerpolicy="no-referrer"' in outs.pop()


def test_output_sanitizer_rejects_foreign_players():
    O = m.OUTPUT_SANITIZER.clean
    for hostile in [
        '<iframe src="https://evil.example/x" onload="alert(1)"></iframe>',
        '<iframe src="https://www.youtube.com/embed/abcDEF12345?autoplay=1"></iframe>',
        '<iframe src="https://www.youtube.com/embed/abcDEF12345" sandbox="allow-top-navigation"></iframe>',
        '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
        '<video src="javascript:alert(1)" autoplay onplay="x()"></video>',
    ]:
        out = O(hostile).lower()
        for bad in ["evil", "autoplay", "onload", "onplay", "javascript:", "srcdoc", "<script",
                    "allow-top-navigation", "<video"]:
            assert bad not in out, f"{bad!r} survived: {out}"
    # Our own players pass through unchanged (apart from rel on links).
    assert YT_IFRAME in O(m.media_html("https://www.youtube.com/embed/abcDEF12345"))


def test_classify_media():
    c = m.classify_media
    assert c("https://youtu.be/abcDEF12345")["iframe"] == "https://www.youtube.com/embed/abcDEF12345"
    assert c("https://www.youtube-nocookie.com/embed/abcDEF12345")["link"] == "https://www.youtube.com/watch?v=abcDEF12345"
    assert c("https://player.vimeo.com/video/123")["iframe"] == "https://player.vimeo.com/video/123"
    assert c("https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ&page=1")["iframe"] == \
        "https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ&autoplay=0"
    assert "iframe" not in c("https://www.youtube.com/embed/short")  # bad ID: link only
    assert "iframe" not in c("https://youtube.com.evil.example/embed/abcDEF12345")
    assert c("https://platform.twitter.com/embed/Tweet.html?id=42")["link"] == "https://x.com/i/status/42"
    # Unknown sources: labelled link only, never a player.
    for src, tag, label in [
        ("https://cdn.example.com/a.MP4?x=1", "iframe", "视频"),
        ("https://cdn.example.com/live.m3u8", "video", "视频"),
        ("https://cdn.example.com/pod.mp3", "iframe", "音频"),
        ("https://cdn.example.com/play?id=1", "audio", "音频"),
        ("https://x.example/y", "object", "嵌入内容（x.example）"),
    ]:
        d = c(src, tag)
        assert d == {"label": label, "link": src}, (src, tag, d)
    assert c("javascript:alert(1)") is None and c("data:text/html,x") is None
    for d in (c("https://youtu.be/abcDEF12345"), c("https://player.vimeo.com/video/9"),
              c("https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ")):
        assert m.EMBED_SRC_RE.match(d["iframe"]), d


def test_old_media_links_are_upgraded():
    old = ('<p>x</p><p><a href="https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ&amp;page=1" '
           'rel="noopener noreferrer nofollow">▶ 视频：https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ&amp;page=1</a></p>')
    new = m.OUTPUT_SANITIZER.clean(m.upgrade_media_links(old))
    assert '<iframe src="https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ&amp;autoplay=0"' in new, new
    assert "▶ 视频（哔哩哔哩）" in new and "视频：" not in new
    assert m.upgrade_media_links(new) == new  # already-upgraded content is left alone


def test_fetch_retries_only_transient_errors_and_falls_back():
    import http.client
    import urllib.error
    calls = []
    saved = m._fetch_once, m.RETRY_DELAYS, m.warn
    m.RETRY_DELAYS, m.warn = (0, 0), (lambda msg: None)

    def expect_raise(exc):
        try:
            m.fetch("https://a.example/")
        except exc:
            return
        raise AssertionError(f"expected {exc.__name__}")

    try:
        def flaky(url, max_bytes):
            calls.append(url)
            if len(calls) < 3:
                raise http.client.RemoteDisconnected("closed")
            return b"ok"
        m._fetch_once = flaky
        assert m.fetch("https://a.example/") == b"ok" and len(calls) == 3

        for exc, tries in [(ConnectionResetError(), 3),                                   # gives up after 3
                           (urllib.error.HTTPError("u", 503, "busy", {}, None), 3),       # 5xx retried
                           (urllib.error.HTTPError("u", 404, "missing", {}, None), 1),    # 404 not retried
                           (ValueError("refusing non-public address"), 1)]:               # refusals not retried
            calls.clear()

            def failing(url, max_bytes, exc=exc):
                calls.append(url)
                raise exc
            m._fetch_once = failing
            expect_raise(type(exc))
            assert len(calls) == tries, (exc, calls)

        calls.clear()

        def first_address_down(url, max_bytes):
            calls.append(url)
            if url == m.SOURCE_FEEDS[0]:
                raise http.client.RemoteDisconnected("closed")
            return (b"<rss><channel><item><title>t</title>"
                    b"<link>https://www.example.com/articles/tech/5.htm</link></item></channel></rss>")
        m._fetch_once = first_address_down
        assert [i["id"] for i in m.read_source_feed()] == ["5"]
        assert calls == [m.SOURCE_FEEDS[0]] * 3 + [m.SOURCE_FEEDS[1]], calls
    finally:
        m._fetch_once, m.RETRY_DELAYS, m.warn = saved


def test_source_domain_validation():
    for bad in ["", "localhost", "example.com/x", "https://example.com", "a b.com"]:
        try:
            m.set_source(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted bad domain {bad!r}")
    m.set_source("example.com")


def test_url_guard():
    for bad in ["file:///etc/passwd", "http://127.0.0.1/", "http://169.254.169.254/latest/",
                "http://10.0.0.1/", "http://[::1]/", "ftp://example.com/x"]:
        try:
            m._check_public_url(bad)
        except ValueError:
            continue
        raise AssertionError(f"URL guard allowed {bad}")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("pass", name)
