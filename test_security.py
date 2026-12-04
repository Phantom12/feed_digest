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
    "<meta", "<link", "<base", 'height="100%',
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
<iframe src="//www.youtube.com/embed/abc_123"></iframe>
<p><a href="/articles/tech/1.htm" onmouseover="x()">rel</a></p>
<div style="position:fixed">x</div></div></body></html>"""


def test_extract_hostile_page():
    proxy = "https://wsrv.nl/?url={url}&w=1600"
    art = m.extract_article(HOSTILE_PAGE.encode(), ARTICLE, proxy)
    c = art["content"]
    for bad in FORBIDDEN + ["onclick", "onmouseover", "t.png"]:
        assert bad not in c.lower(), f"{bad!r} survived: {c}"
    assert 'src="https://wsrv.nl/?url=https%3A%2F%2Fimg.example.com%2Fa.jpg&amp;w=1600"' in c, c
    assert c.count("<img") == 1, c  # javascript:/data: images dropped
    assert 'href="https://www.youtube.com/watch?v=abc_123"' in c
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
