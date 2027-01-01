"""The Phishing email view: reading hostile messages, and keeping the recipient out of everything that leaves."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from email.message import EmailMessage
from email.policy import SMTP
from urllib.parse import quote

import pytest
from test_standalone import PAGE, page  # noqa: F401  (page is a fixture)

pytestmark = pytest.mark.e2e
JANE = "jane.doe@victim.example"
READ = """async b64 => { const m = await phRead(atob(b64)); return Object.assign(m, {summary: phSummary(m, m.items.filter(i => i.on))}); }"""


def read(pg, raw):
    if not pg.url.startswith("file:"):
        pg.goto(PAGE + "#phish")
    raw = raw if isinstance(raw, bytes) else raw.as_bytes() if isinstance(raw, EmailMessage) else raw.encode()
    return pg.evaluate(READ, base64.b64encode(raw).decode())


def message(html="", text="Hello", **headers):
    m = EmailMessage(policy=SMTP)
    m["From"] = headers.pop("sender", "Ann <ann@sender.test>")
    m["To"] = headers.pop("to", f"Jane Doe <{JANE}>")
    m["Subject"] = headers.pop("subject", "Hi")
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    return m


def on(m, kind=None):
    return [i["ioc"]["value"] for i in m["items"] if i["on"] and kind in (None, i["ioc"]["type"])]


def said(m):
    return " ".join(f["text"] for f in m["findings"])


def test_from_the_sample_to_triage(page):  # noqa: F811
    page.goto(PAGE + "#phish")
    page.click("#eml-demo")
    page.wait_for_selector("#eml-out:not([hidden])")
    assert page.asked == []  # no picture, link or source is loaded
    assert "recipient\u2019s own organisation" in page.inner_text("#eml-find") and "portal.example.com but goes to" in page.inner_text("#eml-find")
    assert "jane" not in page.inner_text("#eml-table").lower()
    page.evaluate("window.copy = t => { window.COPIED = t; }")
    page.click("#eml-copy")
    copied = page.evaluate("window.COPIED")
    assert "jane" not in copied.lower() and "http" not in copied and "update-check[.]cdn-delivery[.]test" in copied
    kept = page.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])")
    assert "cdn-delivery" not in kept and "jane" not in kept  # nothing of the message is stored
    page.click("#eml-run")
    page.wait_for_function("TR.results.length > 0")
    assert "http://update-check.cdn-delivery.test/payload/inv_2291.exe" in [r["ioc"] for r in page.evaluate("TR.results")]
    page.goto(PAGE + "#phish")
    page.reload()
    assert not page.is_visible("#eml-out")


def test_it_reads_messages_as_python_does(page):  # noqa: F811
    blob = bytes(range(256)) * 20
    for subject, name, charset in (("Plain", "a.bin", "utf-8"), ("Zażółć gęślą jaźń " * 6, "факту́ра за декабрь 2026 год.pdf", "utf-8"),
                                   ("Ünïcödé €", "naïve file (1);x=\"y\".txt", "iso-8859-15"), ("日本語の件名です" * 5, "請求書.zip", "iso-2022-jp")):
        m = message(subject=subject, sender=f"{subject[:20]} <ann@sender.test>")
        body = f"{subject} https://link.test/{quote(subject[:5])}?a=1 " + "long line " * 40
        m.set_content(body, charset=charset, cte="base64" if charset == "iso-2022-jp" else "quoted-printable")
        m.add_attachment(blob, maintype="application", subtype="octet-stream", filename=name)
        for policy in (SMTP, SMTP.clone(linesep="\n")):
            got = read(page, m.as_bytes(policy=policy))
            assert got["subject"].strip() == subject.strip()
            f, = got["files"]
            assert (f["name"], f["size"]) == (name, len(blob))
            assert f["sha256"] == hashlib.sha256(blob).hexdigest() and f["md5"] == hashlib.md5(blob).hexdigest()
            assert on(got, "url") == [f"https://link.test/{quote(subject[:5])}?a=1"]


def test_md5_of_a_binary_file_in_the_lab(page):  # noqa: F811
    page.goto(PAGE + "#lab")
    blob = b"MZ\x90\x00\x03\xff\xfe"
    page.set_input_files("#hs-file", {"name": "a.bin", "mimeType": "application/octet-stream", "buffer": blob})
    page.wait_for_function("/MD5/.test(document.querySelector('#hs-file-out').textContent)")
    assert hashlib.md5(blob).hexdigest() in page.inner_text("#hs-file-out")
    assert page.evaluate("md5('é')") == hashlib.md5("é".encode()).hexdigest()  # text stays UTF-8


def test_sender_checks(page):  # noqa: F811
    bad = "mx.victim.example; spf=pass smtp.mailfrom=bulk.test; dkim=none; dmarc=fail (p=NONE) header.from=victim.example"
    m = read(page, message(sender="CEO <ceo@victim.example>", Reply_To="ceo@vict1m.example", Authentication_Results=bad))
    assert "own organisation, but the check failed: DMARC says fail" in said(m) and "Answers go to another domain" in said(m)
    assert "ceo@victim.example" not in on(m) and "ceo@vict1m.example" in on(m)

    ok = "spf=pass (sender IP is 45.83.64.1) smtp.mailfrom=sender.test; dkim=pass header.d=sender.test;dmarc=pass action=none header.from=sender.test"
    m = read(page, message(Authentication_Results=ok))
    assert m["findings"] == [] and m["sender"] == "45.83.64.1" and m["auth"]["by"] == ""

    broken = read(page, message(Authentication_Results="mx.victim.example; spf=pass smtp.mailfrom=sender.test; dmarc=permerror header.from=sender.test"))
    assert "forged" not in said(broken) and "not proven: DMARC says permerror" in said(broken)  # a broken record is not a forged sender

    # the sender can add a result of its own: only the top one, from your own server, counts
    raw = f"Authentication-Results: mx.victim.example; dmarc=fail header.from=bank.test\r\nAuthentication-Results: evil.test; dmarc=pass header.from=bank.test\r\nFrom: a@bank.test\r\nTo: {JANE}\r\n\r\nx"
    assert "DMARC says fail" in said(read(page, raw))
    assert "No SPF, DKIM or DMARC" in said(read(page, f"From: a@bank.test\r\nTo: {JANE}\r\n\r\nx"))


def test_the_name_cannot_pose_as_the_address(page):  # noqa: F811
    m = read(page, f'From: "support@bank.test" <x@evil.test>\r\nTo: {JANE}\r\n\r\nx')
    assert m["from"]["addr"] == "x@evil.test" and "shows another address (support@bank.test)" in said(m)
    hidden = base64.b64encode(b"Bank <support@bank.test>").decode()
    assert read(page, f"From: =?utf-8?B?{hidden}?= <x@evil.test>\r\nTo: {JANE}\r\n\r\nx")["from"]["domain"] == "evil.test"
    assert "more than one From" in said(read(page, f"From: a@bank.test\r\nFrom: x@evil.test\r\nTo: {JANE}\r\n\r\nx"))


def test_the_server_that_delivered_it(page):  # noqa: F811
    raw = ("Received: from a.mail.victim.example (a.mail.victim.example [45.10.10.10]) by b.mail.victim.example; Thu, 31 Dec 2026 10:00:09 +0000\r\n"
           "Received: from 9.9.9.9 (unknown [45.83.64.1]) by mx.victim.example for <" + JANE + ">; Thu, 31 Dec 2026 11:00:00 +0100\r\n"
           "Received: from made.up (made.up [45.1.1.1]) by made.up; Wed, 30 Dec 2026 10:00:00 +0000\r\nFrom: a@b.test\r\n\r\nx")
    m = read(page, raw)
    assert m["sender"] == "45.83.64.1" and [h["ip"] for h in m["hops"]] == ["45.1.1.1", "45.83.64.1", "45.10.10.10"]
    assert m["hops"][2]["wait"] == 9 and m["who"] == [JANE]


@pytest.mark.parametrize("link", [
    "https://evil.test/p?u=" + JANE, "https://evil.test/p?u=" + quote(quote(JANE, safe=""), safe=""), "https://evil.test/p#" + base64.b64encode(JANE.encode()).decode(),
    "https://evil.test/p?d=" + base64.urlsafe_b64encode(json.dumps({"id": 1, "mail": JANE}).encode()).decode().rstrip("="),
    "https://evil.test/p/" + base64.b64encode(JANE.encode()).decode() + "/x", "https://evil.test/p?h=" + JANE.encode().hex(),
    f"https://{JANE}@evil.test/p", "https://evil.test/p?name=jane.doe",
])
def test_the_recipient_never_goes_along(page, link):  # noqa: F811
    m = read(page, message(f'<a href="{link}">Open</a>', text="See the HTML part"))
    url, = on(m, "url")
    assert url in ("https://evil.test/p", "https://evil.test/p/") and "jane" not in m["summary"].lower()


def test_other_ways_the_recipient_could_slip_through(page):  # noqa: F811
    m = read(page, message(subject=f"For {JANE}", Return_Path="<bounce+jane.doe=victim.example@mailer.test>"))
    assert not any("jane" in v for v in on(m)) and "mailer.test" in on(m) and "jane.doe" not in m["summary"]
    assert on(read(page, message('<a href="https://evil.test/a?id=123&b=2">x</a>', text="-")), "url") == ["https://evil.test/a?id=123&b=2"]


def test_links(page):  # noqa: F811
    inner = quote("https://evil.test/x?a=1", safe="")
    html = f"""<a href="https://eur01.safelinks.protection.outlook.com/?url={inner}&data=05%7C{quote(JANE)}">https://www.bank.test/login</a>
      <a href="https://urldefense.proofpoint.com/v2/url?u=https-3A__two.test_a-3Fb&d=x">2</a>
      <a href="https://urldefense.com/v3/__https:/three.test/a*b*__;Iz8!!abc!def$">3</a>
      <a href="https://www.google.com/url?q=https%3A%2F%2Ffour.test%2F&sa=D">4</a>
      <a href="
        ht
tps://five.test/">5</a><a href="mailto:a@b.test">m</a><a href="/relative">r</a><a href="data:text/html,hi">d</a>
      <a href="http://45.83.64.9/x">invoice.zip</a><img src="https://pixel.test/o.gif"><a href="https://intranet.victim.example/">own</a>"""
    m = read(page, message(html, text="-"))
    got = {i["ioc"]["value"]: i for i in m["items"] if i["ioc"]["type"] == "url"}
    assert {"https://evil.test/x?a=1", "https://two.test/a?b", "https://three.test/a#b?", "https://four.test/", "https://five.test/", "http://45.83.64.9/x"} <= set(on(m))
    assert "Microsoft Safe Links" in got["https://evil.test/x?a=1"]["where"]
    assert not got["https://pixel.test/o.gif"]["on"] and not got["https://intranet.victim.example/"]["on"]
    assert "shows www.bank.test but goes to evil.test" in said(m) and "data:" in said(m) and "bare address" in said(m) and "shows invoice" not in said(m)


def test_an_old_encoding_does_not_hide_the_links(page):  # noqa: F811
    head = b'From: a@b.test\r\nContent-Type: text/html; charset="utf-7"\r\n\r\n'
    raw = head + b'+ADw-a href="https://old.test/x?a=1+-1"+AD4-' + "Zażółć".encode("utf-7") + b"+ADw-/a+AD4-"
    m = read(page, raw)
    assert on(m, "url") == ["https://old.test/x?a=1+1"] and "Zażółć" in m["items"][-2]["where"]


def test_raw_and_damaged_text_stays_readable(page):  # noqa: F811
    for subject in ("perfect day’s insurance\u00a0", "Plan 𝐠", "Crème"):  # the last byte looks like a blank
        assert read(page, f"From: a@b.test\r\nSubject: {subject}\r\n\r\nx")["subject"].strip() == subject.strip()
    body = ("It’s fine. " * 60).encode() + b"\xff"
    assert read(page, b"From: a@b.test\r\nSubject: " + body[:600] + b"\r\n\r\nx")["subject"].startswith("It’s fine.")
    assert read(page, b"From: a@b.test\r\nSubject: Cr\xe8me\r\n\r\nx")["subject"] == "Crème"


def test_a_disguised_address_is_shown_as_it_really_is(page):  # noqa: F811
    m = read(page, message('<a href="http://010036057340/a">x</a><a href="http://2997024026/b">y</a>', text="-"))
    assert {"http://64.120.94.224/a", "http://178.162.245.26/b"} <= set(on(m)) and "bare address" in said(m)


def test_attachments(page):  # noqa: F811
    def zipped(*names):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for n in names:
                z.writestr(n, "x")
        return b.getvalue()

    locked = bytearray(zipped("a.txt"))
    locked[locked.index(b"PK\x01\x02") + 8] |= 1
    m = message()
    for name, data in {"Invoice.pdf.exe": b"MZ1", "photo.jpg": b"MZ2", "docs.zip": zipped("read.txt", "run/evil.js"), "safe.zip": bytes(locked),
                       "plan.docx": zipped("word/vbaProject.bin"), "scan.pdf": b"%PDF-1.7", "x\u202efdp.exe": b"MZ3",
                       "page.htm": b'<form action="https://steal.test/p"></form><script>location="https://next.test/q"</script>'}.items():
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    m = read(page, m)
    why = {f["name"]: " ".join(f["why"]) for f in m["files"]}
    assert "double file ending" in why["Invoice.pdf.exe"] and "it is a Windows program" in why["photo.jpg"]
    assert "run/evil.js" in why["docs.zip"] and "password protected" in why["safe.zip"] and "macros" in why["plan.docx"]
    assert why["scan.pdf"] == "" and "turn text around" in why["x\u202efdp.exe"]
    assert {"https://steal.test/p", "https://next.test/q"} <= set(on(m)) and "form in the message" in said(m)


def test_a_forwarded_email_opens_on_its_own(page):  # noqa: F811
    inner = message('<a href="https://evil.test/">x</a>', subject="Inner mail", sender="x@evil.test")
    outer = message(subject="FW: look", sender=f"Jane <{JANE}>", to="soc@victim.example")
    outer.add_attachment(inner)
    page.goto(PAGE + "#phish")
    page.set_input_files("#eml-file", {"name": "r.eml", "mimeType": "message/rfc822", "buffer": outer.as_bytes()})
    page.click("text=Open the attached email: Inner mail")
    page.wait_for_function("/Inner mail/.test(document.querySelector('#eml-head').textContent)")
    assert "https://evil.test/" in page.inner_text("#eml-table")
    page.click("text=Back to the outer email")
    page.wait_for_function("/FW: look/.test(document.querySelector('#eml-head').textContent)")


def test_markup_in_a_message_stays_text(page):  # noqa: F811
    x = '<img src=x onerror="window.PWNED=1">'
    raw = (f"From: {x} <a@evil.test>\r\nTo: {JANE}\r\nSubject: {x}\r\nDate: {x}\r\nReceived: from {x} by {x}; x\r\n"
           f"Authentication-Results: {x}; spf={x} smtp.mailfrom={x}\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n"
           f"<script>window.PWNED=1</script>{x}<a href='https://evil.test/{x}'>{x}</a><svg onload='window.PWNED=1'>\r\n"
           f"--b\r\nContent-Disposition: attachment; filename*=utf-8''{quote(x)}.js\r\n\r\nx\r\n--b--")
    page.goto(PAGE + "#phish")
    page.fill("#eml-in", raw)
    page.click("#eml-read")
    page.wait_for_selector("#eml-out:not([hidden])")
    page.wait_for_timeout(300)
    assert page.evaluate("window.PWNED") is None and page.locator("#v-phish img").count() == 0 and page.asked == []
    summary = read(page, raw)["summary"]
    assert "<img" not in summary and all(line.count(" | ") == 2 for line in summary.splitlines() if line.startswith("| `"))


def test_broken_and_unsupported_files_get_a_reason(page):  # noqa: F811
    page.goto(PAGE + "#phish")
    for data, reason in ((b"\xd0\xcf\x11\xe0rest", "Outlook .msg"), (b"just some text", "no mail headers"), (b"", "no mail headers")):
        page.set_input_files("#eml-file", {"name": "x", "mimeType": "", "buffer": data})
        page.wait_for_function("r => document.querySelector('#eml-err').textContent.includes(r)", arg=reason)
        assert not page.is_visible("#eml-out")
        page.click("#eml-clear")
    deep = "From: a@b.test\r\n" + "".join(f"Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n" for i in range(60)) + "\r\nhttps://deep.test/"
    assert "Not all of them were read" in said(read(page, deep))
    assert read(page, "From: a@b.test\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\ncut off https://cut.test/x")["items"]
    hidden = read(page, "From: a@b.test\r\nContent-Type: multipart/mixed; boundary=b_\r\n\r\n--b\r\n\r\n<a href='https://hid.test/x'>y</a>\r\n--b--")
    assert "https://hid.test/x" in on(hidden) and "put together wrongly" in said(hidden)
    quote_left_open = ('From: a@b.test\r\nContent-Type: multipart/mixed;\r\n\tboundary="b1\r\n\r\n--b1\r\nContent-Type: text/htm\r\n'
                       'Content-Disposition: inline; filename="Email.htm\r\n\r\n<a href="https://open.test/x">y</a>\r\n--b1--')
    m = read(page, quote_left_open)
    assert [f["name"] for f in m["files"]] == ["Email.htm"] and "https://open.test/x" in on(m)
    assert on(read(page, "Content-Type: text/plain\r\n\r\nhttps://few.test/x"), "url") == ["https://few.test/x"]
    assert on(read(page, "From: a@b.test\r\nContent-Type: text\r\n\r\nhttps://t.test/x"), "url") == ["https://t.test/x"]
    assert read(page, "From: a@b.test\r\nContent-Type: text/html\r\n\r\n")["links"] == []
    assert read(page, "From: a@b.test\r\nContent-Type: text/plain; charset=nonsense\r\nContent-Transfer-Encoding: base64\r\n\r\n%%%")["files"] == []


def test_a_calendar_invite_is_searched_too(page):  # noqa: F811
    m = message()
    m.add_attachment("BEGIN:VCALENDAR\nLOCATION:https://meet.evil.test/j\nEND:VCALENDAR", subtype="calendar", filename="invite.ics")
    assert "https://meet.evil.test/j" in on(read(page, m))


def test_input_made_to_stall_the_page_does_not(page):  # noqa: F811
    page.set_default_timeout(15_000)
    end = "\r\nTo: a@b.test\r\n\r\nx"
    for raw in ("From: " + "(" * 200_000 + end, "From: " + '"\\' * 100_000 + end, "Authentication-Results: " + "x;(" * 60_000 + end,
                "From: a@b.test\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + " " * 300_000 + "x"):
        page.goto(PAGE + "#phish")
        page.evaluate("window.T = performance.now()")
        read(page, raw)
        assert page.evaluate("performance.now() - window.T") < 5_000
