"""The page in a real browser. It says more about itself than the client of the other tests does, and it decides what may run."""
import os
import threading
import time

import pytest
import uvicorn
from test_learned import closed, reads, shown  # noqa: F401 - the other tests use it too

from analyst.page import make_app

playwright = pytest.importorskip("playwright.sync_api", reason="a job on GitHub does this, and it needs Playwright")


@pytest.fixture(scope="module")
def browser():
    with playwright.sync_playwright() as program:
        try:
            one = program.chromium.launch()
        except playwright.Error:
            try:
                one = program.chromium.launch(channel="chrome")          # GitHub's computers already have this one
            except playwright.Error:
                if "GITHUB_ACTIONS" in os.environ:
                    raise
                pytest.skip("Playwright has no browser here")
        yield one
        one.close()


@pytest.fixture
def address(shown):  # noqa: F811
    server = uvicorn.Server(uvicorn.Config(make_app([shown.folder], shown.folder / "company", reads("goes on")), port=0, log_level="warning"))
    thread = threading.Thread(target=server.run)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    yield f"http://localhost:{server.servers[0].sockets[0].getsockname()[1]}"
    server.should_exit = True
    thread.join()


@pytest.fixture
def tab(browser):
    tab = browser.new_page()
    tab.set_default_timeout(15_000)
    yield tab
    tab.close()


def test_a_person_decides_and_the_program_learns(shown, address, tab):  # noqa: F811
    tab.goto(address)
    tab.click("a[href='/alert/first']")
    tab.fill("textarea[name=note]", "The weather widget. It asks all the time.")
    tab.click("button:has-text('It is harmless')")
    tab.wait_for_selector("text=This is how the program has understood your note.")
    tab.click("form[action='/alert/first/again'] button")
    tab.wait_for_selector("text=If the same happens again, it will be closed.")
    assert closed(shown) >= {"weekly-scan"}
    tab.goto(f"{address}/learned")
    tab.click("form[action='/alert/first/ask'] button")
    tab.wait_for_selector("text=You said that it is harmless.")
    assert closed(shown) == {"weekly-scan"}


def test_a_person_says_that_it_is_an_attack(shown, address, tab):  # noqa: F811
    tab.goto(f"{address}/alert/same")
    tab.click("button:has-text('It is an attack')")
    tab.wait_for_selector("text=You said that it is an attack.")
    tab.goto(f"{address}/learned")
    tab.click("button:has-text('It is clean again')")
    tab.wait_for_url(f"{address}/learned")
    assert not tab.query_selector("button:has-text('It is clean again')")


def test_another_website_decides_nothing(shown, address, tab, tmp_path):  # noqa: F811
    """A page from somewhere else, which clicks on the button as soon as somebody opens it."""
    page = tmp_path / "evil.html"
    page.write_text(f'<form method="post" action="{address}/alert/first"><button name="says" value="harmless">x</button></form><script>document.querySelector("button").click()</script>', encoding="utf-8")
    tab.goto(page.as_uri())
    tab.wait_for_selector("text=Only this page can save a decision.")
    assert "What do you say?" in shown.read("first")
