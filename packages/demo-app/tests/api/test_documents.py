"""The document write flows (Module 9 coverage gap): edit and delete behind their confirmation pages, the
body limit, a deleted document disappearing, and 404 for an unknown id after the PEP allowed the action."""

from demo_harness import Demo

from authz_demo.web import Demo as Container


def documents(demo: Demo) -> Container:
    container: Container = demo.app.state.demo
    return container


async def test_an_owner_edits_a_document_through_its_form(demo: Demo) -> None:
    await demo.login("alice")
    form = await demo.http.get("/documents/fin-042/edit")
    assert form.status_code == 200
    assert 'action="/documents/fin-042/edit"' in form.text
    too_large = await demo.http.post(
        "/documents/fin-042/edit", data={"csrf": demo.csrf(), "body": "x" * 20_000}
    )
    assert too_large.status_code == 413  # the form limit refuses before the handler
    saved = await demo.http.post("/documents/fin-042/edit", data={"csrf": demo.csrf(), "body": "x" * 4500})
    assert (saved.status_code, saved.headers["location"]) == (303, "/documents/fin-042")
    assert documents(demo).content.documents["fin-042"].body == "x" * 4000  # cut to BODY_LIMIT
    assert demo.platform.authorize[-1]["action"] == "update"


async def test_an_owner_deletes_a_document_after_the_confirmation_page(demo: Demo) -> None:
    await demo.login("alice")
    confirm = await demo.http.get("/documents/fin-042/delete")
    assert (confirm.status_code, "Delete" in confirm.text) == (200, True)
    deleted = await demo.http.post("/documents/fin-042/delete", data={"csrf": demo.csrf()})
    assert (deleted.status_code, deleted.headers["location"]) == (303, "/")
    assert documents(demo).content.documents["fin-042"].deleted
    assert demo.platform.authorize[-1]["action"] == "delete"
    for path in ("/documents/fin-042", "/documents/fin-042/edit", "/documents/fin-042/delete"):
        gone = await demo.http.get(path)
        assert gone.status_code == 404, path
    again = await demo.http.post("/documents/fin-042/delete", data={"csrf": demo.csrf()})
    assert again.status_code == 404


async def test_an_unknown_document_is_404_after_an_allow(demo: Demo) -> None:
    await demo.login("alice")
    for method, path in [
        ("GET", "/documents/nope"),
        ("GET", "/documents/nope/edit"),
        ("POST", "/documents/nope/edit"),
        ("GET", "/documents/nope/delete"),
    ]:
        response = await demo.http.request(
            method, path, data={"csrf": demo.csrf()} if method == "POST" else None
        )
        assert response.status_code == 404, (method, path)


async def test_a_post_without_the_csrf_token_never_reaches_the_document(demo: Demo) -> None:
    await demo.login("alice")
    before = documents(demo).content.documents["fin-042"].body
    refused = await demo.http.post("/documents/fin-042/edit", data={"body": "forged"})
    assert refused.status_code in (400, 403)
    assert documents(demo).content.documents["fin-042"].body == before
