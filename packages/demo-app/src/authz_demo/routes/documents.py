"""Documents by classification: read, edit (update) and delete, each decided by the PDP."""

from fastapi import APIRouter, Request
from starlette.responses import RedirectResponse, Response

from authz_demo.content import Document
from authz_demo.routes.auth import SessionForm
from authz_demo.web import demo, page
from authz_pep import Pep

BODY_LIMIT = 4000


def _document(request: Request, doc_id: str) -> Document | None:
    doc = demo(request).content.documents.get(doc_id)
    return None if doc is None or doc.deleted else doc


def build(pep: Pep) -> APIRouter:
    """Document routes; each POST returns to its GET confirmation page after a step-up."""
    router = APIRouter(prefix="/documents")
    edit_page = "/documents/{doc_id}/edit"
    delete_page = "/documents/{doc_id}/delete"
    missing = "No such document."

    @router.get("/{doc_id}", dependencies=[pep.protect("read", "document", id_param="doc_id")])
    async def read_document(request: Request, doc_id: str) -> Response:
        doc = _document(request, doc_id)
        if doc is None:
            return page(request, "error.html", 404, message=missing)
        return page(request, "document.html", doc=doc)

    @router.get("/{doc_id}/edit", dependencies=[pep.protect("update", "document", id_param="doc_id")])
    async def edit_form(request: Request, doc_id: str) -> Response:
        doc = _document(request, doc_id)
        if doc is None:
            return page(request, "error.html", 404, message=missing)
        return page(request, "document_edit.html", doc=doc)

    @router.post(
        "/{doc_id}/edit",
        dependencies=[pep.protect("update", "document", id_param="doc_id", confirm=edit_page)],
    )
    async def save(request: Request, doc_id: str, form: SessionForm) -> Response:
        doc = _document(request, doc_id)
        if doc is None:
            return page(request, "error.html", 404, message=missing)
        doc.body = form.get("body", "")[:BODY_LIMIT]
        return RedirectResponse(f"/documents/{doc_id}", status_code=303)

    @router.get("/{doc_id}/delete", dependencies=[pep.protect("delete", "document", id_param="doc_id")])
    async def delete_form(request: Request, doc_id: str) -> Response:
        doc = _document(request, doc_id)
        if doc is None:
            return page(request, "error.html", 404, message=missing)
        return page(
            request,
            "confirm.html",
            title=f"Delete {doc.title}?",
            details=[("Document", doc_id)],
            action=f"/documents/{doc_id}/delete",
            button="Delete",
        )

    @router.post(
        "/{doc_id}/delete",
        dependencies=[pep.protect("delete", "document", id_param="doc_id", confirm=delete_page)],
    )
    async def delete(request: Request, doc_id: str, _form: SessionForm) -> Response:
        doc = _document(request, doc_id)
        if doc is None:
            return page(request, "error.html", 404, message=missing)
        doc.deleted = True
        return RedirectResponse("/", status_code=303)

    return router
