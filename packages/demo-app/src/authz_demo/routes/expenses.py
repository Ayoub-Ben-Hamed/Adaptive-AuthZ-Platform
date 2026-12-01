"""Expenses and the reimbursement payout, the portal's money transfer (``approve`` on ``expense``)."""

from fastapi import APIRouter, BackgroundTasks, Request
from starlette.responses import RedirectResponse, Response

from authz_demo.content import PayoutError
from authz_demo.routes.auth import CurrentSession, SessionForm
from authz_demo.web import demo, page, record_completed_action
from authz_pep import Pep


def build(pep: Pep) -> APIRouter:
    """Read an expense; confirm and execute its payout."""
    router = APIRouter(prefix="/expenses")
    pay_page = "/expenses/{expense_id}/pay"
    missing = "No such expense."

    @router.get("/{expense_id}", dependencies=[pep.protect("read", "expense", id_param="expense_id")])
    async def read_expense(request: Request, expense_id: str) -> Response:
        expense = demo(request).content.expenses.get(expense_id)
        if expense is None:
            return page(request, "error.html", 404, message=missing)
        return page(request, "expense.html", expense=expense)

    @router.get("/{expense_id}/pay", dependencies=[pep.protect("approve", "expense", id_param="expense_id")])
    async def confirm_payout(request: Request, expense_id: str) -> Response:
        expense = demo(request).content.expenses.get(expense_id)
        if expense is None:
            return page(request, "error.html", 404, message=missing)
        return page(
            request,
            "confirm.html",
            title=f"Pay {expense.amount} EUR to {expense.owner_id}?",
            details=[("Expense", expense.id), ("Purpose", expense.purpose), ("Status", expense.status)],
            action=f"/expenses/{expense_id}/pay",
            button="Pay now",
        )

    @router.post(
        "/{expense_id}/pay",
        dependencies=[pep.protect("approve", "expense", id_param="expense_id", confirm=pay_page)],
    )
    async def pay(
        request: Request,
        expense_id: str,
        session: CurrentSession,
        _form: SessionForm,
        background: BackgroundTasks,
    ) -> Response:
        app = demo(request)
        if expense_id not in app.content.expenses:
            return page(request, "error.html", 404, message=missing)
        try:
            await app.content.pay(expense_id, session.user_id)
        except PayoutError:
            return page(request, "error.html", 409, message="This expense is already paid.")
        allow = Pep.current(request)
        if allow is not None:
            # Runs after the response under this request's decision; it only reports what was done.
            background.add_task(record_completed_action, request, session, allow.decision_id)
        return RedirectResponse(f"/expenses/{expense_id}", status_code=303)

    return router
