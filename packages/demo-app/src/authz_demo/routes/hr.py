"""The HR endpoint: payroll export (HIGH sensitivity, managed device, business hours, fresh MFA)."""

import csv
import io

from fastapi import APIRouter, BackgroundTasks, Request
from starlette.responses import Response

from authz_demo.routes.auth import CurrentSession
from authz_demo.web import demo, page, record_completed_action
from authz_pep import Pep


def build(pep: Pep) -> APIRouter:
    """Payroll export as CSV."""
    router = APIRouter(prefix="/hr")

    @router.get(
        "/payroll/{export_id}",
        dependencies=[pep.protect("export", "payroll_export", id_param="export_id")],
    )
    async def export_payroll(
        request: Request, export_id: str, session: CurrentSession, background: BackgroundTasks
    ) -> Response:
        export = demo(request).content.payroll_exports.get(export_id)
        if export is None:
            return page(request, "error.html", 404, message="No such export.")
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["employee", "net_pay_eur"])
        writer.writerows(export.rows)
        allow = Pep.current(request)
        if allow is not None:
            background.add_task(record_completed_action, request, session, allow.decision_id)
        return Response(
            out.getvalue(),
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="{export_id}.csv"',
                "Cache-Control": "no-store",  # payroll must not stay in a browser or shared cache
            },
        )

    return router
