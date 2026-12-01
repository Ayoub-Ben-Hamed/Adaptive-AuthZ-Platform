"""The portal's business data, in memory. Ids, types and amounts match the PDP seed (a drift test checks),
because the PDP decides on its own copy of the attributes while this app acts on this one."""

import asyncio
import json
from dataclasses import dataclass, field
from decimal import Decimal
from enum import StrEnum
from importlib.resources import files


@dataclass
class Document:
    """A document; its sensitivity lives in the PDP's PIP, not here."""

    id: str
    title: str
    body: str
    deleted: bool = False


class ExpenseStatus(StrEnum):
    """An expense is paid at most once."""

    SUBMITTED = "SUBMITTED"
    PAID = "PAID"


@dataclass
class Expense:
    """A reimbursement claim; paying it is the demo's money transfer."""

    id: str
    owner_id: str
    amount: Decimal
    purpose: str
    status: ExpenseStatus = ExpenseStatus.SUBMITTED
    paid_by: str | None = None


@dataclass(frozen=True)
class PayrollExport:
    """A payroll period rendered as CSV."""

    id: str
    period: str
    rows: tuple[tuple[str, str], ...]


@dataclass
class OpsConsole:
    """A production service console; ``restarts`` counts admin actions."""

    id: str
    service: str
    restarts: int = 0


class PayoutError(Exception):
    """The expense cannot be paid (already paid)."""


@dataclass
class Content:
    """All business objects of one app instance."""

    documents: dict[str, Document]
    expenses: dict[str, Expense]
    payroll_exports: dict[str, PayrollExport]
    ops_consoles: dict[str, OpsConsole]
    _payout_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def pay(self, expense_id: str, payer: str) -> Expense:
        """Check-and-set under a lock: two concurrent POSTs (a double click, a retry) pay once."""
        async with self._payout_lock:
            expense = self.expenses[expense_id]
            if expense.status is ExpenseStatus.PAID:
                raise PayoutError(f"{expense_id} is already paid")
            expense.status = ExpenseStatus.PAID
            expense.paid_by = payer
            return expense


def load_content() -> Content:
    """Fresh content from the package data."""
    raw = json.loads(files("authz_demo").joinpath("data/content.json").read_text(encoding="utf-8"))
    return Content(
        documents={d["id"]: Document(d["id"], d["title"], d["body"]) for d in raw["documents"]},
        expenses={
            e["id"]: Expense(e["id"], e["owner_id"], Decimal(e["amount"]), e["purpose"])
            for e in raw["expenses"]
        },
        payroll_exports={
            p["id"]: PayrollExport(p["id"], p["period"], tuple((n, a) for n, a in p["rows"]))
            for p in raw["payroll_exports"]
        },
        ops_consoles={o["id"]: OpsConsole(o["id"], o["service"]) for o in raw["ops_consoles"]},
    )
