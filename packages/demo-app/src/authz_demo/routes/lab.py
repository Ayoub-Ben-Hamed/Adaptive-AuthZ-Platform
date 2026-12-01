"""Lab mode (``AUTHZ_DEMO_LAB_MODE=true``, off by default): lets one browser on localhost play several
places and devices, so scenarios such as SIM-3 (account takeover from Sao Paulo) can be shown live.

Every simulated value applies only when the socket peer is loopback, and is logged as simulated. The
network choice is a plain cookie on purpose: it is a lab control, not an identity claim.
"""

import secrets
from ipaddress import ip_address

import structlog
from fastapi import APIRouter, Request
from starlette.requests import HTTPConnection
from starlette.responses import RedirectResponse, Response

from authz_demo.client_context import DEVICE_COOKIE, sign_device
from authz_demo.forms import check_origin, check_token, read_form
from authz_demo.web import demo, page
from authz_pep import Pep

log = structlog.get_logger("authz_demo.lab")

LAB_NETWORK_COOKIE = "demo_lab_network"
LAB_CSRF_COOKIE = "demo_lab_csrf"

LOCATIONS: dict[str, tuple[str, str]] = {
    "office": ("198.51.100.10", "Paris office (CORPORATE)"),
    "home": ("203.0.113.10", "Paris home (RESIDENTIAL)"),
    "sao-paulo": ("203.0.113.30", "Sao Paulo (RESIDENTIAL, about 9,400 km from Paris)"),
    "hosting": ("203.0.113.200", "Cloud VM (HOSTING)"),
}
"""RFC 5737 addresses from the PDP's seed IP table."""

DEVICES = (
    "dev-alice-laptop",
    "dev-alice-phone",
    "dev-bob-laptop",
    "dev-carol-laptop",
    "dev-carol-home",
    "dev-dave-laptop",
    "dev-erin-laptop",
    "dev-frank-laptop",
    "dev-grace-laptop",
    "dev-evil",
)
"""Seed devices, plus one no registry knows (the attacker's)."""


def simulated_ip(conn: HTTPConnection, real: str | None) -> str | None:
    """The lab's address for this browser, if lab mode is on and the peer is loopback; else ``real``."""
    if real is None or not demo(conn).settings.lab_mode:
        return real
    try:
        loopback = ip_address(real).is_loopback
    except ValueError:
        return real
    location = LOCATIONS.get(conn.cookies.get(LAB_NETWORK_COOKIE, ""))
    if not loopback or location is None:
        return real
    return location[0]


def build(pep: Pep) -> APIRouter:
    """Lab pages; ``create_app`` includes them only in lab mode."""
    router = APIRouter(prefix="/lab")
    lab_only = "lab mode only: simulation controls for a local demo"

    @router.get("", dependencies=[pep.public(lab_only)])
    async def lab(request: Request) -> Response:
        token = secrets.token_urlsafe(32)
        response = page(
            request,
            "lab.html",
            csrf=token,
            locations=LOCATIONS,
            devices=DEVICES,
            current_network=request.cookies.get(LAB_NETWORK_COOKIE, ""),
        )
        secure = demo(request).settings.cookie_secure
        response.set_cookie(LAB_CSRF_COOKIE, token, httponly=True, samesite="strict", secure=secure)
        return response

    @router.post("", dependencies=[pep.public(lab_only)])
    async def choose(request: Request) -> Response:
        app = demo(request)
        check_origin(request, app.settings.public_origin)
        form = await read_form(request)
        check_token(request.cookies.get(LAB_CSRF_COOKIE), form.get("csrf"))
        response = RedirectResponse("/lab", status_code=303)
        secure = app.settings.cookie_secure
        network, device = form.get("network", ""), form.get("device", "")
        if network in LOCATIONS:
            response.set_cookie(LAB_NETWORK_COOKIE, network, httponly=True, samesite="lax", secure=secure)
        else:
            response.delete_cookie(LAB_NETWORK_COOKIE)
        if device in DEVICES:
            value = sign_device(app.device_key, device)
            response.set_cookie(DEVICE_COOKIE, value, httponly=True, samesite="lax", secure=secure)
        else:
            response.delete_cookie(DEVICE_COOKIE)
        log.info("lab_simulation", network=network or "real", device=device or "none")
        return response

    @router.get("/phone", dependencies=[pep.public(lab_only)])
    async def phone(request: Request) -> Response:
        """Every user's simulated phone: the presenter plays both the user and the attacker."""
        return page(request, "phone.html", inbox=demo(request).phones.inbox, users=demo(request).users)

    return router
