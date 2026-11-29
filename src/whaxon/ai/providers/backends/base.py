"""Backend ABC: chat(messages) -> str. Stdlib only."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BackendError(RuntimeError):
    """Raised by a backend when the request cannot be completed."""


def validate_provider_endpoint(host: str, *, allow_loopback_http: bool = False) -> str:
    """Require an authenticated HTTPS origin for provider traffic.

    Plain HTTP is accepted only for explicit loopback development endpoints
    (for example a local Ollama daemon). urllib's default HTTPS handler
    verifies the certificate chain and hostname against the selected origin.
    """
    import ipaddress
    from urllib.parse import urlsplit

    if not isinstance(host, str) or not host or host != host.strip():
        raise ValueError("provider endpoint must be an absolute HTTPS origin")
    try:
        parsed = urlsplit(host)
        port = parsed.port
        hostname = parsed.hostname
    except ValueError as exc:
        raise ValueError("provider endpoint has malformed authority") from exc
    if (
        parsed.scheme not in {"https", "http"}
        or not hostname
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.netloc.endswith(":")
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or port == 0
    ):
        raise ValueError("provider endpoint must be an authenticated origin")
    if parsed.scheme == "http":
        if not allow_loopback_http:
            raise ValueError("external provider endpoints must use HTTPS")
        try:
            loopback = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            loopback = hostname.casefold() == "localhost"
        if not loopback:
            raise ValueError("HTTP provider endpoints are restricted to loopback")
    return host.rstrip("/")


def provider_urlopen(
    request, *, timeout: float = 60.0, allow_loopback_http: bool = False,
    authorization_context=None,
):
    """Open a provider request without ambient proxies or cross-origin redirects.

    HTTPS requests go through the authenticated Unix-socket broker, which
    verifies the signed request binding and performs TLS verification. Redirects
    are returned without following them. Plain HTTP is restricted to explicit
    loopback Ollama endpoints.
    """
    from urllib.parse import urlsplit

    parsed = urlsplit(request.full_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    validate_provider_endpoint(origin, allow_loopback_http=allow_loopback_http)
    from whaxon.core.provider_authorization import ProviderAuthorizationContext
    is_safe_health_probe = (
        parsed.scheme == "http"
        and allow_loopback_http
        and parsed.path == "/api/tags"
        and not parsed.query
        and not parsed.fragment
        and request.get_method() == "GET"
        and request.data is None
        and not request.headers
        and not request.unredirected_hdrs
    )
    if parsed.scheme == "https" or (
        parsed.scheme == "http"
        and authorization_context is not None
        and not is_safe_health_probe
    ):
        # Provider HTTP traffic is sent to the broker when workflow-bound.
        # Only an explicitly loopback Ollama call may use HTTP.
        if not isinstance(authorization_context, ProviderAuthorizationContext):
            raise BackendError("external provider request requires broker authorization")
        from whaxon.core.provider_egress_broker import ProviderBrokerClient
        return ProviderBrokerClient(timeout=timeout).open(
            request, authorization_context=authorization_context,
        )

    if parsed.scheme == "http" and not is_safe_health_probe:
        raise BackendError("loopback provider prompt requires broker authorization")

    # Only the bounded Ollama model-list health probe may use direct HTTP.
    from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

    class _NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, msg, headers, newurl):
            return None

    opener = build_opener(ProxyHandler({}), _NoRedirect())
    return opener.open(request, timeout=timeout)


class LLMBackend(ABC):
    """One provider API behind a uniform chat interface.

    A backend is responsible for:
      - serialising the message list into the provider request shape
      - authenticating
      - parsing the response into a plain assistant string

    It is NOT responsible for planning, JSON parsing, or action
    validation. That belongs to LLMProvider.
    """

    name: str = "backend"
    requires_broker_authorization: bool = True

    def __init__(self, model: str, **options: Any) -> None:
        self.model = model
        self.options = options

    @abstractmethod
    def chat(self, messages: list[dict], timeout: float = 60.0) -> str:
        """Send messages, return assistant text. Raise BackendError on failure."""

    def available(self) -> tuple[bool, str]:
        """Return (ok, reason). Default: ok unless a subclass overrides."""
        return True, ""
