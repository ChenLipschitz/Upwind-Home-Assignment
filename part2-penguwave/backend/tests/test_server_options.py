from app.__main__ import server_options
from app.config import Settings


def test_forwarded_headers_are_ignored_unless_a_proxy_is_configured():
    options = server_options(Settings(_env_file=None))
    assert options["proxy_headers"] is False
    assert options["server_header"] is False
    assert options["host"] == "127.0.0.1"


def test_trusted_proxy_enables_forwarded_headers_for_that_proxy_only():
    options = server_options(Settings(_env_file=None, forwarded_allow_ips="10.0.0.5"))
    assert options["proxy_headers"] is True
    assert options["forwarded_allow_ips"] == "10.0.0.5"
