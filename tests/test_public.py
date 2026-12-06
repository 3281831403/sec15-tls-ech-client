"""Public smoke tests for ECH client profile selection."""

from __future__ import annotations

import pytest

from echclient import (
    STAGES,
    build_outer,
    canonical_domain,
    check_inner,
    parse_profile,
    process_client,
    select_config,
)

PROFILE = (
    "ver=v1;suite=aes128gcm-sha256;name=outer.example.com;max=64;key=ab12|"
    "ver=v2;suite=chacha20poly1305-sha256;name=cover.example.net;max=32;key=cd34|"
    "ver=v2;suite=aes128gcm-sha256;name=alt.example.org;max=48;key=ef56"
)
OUTER = "sni=cover.example.net;alpn=h2,http1;grease=1"
INNER = "name=inner.example.net;alpn=http1;suite=chacha20poly1305-sha256"
POLICY = {
    "prefer": ["v2", "v1"],
    "suites": ["aes128gcm-sha256", "chacha20poly1305-sha256", "aes256gcm-sha384"],
}
OPEN = {"sni": "none", "alpn": ("h2", "http1"), "grease": "0"}


def test_profile_and_domain_bounds() -> None:
    configs = parse_profile(PROFILE)
    assert [config["name"] for config in configs] == [
        "outer.example.com",
        "cover.example.net",
        "alt.example.org",
    ]
    assert [config["ver"] for config in configs] == ["v1", "v2", "v2"]
    assert configs[1]["max"] == 32
    long_name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 57, "com"])
    assert len(long_name) == 253
    assert canonical_domain(long_name) == long_name
    assert canonical_domain("Outer.Example.COM.") == "outer.example.com"
    with pytest.raises(ValueError):
        canonical_domain("a.bc..")


def test_selection_prefers_the_client_order() -> None:
    configs = parse_profile(PROFILE)
    assert select_config(configs, POLICY, ()) == {"index": 1, "reason": ""}
    assert select_config(configs, {"prefer": ["v1", "v2"]}, ()) == {
        "index": 0,
        "reason": "",
    }


def test_outer_gate_closes_the_server_name() -> None:
    configs = parse_profile(PROFILE)
    assert build_outer(
        configs[1], {"sni": "cover.example.net", "alpn": ("h2", "http1"), "grease": "1"}
    ) == {"state": "ok", "reason": ""}
    assert build_outer(
        configs[0], {"sni": "example.com", "alpn": ("h2",), "grease": "0"}
    )["reason"] == "sni_mismatch"


def test_inner_gate_rejects_a_leaking_name() -> None:
    configs = parse_profile(PROFILE)
    assert check_inner(
        configs[1],
        {"name": "inner.example.net", "alpn": ("http1",), "suite": "chacha20poly1305-sha256"},
        OPEN,
    ) == {"state": "ok", "reason": "", "name": "inner.example.net"}
    leak = check_inner(
        configs[0],
        {"name": "OUTER.example.com", "alpn": ("h2",), "suite": "aes128gcm-sha256"},
        OPEN,
    )
    assert leak["reason"] == "name_leak"


def test_client_walk_emits_the_selected_config() -> None:
    outcome = process_client(PROFILE, OUTER, INNER, POLICY, {})
    assert outcome["state"] == "accepted"
    assert outcome["stage"] == "emit"
    assert outcome["stages"] == list(STAGES)
    assert outcome["index"] == 1
    assert outcome["suite"] == "chacha20poly1305-sha256"
    assert outcome["name"] == "inner.example.net"
    assert outcome["next_state"] == {"selected": ("cover.example.net",), "attempts": 1}
    denied = process_client(
        PROFILE, "sni=none;alpn=a1,b2,c3,d4,e5;grease=0", INNER, POLICY, {}
    )
    assert denied["state"] == "rejected"
    assert denied["stage"] == "outer"
    assert denied["reason"] == "bad_alpn"
    assert denied["stages"] == ["parse", "select", "outer"]