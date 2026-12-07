"""ECH client profile selection with outer and inner consistency.

A client profile lists encrypted client hello configurations, each with a
version, a cipher suite, a public name, a maximum inner name length and a key
blob.  The outer hello carries a server name, an ALPN list and a grease flag.
The walk is parse, select, outer, inner and emit: parsing closes the profile,
selection honours the client preference order before the listing order, the
outer gate rejects a server name that is not the public name, the inner gate
rejects a leaking name, an oversized name, a foreign suite and an out of order
ALPN list, and emit records the chosen configuration.  A refusal stops at its
own stage, keeps the stages already walked and hands the caller's counters
back untouched.
"""

from __future__ import annotations

import re

ERROR = "invalid ech profile"
STAGES = ("parse", "select", "outer", "inner", "emit")
CONFIG_FIELDS = ("ver", "suite", "name", "max", "key")
VERSIONS = ("v1", "v2")
SUITES = ("aes128gcm-sha256", "chacha20poly1305-sha256", "aes256gcm-sha384")
MAX_CONFIGS = 8
MAX_DOMAIN = 253
MAX_KEY = 64
DIGITS = re.compile(r"[0-9]+")
KEY = re.compile(r"[0-9a-f]{2,64}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
TLD = re.compile(r"[a-z]{2,63}")
ALPN = re.compile(r"[a-z0-9-]{2,16}")
GREASE_MARKS = ("0", "1")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _int(value, low, high):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def _summary(value):
    return dict(value) if isinstance(value, dict) else {}


def canonical_domain(raw):
    """Lowercase a domain name and drop at most one trailing dot."""
    text = _text(raw, MAX_DOMAIN + 1)
    if text.endswith("."):
        text = text[:-1]
    text = text.lower()
    if not 1 <= len(text) <= MAX_DOMAIN:
        raise ValueError(ERROR)
    labels = text.split(".")
    if len(labels) < 2:
        raise ValueError(ERROR)
    for label in labels:
        if not LABEL.fullmatch(label):
            raise ValueError(ERROR)
    if not TLD.fullmatch(labels[-1]):
        raise ValueError(ERROR)
    return text


def parse_profile(text):
    """Decode the configuration list, keeping its listing order."""
    body = _text(text, 8192)
    configs = []
    for chunk in body.split("|"):
        fields = {}
        for part in chunk.split(";"):
            name, sep, value = part.partition("=")
            if not sep or name not in CONFIG_FIELDS or name in fields or not value:
                raise ValueError(ERROR)
            fields[name] = value
        if len(fields) != len(CONFIG_FIELDS):
            raise ValueError(ERROR)
        if fields["ver"] not in VERSIONS:
            raise ValueError(ERROR)
        if fields["suite"] not in SUITES:
            raise ValueError(ERROR)
        key = _text(fields["key"], MAX_KEY)
        if not KEY.fullmatch(key) or len(key) % 2:
            raise ValueError(ERROR)
        configs.append(
            {
                "ver": fields["ver"],
                "suite": fields["suite"],
                "name": canonical_domain(fields["name"]),
                "max": _int(fields["max"], 1, 512),
                "key": key,
            }
        )
    if not 1 <= len(configs) <= MAX_CONFIGS:
        raise ValueError(ERROR)
    return tuple(configs)


def parse_outer(text):
    """Decode the outer hello into its server name, ALPN list and grease flag."""
    body = _text(text, 512)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or name not in ("sni", "alpn", "grease") or name in fields or not value:
            raise ValueError(ERROR)
        fields[name] = value
    for name in ("sni", "alpn", "grease"):
        if name not in fields:
            raise ValueError(ERROR)
    sni = fields["sni"] if fields["sni"] == "none" else canonical_domain(fields["sni"])
    return {"sni": sni, "alpn": tuple(fields["alpn"].split(",")), "grease": fields["grease"]}


def parse_inner(text):
    """Decode the inner hello, keeping the presented name as written."""
    body = _text(text, 512)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or name not in ("name", "alpn", "suite") or name in fields or not value:
            raise ValueError(ERROR)
        fields[name] = value
    for name in ("name", "alpn", "suite"):
        if name not in fields:
            raise ValueError(ERROR)
    if fields["suite"] not in SUITES:
        raise ValueError(ERROR)
    return {
        "name": _text(fields["name"], MAX_DOMAIN + 1),
        "alpn": tuple(fields["alpn"].split(",")),
        "suite": fields["suite"],
    }


def select_config(configs, policy, used):
    """Pick one configuration by client preference, then by listing order.

    A configuration participates when its version appears in the caller's
    preference order and its suite is inside the caller's allowed suite set.
    The winner is the eligible configuration in the earliest preference tier;
    ties inside one tier are resolved by the profile listing order.  The
    public name of the winner is a session conflict when it was already
    selected and the caller did not declare reuse.
    """
    policy = policy or {}
    prefer = list(policy.get("prefer", VERSIONS))
    allowed_suites = tuple(policy.get("suites", SUITES))
    used_names = tuple(used or ())
    best_index = -1
    best_key = None
    for index, config in enumerate(configs):
        version = config["ver"]
        if version not in prefer:
            continue
        if config["suite"] not in allowed_suites:
            continue
        key = (prefer.index(version), index)
        if best_key is None or key < best_key:
            best_key = key
            best_index = index
    if best_index == -1:
        return {"index": -1, "reason": "no_match"}
    chosen = configs[best_index]
    if chosen["name"] in used_names and not policy.get("reuse", False):
        return {"index": -1, "reason": "reused_name"}
    return {"index": best_index, "reason": ""}


def build_outer(config, outer):
    """Close the outer hello over the selected public name."""
    sni = outer["sni"]
    if sni != "none" and sni != config["name"]:
        return {"state": "rejected", "reason": "sni_mismatch"}
    alpn = outer["alpn"]
    if not 1 <= len(alpn) <= 4:
        return {"state": "rejected", "reason": "bad_alpn"}
    for token in alpn:
        if not ALPN.fullmatch(token):
            return {"state": "rejected", "reason": "bad_alpn"}
    if outer["grease"] not in GREASE_MARKS:
        return {"state": "rejected", "reason": "bad_grease"}
    return {"state": "ok", "reason": ""}


def _is_ordered_subsequence(inner_tokens, outer_tokens):
    """True when every inner token appears in outer order, greedily matched."""
    position = 0
    outer_len = len(outer_tokens)
    for token in inner_tokens:
        while position < outer_len and outer_tokens[position] != token:
            position += 1
        if position >= outer_len:
            return False
        position += 1
    return True


def check_inner(config, inner, outer):
    """Close the inner hello over the public name, the suite and the ALPN list.

    The presented inner name is kept verbatim in the report; the leak test
    normalises it to lowercase first because the profile public names are
    canonical lowercase.  The length cap counts every full character of the
    name (dots included), and the inner ALPN list must be an ordered
    subsequence of the outer list.
    """
    name = inner["name"]
    if name.lower() == config["name"]:
        return {"state": "rejected", "reason": "name_leak", "name": name}
    if len(name) > config["max"]:
        return {"state": "rejected", "reason": "name_too_long", "name": name}
    if inner["suite"] != config["suite"]:
        return {"state": "rejected", "reason": "suite_mismatch", "name": name}
    if not _is_ordered_subsequence(inner["alpn"], outer["alpn"]):
        return {"state": "rejected", "reason": "alpn_mismatch", "name": name}
    return {"state": "ok", "reason": "", "name": name}


def _reject(result, stage, reason, state):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        index=-1,
        suite="",
        name="",
        next_state=_summary(state),
    )
    return result


def _selected_names(state):
    selected = _summary(state).get("selected", ())
    return tuple(selected) if isinstance(selected, (list, tuple)) else ()


def process_client(profile_text, outer_text, inner_text, policy=None, state=None):
    """Walk parse, select, outer, inner and emit for one client hello."""
    policy = dict(policy or {})
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "index": -1,
        "suite": "",
        "name": "",
        "next_state": _summary(state),
    }
    try:
        configs = parse_profile(profile_text)
        outer = parse_outer(outer_text)
        inner = parse_inner(inner_text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_profile", state)
    chosen = select_config(configs, policy, _selected_names(state))
    if chosen["reason"]:
        return _reject(result, "select", chosen["reason"], state)
    config = configs[chosen["index"]]
    gate = build_outer(config, outer)
    if gate["state"] != "ok":
        return _reject(result, "outer", gate["reason"], state)
    gate = check_inner(config, inner, outer)
    if gate["state"] != "ok":
        return _reject(result, "inner", gate["reason"], state)
    next_state = {
        "selected": _selected_names(state) + (config["name"],),
        "attempts": int(_summary(state).get("attempts", 0)) + 1,
    }
    result.update(
        state="accepted",
        stage="emit",
        reason="",
        stages=list(STAGES),
        index=chosen["index"],
        suite=config["suite"],
        name=gate["name"],
        next_state=next_state,
    )
    return result