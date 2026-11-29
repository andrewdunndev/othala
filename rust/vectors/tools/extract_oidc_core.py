#!/usr/bin/env python3
"""Extract the Appendix A examples of OpenID Connect Core 1.0 (incorporating errata set 2) to JSON.

usage: python3 -I extract_oidc_core.py <openid-connect-core-1_0-errata2.txt> <out-dir>
writes <out-dir>/key.json (one case: A.7, the RSA public JWK the examples verify under) and <out-dir>/id-tokens.json (one
case per example ID Token: A.2, A.3, A.4 and A.6; A.1 and A.5 carry no ID Token). Each case copies, verbatim from the
spec text, the compact ID Token (line wraps removed), the Claims the spec prints for it, and the access_token and
code of the same response; at_hash and c_hash are the values the spec prints in the Claims (Core 3.1.3.6, 3.2.2.9,
3.3.2.11). Nothing is computed from our code: the script refuses a text whose sha256 is not the pinned one, and
refuses an example whose token payload does not decode to the Claims the spec prints beside it, whose header
disagrees with the A.7 key id, or that is missing a field its response_type names.
Licence of this script: MIT OR Apache-2.0. The spec text is (c) 2023 The OpenID Foundation, see its Appendix C.
"""
import base64, hashlib, json, os, re, sys

PINNED_SHA256 = "aa28dd92cb104bd5928123fd51a2e0ab1070cc4b7846b82520004b2c1bfbf25e"
FOOT = re.compile(r"^\S.*\[Page \d+\]\s*$")
HEAD = re.compile(r"^\x0c?OpenID Connect Core 1\.0 .+\d{4}\s*$")
# the fields a response_type names (Core 3: code, id_token, token), so a missing one is an error, not a silent null
NEEDS = {"id_token": {"id_token"}, "id_token token": {"id_token", "access_token"}, "code id_token": {"code", "id_token"}, "code id_token token": {"code", "id_token", "access_token"}}


def fail(msg):
    sys.exit(f"extract_oidc_core: {msg}")


def unpage(raw):
    """The lines with each page footer, the blank lines around it and the next page's header removed."""
    lines, res, i = raw.replace("\r", "").split("\n"), [], 0
    while i < len(lines):
        if FOOT.match(lines[i]):
            while res and res[-1] == "":
                res.pop()
            i += 1
            while i < len(lines) and (lines[i].startswith("\x0c") or HEAD.match(lines[i]) or lines[i].strip() == ""):
                i += 1
            res.append("")
            continue
        res.append(lines[i])
        i += 1
    return res


def b64d(seg):
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def json_block(lines, start):
    """The brace-balanced JSON object whose first line at or after `start` is `{` or begins with it, line wraps inside strings removed."""
    i = next(k for k in range(start, len(lines)) if lines[k].strip().startswith("{"))
    j = i
    while lines[j].strip() != "}":
        j += 1
    return json.loads("".join(l.strip() for l in lines[i : j + 1])), j


def main():
    src, out = sys.argv[1], sys.argv[2]
    raw = open(src, "rb").read()
    if hashlib.sha256(raw).hexdigest() != PINNED_SHA256:
        fail(f"{src} has sha256 {hashlib.sha256(raw).hexdigest()}, not the pinned {PINNED_SHA256} (Core 1.0 incorporating errata set 2, December 15, 2023)")
    lines = unpage(raw.decode("utf-8"))
    a = next(k for k, l in enumerate(lines) if l == "Appendix A.  Authorization Examples")
    b = next(k for k in range(a, len(lines)) if lines[k].startswith("Appendix B."))
    heads = [(k, m.group(1)) for k in range(a, b) if (m := re.match(r"^(A\.\d)\.  ", lines[k]))]
    if [h for _, h in heads] != [f"A.{n}" for n in range(1, 8)]:
        fail(f"Appendix A has sections {[h for _, h in heads]}, not A.1 to A.7")
    sec = {h: lines[k : (heads[n + 1][0] if n + 1 < len(heads) else b)] for n, (k, h) in enumerate(heads)}

    jwk, _ = json_block(sec["A.7"], 0)
    if sorted(jwk) != ["e", "kid", "kty", "n"] or jwk["kty"] != "RSA":
        fail(f"A.7 key has members {sorted(jwk)}")

    cases = []
    for h in ["A.2", "A.3", "A.4", "A.6"]:
        s = sec[h]
        rtype = next(l.strip() for l in s if l.strip().startswith("response_type=")).split("=", 1)[1].replace("%20", " ")
        loc = next(k for k, l in enumerate(s) if l.strip().startswith("Location:"))
        end = next(k for k in range(loc, len(s)) if s[k].strip() == "")
        # the response is one string with its wraps removed; each parameter starts after a '&' or the '#'
        resp = "".join(l.strip() for l in s[loc:end]).split("#", 1)[1]
        params = dict(p.split("=", 1) for p in resp.split("&"))
        want = NEEDS[rtype] | {"state"} | ({"token_type"} if "access_token" in NEEDS[rtype] else set())
        if set(params) != want:
            fail(f"{h}: response parameters {sorted(params)} do not match response_type {rtype}")
        tok = params["id_token"]
        seg = tok.split(".")
        if len(seg) != 3:
            fail(f"{h}: id_token has {len(seg)} segments")
        claims_at = next(k for k, l in enumerate(s) if "yield the following Claims" in l or "Verifying and decoding" in l)
        claims, _ = json_block(s, claims_at)
        header = json.loads(b64d(seg[0]))
        if json.loads(b64d(seg[1])) != claims:
            fail(f"{h}: the token payload is not the Claims the spec prints")
        if header != {"kid": jwk["kid"], "alg": "RS256"}:
            fail(f"{h}: header {header} is not the A.7 key id with RS256")
        if h == "A.2" and json.loads(next(l for l in s if l.strip().startswith('{"kid"')).strip()) != header:
            fail("A.2: the header the spec prints is not the token's")
        cases.append({
            "id": "a" + h[2] + "-" + rtype.replace(" ", "-"),
            "section": h,
            "response_type": rtype,
            "id_token": tok,
            "header": header,
            "claims": claims,
            "access_token": params.get("access_token"),
            "code": params.get("code"),
            "at_hash": claims.get("at_hash"),
            "c_hash": claims.get("c_hash"),
        })
        if ("at_hash" in claims) != ("access_token" in params) or ("c_hash" in claims) != ("code" in params):
            fail(f"{h}: at_hash or c_hash in the Claims does not match the access_token or code of the response")
    os.makedirs(out, exist_ok=True)
    for name, doc in (("key.json", {"cases": [{"id": "a7-rsa-key", "section": "A.7", "jwk": jwk}]}), ("id-tokens.json", {"cases": cases})):
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1, ensure_ascii=False)
            fh.write("\n")


main()
