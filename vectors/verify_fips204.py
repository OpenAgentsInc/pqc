#!/usr/bin/env python3
"""Verify official NIST ACVP FIPS 204 (ML-DSA-44, ML-DSA-65, ML-DSA-87)
test vectors (`keyGen`, `sigGen`, `sigVer`) against OpenSSL 3.5+/4.x EVP and
(when COAX_REPO is set) the zero-dependency Coax C11 implementation (`ml_dsa.coax`).
"""
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ACVP_DIR = HERE / "acvp"

SIZES = {
    "44": (1312, 2560, 2420),
    "65": (1952, 4032, 3309),
    "87": (2592, 4896, 4627),
}


def load_acvp(name: str):
    gz = ACVP_DIR / f"{name}.json.gz"
    with gzip.open(gz, "rt", encoding="utf-8") as f:
        return json.load(f)


def find_pq_openssl_prefix():
    cands = [
        os.environ.get("OPENSSL_BIN", ""),
        shutil.which("openssl") or "",
        "/opt/homebrew/opt/openssl@4/bin/openssl",
        "/opt/homebrew/opt/openssl/bin/openssl",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
    ]
    for c in cands:
        if not c or not os.path.isfile(c):
            continue
        try:
            r = subprocess.run(
                [c, "list", "-signature-algorithms"],
                capture_output=True, text=True, timeout=10,
            )
            if r.returncode == 0 and "ML-DSA-65" in r.stdout:
                return Path(c).resolve().parent.parent
        except Exception:
            continue
    return None


OSSL_SHIM_C = r"""
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdint.h>
#include <string.h>

int ossl_mldsa_keygen(const char *alg, const uint8_t *seed, uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!kctx || EVP_PKEY_keygen_init(kctx) != 1) { EVP_PKEY_CTX_free(kctx); return 0; }
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, (void *)seed, 32);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(kctx, params) != 1) { EVP_PKEY_CTX_free(kctx); return 0; }
    EVP_PKEY *pkey = NULL;
    int ok = EVP_PKEY_keygen(kctx, &pkey) == 1;
    EVP_PKEY_CTX_free(kctx);
    if (!ok || !pkey) return 0;
    size_t gpk = pk_len, gsk = sk_len;
    ok = EVP_PKEY_get_raw_public_key(pkey, pk, &gpk) == 1 && gpk == pk_len &&
         EVP_PKEY_get_raw_private_key(pkey, sk, &gsk) == 1 && gsk == sk_len;
    EVP_PKEY_free(pkey);
    return ok;
}

int ossl_mldsa_sign_det_pure(const char *alg, const uint8_t *sk, size_t sk_len,
                             const uint8_t *msg, size_t mlen,
                             const uint8_t *ctx, size_t clen,
                             uint8_t *sig, size_t sig_len) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key_ex(NULL, alg, NULL, sk, sk_len);
    if (!pkey) return 0;
    EVP_SIGNATURE *sa = EVP_SIGNATURE_fetch(NULL, alg, NULL);
    if (!sa) { EVP_PKEY_free(pkey); return 0; }
    int det = 1;
    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, clen);
    params[2] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    size_t out_len = sig_len;
    int ok = sctx && EVP_PKEY_sign_message_init(sctx, sa, params) == 1 &&
             EVP_PKEY_sign(sctx, sig, &out_len, msg, mlen) == 1 && out_len == sig_len;
    EVP_PKEY_CTX_free(sctx);
    EVP_SIGNATURE_free(sa);
    EVP_PKEY_free(pkey);
    return ok;
}

int ossl_mldsa_verify_pure(const char *alg, const uint8_t *pk, size_t pk_len,
                           const uint8_t *msg, size_t mlen,
                           const uint8_t *ctx, size_t clen,
                           const uint8_t *sig, size_t sig_len) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, alg, NULL, pk, pk_len);
    if (!pkey) return 0;
    EVP_SIGNATURE *sa = EVP_SIGNATURE_fetch(NULL, alg, NULL);
    if (!sa) { EVP_PKEY_free(pkey); return 0; }
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, clen);
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    int ok = vctx && EVP_PKEY_verify_message_init(vctx, sa, params) == 1 &&
             EVP_PKEY_verify(vctx, sig, sig_len, msg, mlen) == 1;
    EVP_PKEY_CTX_free(vctx);
    EVP_SIGNATURE_free(sa);
    EVP_PKEY_free(pkey);
    return ok;
}
"""


def verify_acvp_integrity_and_openssl():
    kg_doc = load_acvp("ML-DSA-keyGen-FIPS204")
    sg_doc = load_acvp("ML-DSA-sigGen-FIPS204")
    sv_doc = load_acvp("ML-DSA-sigVer-FIPS204")

    kg_total = sum(len(tg["tests"]) for tg in kg_doc["testGroups"])
    sg_total = sum(len(tg["tests"]) for tg in sg_doc["testGroups"])
    sv_total = sum(len(tg["tests"]) for tg in sv_doc["testGroups"])
    assert kg_total == 75 and sg_total == 360 and sv_total == 180, (
        f"unexpected ACVP counts: kg={kg_total}, sg={sg_total}, sv={sv_total}"
    )

    ossl_prefix = find_pq_openssl_prefix()
    if ossl_prefix is None:
        print(f"PASS NIST ACVP FIPS 204 bundle integrity: {kg_total + sg_total + sv_total} vectors (OpenSSL >= 3.5 not found; skipping EVP check)")
        return

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        shim_c = td / "ossl_mldsa.c"
        dylib = td / ("ossl_mldsa.dylib" if sys.platform == "darwin" else "ossl_mldsa.so")
        shim_c.write_text(OSSL_SHIM_C)
        subprocess.run(
            [
                "cc", "-std=c11", "-O2", "-shared", "-fPIC",
                f"-I{ossl_prefix / 'include'}",
                str(shim_c),
                f"-L{ossl_prefix / 'lib'}",
                f"-Wl,-rpath,{ossl_prefix / 'lib'}",
                "-lcrypto", "-o", str(dylib),
            ],
            check=True, timeout=45,
        )
        lib = C.CDLL(str(dylib))
        lib.ossl_mldsa_keygen.restype = C.c_int
        lib.ossl_mldsa_sign_det_pure.restype = C.c_int
        lib.ossl_mldsa_verify_pure.restype = C.c_int

        kg_cnt = 0
        for tg in kg_doc["testGroups"]:
            alg = tg["parameterSet"].encode()
            lvl = tg["parameterSet"].split("-")[-1]
            pk_len, sk_len, _ = SIZES[lvl]
            for tc in tg["tests"]:
                seed = bytes.fromhex(tc["seed"])
                want_pk = bytes.fromhex(tc["pk"])
                want_sk = bytes.fromhex(tc["sk"])
                pk = (C.c_uint8 * pk_len)()
                sk = (C.c_uint8 * sk_len)()
                assert lib.ossl_mldsa_keygen(alg, seed, pk, pk_len, sk, sk_len) == 1
                assert bytes(pk) == want_pk and bytes(sk) == want_sk
                kg_cnt += 1

        sg_cnt = 0
        for tg in sg_doc["testGroups"]:
            if tg.get("signatureInterface") != "external" or tg.get("preHash", "pure") != "pure" or not tg.get("deterministic"):
                continue
            alg = tg["parameterSet"].encode()
            lvl = tg["parameterSet"].split("-")[-1]
            _, sk_len, sig_len = SIZES[lvl]
            for tc in tg["tests"]:
                sk_b = bytes.fromhex(tc["sk"])
                msg_b = bytes.fromhex(tc["message"])
                ctx_b = bytes.fromhex(tc.get("context", ""))
                want_sig = bytes.fromhex(tc["signature"])
                sig = (C.c_uint8 * sig_len)()
                assert lib.ossl_mldsa_sign_det_pure(alg, sk_b, sk_len, msg_b, len(msg_b), ctx_b, len(ctx_b), sig, sig_len) == 1
                assert bytes(sig) == want_sig
                sg_cnt += 1

        sv_cnt = 0
        for tg in sv_doc["testGroups"]:
            if tg.get("signatureInterface") != "external" or tg.get("preHash", "pure") != "pure":
                continue
            alg = tg["parameterSet"].encode()
            lvl = tg["parameterSet"].split("-")[-1]
            pk_len, _, sig_len = SIZES[lvl]
            for tc in tg["tests"]:
                pk_b = bytes.fromhex(tc["pk"])
                msg_b = bytes.fromhex(tc["message"])
                ctx_b = bytes.fromhex(tc.get("context", ""))
                sig_b = bytes.fromhex(tc["signature"])
                got = lib.ossl_mldsa_verify_pure(alg, pk_b, len(pk_b), msg_b, len(msg_b), ctx_b, len(ctx_b), sig_b, len(sig_b)) == 1
                assert got == tc["testPassed"], f"OpenSSL SigVer mismatch tcId={tc['tcId']}"
                sv_cnt += 1

        print(f"PASS OpenSSL 4.x FIPS 204 ACVP baseline: KeyGen={kg_cnt}, pure-det SigGen={sg_cnt}, pure SigVer={sv_cnt}")


def verify_coax(coax_repo: Path):
    coax_bin = coax_repo / "coax/bin/coax"
    src_coax = coax_repo / "coax/lib/crypto/ml_dsa.coax"
    if not coax_bin.is_file() or not src_coax.is_file():
        raise RuntimeError(f"missing coax compiler or ml_dsa.coax under {coax_repo}")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        c_src = td / "ml_dsa.c"
        dylib = td / ("ml_dsa.dylib" if sys.platform == "darwin" else "ml_dsa.so")
        out = subprocess.run(
            [str(coax_bin), "c", str(src_coax), "--library", "--release"],
            capture_output=True, text=True, check=True, timeout=60,
        )
        c_src.write_text(out.stdout)
        subprocess.run(
            ["cc", "-std=c11", "-O2", "-shared", "-fPIC", str(c_src), "-lm", "-o", str(dylib)],
            check=True, timeout=60,
        )
        lib = C.CDLL(str(dylib))

        class View(C.Structure):
            _fields_ = [("data", C.POINTER(C.c_uint8)), ("count", C.c_int64)]

        # Generous caller-owned workspace buffer (>= sizeof(MlDsaWork))
        ws_buf = (C.c_uint8 * 262144)()
        ws_view = View(C.cast(ws_buf, C.POINTER(C.c_uint8)), 1)

        def mk(b: bytes):
            arr = (C.c_uint8 * max(1, len(b)))(*b) if b else (C.c_uint8 * 1)()
            return arr, View(C.cast(arr, C.POINTER(C.c_uint8)), len(b))

        def v(arr):
            return View(C.cast(arr, C.POINTER(C.c_uint8)), len(arr))

        for lvl in ["44", "65", "87"]:
            getattr(lib, f"mldsa{lvl}_keygen").argtypes = [View, View, View, View]
            getattr(lib, f"mldsa{lvl}_keygen").restype = C.c_bool
            getattr(lib, f"mldsa{lvl}_sign_hedged").argtypes = [View, View, View, View, View, View]
            getattr(lib, f"mldsa{lvl}_sign_hedged").restype = C.c_bool
            getattr(lib, f"mldsa{lvl}_sign_internal").argtypes = [View, View, View, View, View]
            getattr(lib, f"mldsa{lvl}_sign_internal").restype = C.c_bool
            getattr(lib, f"mldsa{lvl}_sign_mu").argtypes = [View, View, View, View, View]
            getattr(lib, f"mldsa{lvl}_sign_mu").restype = C.c_bool
            getattr(lib, f"mldsa{lvl}_verify").argtypes = [View, View, View, View, View]
            getattr(lib, f"mldsa{lvl}_verify").restype = C.c_bool
            getattr(lib, f"mldsa{lvl}_verify_internal").argtypes = [View, View, View, View]
            getattr(lib, f"mldsa{lvl}_verify_internal").restype = C.c_bool
            getattr(lib, f"mldsa{lvl}_verify_mu").argtypes = [View, View, View, View]
            getattr(lib, f"mldsa{lvl}_verify_mu").restype = C.c_bool

        kg_doc = load_acvp("ML-DSA-keyGen-FIPS204")
        kg_cnt = 0
        for tg in kg_doc["testGroups"]:
            lvl = tg["parameterSet"].split("-")[-1]
            pk_len, sk_len, _ = SIZES[lvl]
            fn = getattr(lib, f"mldsa{lvl}_keygen")
            for tc in tg["tests"]:
                _, sv = mk(bytes.fromhex(tc["seed"]))
                want_pk = bytes.fromhex(tc["pk"])
                want_sk = bytes.fromhex(tc["sk"])
                pk = (C.c_uint8 * pk_len)()
                sk = (C.c_uint8 * sk_len)()
                assert fn(ws_view, sv, v(pk), v(sk))
                assert bytes(pk) == want_pk and bytes(sk) == want_sk
                kg_cnt += 1

        sg_doc = load_acvp("ML-DSA-sigGen-FIPS204")
        sg_cnt = 0
        for tg in sg_doc["testGroups"]:
            if tg.get("preHash") == "preHash":
                continue
            lvl = tg["parameterSet"].split("-")[-1]
            _, _, sig_len = SIZES[lvl]
            iface = tg["signatureInterface"]
            ext_mu = tg.get("externalMu", False)
            det = tg["deterministic"]
            for tc in tg["tests"]:
                _, skv = mk(bytes.fromhex(tc["sk"]))
                rnd_b = b"\x00" * 32 if det else bytes.fromhex(tc["rnd"])
                _, rndv = mk(rnd_b)
                want_sig = bytes.fromhex(tc["signature"])
                sig = (C.c_uint8 * sig_len)()
                if ext_mu:
                    _, muv = mk(bytes.fromhex(tc["mu"]))
                    assert getattr(lib, f"mldsa{lvl}_sign_mu")(ws_view, skv, muv, rndv, v(sig))
                elif iface == "internal":
                    _, mv = mk(bytes.fromhex(tc["message"]))
                    assert getattr(lib, f"mldsa{lvl}_sign_internal")(ws_view, skv, mv, rndv, v(sig))
                else:
                    _, mv = mk(bytes.fromhex(tc["message"]))
                    _, ctxv = mk(bytes.fromhex(tc.get("context", "")))
                    assert getattr(lib, f"mldsa{lvl}_sign_hedged")(ws_view, skv, mv, ctxv, rndv, v(sig))
                assert bytes(sig) == want_sig, f"Coax SigGen mismatch tcId={tc['tcId']}"
                sg_cnt += 1

        sv_doc = load_acvp("ML-DSA-sigVer-FIPS204")
        sv_cnt = 0
        for tg in sv_doc["testGroups"]:
            if tg.get("preHash") == "preHash":
                continue
            lvl = tg["parameterSet"].split("-")[-1]
            iface = tg["signatureInterface"]
            ext_mu = tg.get("externalMu", False)
            for tc in tg["tests"]:
                _, pkv = mk(bytes.fromhex(tc["pk"]))
                _, sigv = mk(bytes.fromhex(tc["signature"]))
                if ext_mu:
                    _, muv = mk(bytes.fromhex(tc["mu"]))
                    got = bool(getattr(lib, f"mldsa{lvl}_verify_mu")(ws_view, pkv, muv, sigv))
                elif iface == "internal":
                    _, mv = mk(bytes.fromhex(tc["message"]))
                    got = bool(getattr(lib, f"mldsa{lvl}_verify_internal")(ws_view, pkv, mv, sigv))
                else:
                    _, mv = mk(bytes.fromhex(tc["message"]))
                    _, ctxv = mk(bytes.fromhex(tc.get("context", "")))
                    got = bool(getattr(lib, f"mldsa{lvl}_verify")(ws_view, pkv, mv, ctxv, sigv))
                assert got == tc["testPassed"], f"Coax SigVer mismatch tcId={tc['tcId']}"
                sv_cnt += 1

        print(f"PASS Coax C11 NIST ACVP FIPS 204: KeyGen={kg_cnt}, SigGen={sg_cnt}, SigVer={sv_cnt} (total {kg_cnt + sg_cnt + sv_cnt}/480)")


if __name__ == "__main__":
    verify_acvp_integrity_and_openssl()
    coax_env = os.environ.get("COAX_REPO", "")
    if coax_env and Path(coax_env).is_dir():
        verify_coax(Path(coax_env))
