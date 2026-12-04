#!/usr/bin/env python3
"""Verify official NIST ACVP FIPS 205 (SLH-DSA-SHA2-128s/256s and SLH-DSA-SHAKE-128s/256s)
test vectors (`keyGen`, `sigGen`, `sigVer`) against OpenSSL 3.5+/4.x EVP and
(when COAX_REPO is set) the zero-dependency Coax C11 implementation (`slh_dsa.coax`).
"""
from concurrent.futures import ThreadPoolExecutor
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

ALGS = {
    "SLH-DSA-SHA2-128s": (0, 16, 32, 64, 7856),
    "SLH-DSA-SHAKE-128s": (1, 16, 32, 64, 7856),
    "SLH-DSA-SHA2-256s": (2, 32, 64, 128, 29792),
    "SLH-DSA-SHAKE-256s": (3, 32, 64, 128, 29792),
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
            if r.returncode == 0 and "SLH-DSA-SHA2-128s" in r.stdout:
                return Path(c).resolve().parent.parent
        except Exception:
            continue
    return None


OSSL_SHIM_C = r"""
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdint.h>

int ossl_slh_keygen(const char *alg, const uint8_t *seed, size_t seed_len,
                    uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!kctx || EVP_PKEY_keygen_init(kctx) != 1) { EVP_PKEY_CTX_free(kctx); return 0; }
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, (void *)seed, seed_len);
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

int ossl_slh_verify_pure(const char *alg, const uint8_t *pk, size_t pk_len,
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


def verify_acvp_and_openssl():
    kg_doc = load_acvp("SLH-DSA-keyGen-FIPS205")
    sg_doc = load_acvp("SLH-DSA-sigGen-FIPS205")
    sv_doc = load_acvp("SLH-DSA-sigVer-FIPS205")

    kg_total = sum(len(tg["tests"]) for tg in kg_doc["testGroups"])
    sg_total = sum(len(tg["tests"]) for tg in sg_doc["testGroups"])
    sv_total = sum(len(tg["tests"]) for tg in sv_doc["testGroups"])
    assert kg_total == 40 and sg_total == 208 and sv_total == 168

    ossl_prefix = find_pq_openssl_prefix()
    if ossl_prefix is None:
        print(f"PASS NIST ACVP FIPS 205 bundle integrity: {kg_total + sg_total + sv_total} vectors (OpenSSL >= 3.5 not found)")
        return

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        shim_c = td / "ossl_slh.c"
        dylib = td / ("ossl_slh.dylib" if sys.platform == "darwin" else "ossl_slh.so")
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
        lib.ossl_slh_keygen.restype = C.c_int
        lib.ossl_slh_verify_pure.restype = C.c_int

        kg_cnt = 0
        for tg in kg_doc["testGroups"]:
            ps = tg["parameterSet"]
            _, n_b, pk_len, sk_len, _ = ALGS[ps]
            for tc in tg["tests"]:
                seed = bytes.fromhex(tc["skSeed"] + tc["skPrf"] + tc["pkSeed"])
                want_pk = bytes.fromhex(tc["pk"])
                want_sk = bytes.fromhex(tc["sk"])
                pk = (C.c_uint8 * pk_len)()
                sk = (C.c_uint8 * sk_len)()
                assert lib.ossl_slh_keygen(ps.encode(), seed, len(seed), pk, pk_len, sk, sk_len) == 1
                assert bytes(pk) == want_pk and bytes(sk) == want_sk
                kg_cnt += 1

        sv_cnt = 0
        for tg in sv_doc["testGroups"]:
            if tg.get("signatureInterface") != "external" or tg.get("preHash", "pure") != "pure":
                continue
            ps = tg["parameterSet"]
            for tc in tg["tests"]:
                pk_b = bytes.fromhex(tc["pk"])
                msg_b = bytes.fromhex(tc["message"])
                ctx_b = bytes.fromhex(tc.get("context", ""))
                sig_b = bytes.fromhex(tc["signature"])
                got = lib.ossl_slh_verify_pure(ps.encode(), pk_b, len(pk_b), msg_b, len(msg_b), ctx_b, len(ctx_b), sig_b, len(sig_b)) == 1
                assert got == tc["testPassed"], f"OpenSSL SLH SigVer mismatch tcId={tc['tcId']}"
                sv_cnt += 1

        print(f"PASS OpenSSL 4.x FIPS 205 ACVP baseline: KeyGen={kg_cnt}, pure SigVer={sv_cnt}")


def verify_coax(coax_repo: Path):
    coax_bin = coax_repo / "coax/bin/coax"
    src_coax = coax_repo / "coax/lib/crypto/slh_dsa.coax"
    if not coax_bin.is_file() or not src_coax.is_file():
        raise RuntimeError(f"missing coax compiler or slh_dsa.coax under {coax_repo}")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        c_src = td / "slh_dsa.c"
        dylib = td / ("slh_dsa.dylib" if sys.platform == "darwin" else "slh_dsa.so")
        out = subprocess.run(
            [str(coax_bin), "c", str(src_coax), "--library", "--release"],
            capture_output=True, text=True, check=True, timeout=60,
        )
        c_src.write_text(out.stdout)
        subprocess.run(
            ["cc", "-std=c11", "-O3", "-shared", "-fPIC", str(c_src), "-lm", "-o", str(dylib)],
            check=True, timeout=60,
        )
        lib = C.CDLL(str(dylib))

        class View(C.Structure):
            _fields_ = [("data", C.POINTER(C.c_uint8)), ("count", C.c_int64)]

        ws_buf = (C.c_uint8 * 32768)()
        ws_view = View(C.cast(ws_buf, C.POINTER(C.c_uint8)), 1)

        def mk(b: bytes):
            arr = (C.c_uint8 * max(1, len(b)))(*b) if b else (C.c_uint8 * 1)()
            return arr, View(C.cast(arr, C.POINTER(C.c_uint8)), len(b))

        def v(arr):
            return View(C.cast(arr, C.POINTER(C.c_uint8)), len(arr))

        lib.slh_keygen.argtypes = [C.c_int64, View, View, View, View]
        lib.slh_keygen.restype = C.c_bool
        lib.slh_sign_det.argtypes = [C.c_int64, View, View, View, View, View]
        lib.slh_sign_det.restype = C.c_bool
        lib.slh_sign_hedged.argtypes = [C.c_int64, View, View, View, View, View, View]
        lib.slh_sign_hedged.restype = C.c_bool
        lib.slh_sign_internal.argtypes = [C.c_int64, View, View, View, View, View]
        lib.slh_sign_internal.restype = C.c_bool
        lib.slh_verify.argtypes = [C.c_int64, View, View, View, View, View]
        lib.slh_verify.restype = C.c_bool
        lib.slh_verify_internal.argtypes = [C.c_int64, View, View, View, View]
        lib.slh_verify_internal.restype = C.c_bool

        kg_doc = load_acvp("SLH-DSA-keyGen-FIPS205")
        kg_cnt = 0
        for tg in kg_doc["testGroups"]:
            alg_id, _, pk_len, sk_len, _ = ALGS[tg["parameterSet"]]
            for tc in tg["tests"]:
                _, sv = mk(bytes.fromhex(tc["skSeed"] + tc["skPrf"] + tc["pkSeed"]))
                want_pk = bytes.fromhex(tc["pk"])
                want_sk = bytes.fromhex(tc["sk"])
                pk = (C.c_uint8 * pk_len)()
                sk = (C.c_uint8 * sk_len)()
                assert lib.slh_keygen(alg_id, ws_view, sv, v(pk), v(sk))
                assert bytes(pk) == want_pk and bytes(sk) == want_sk
                kg_cnt += 1

        sg_doc = load_acvp("SLH-DSA-sigGen-FIPS205")
        sg_tasks = []
        for tg in sg_doc["testGroups"]:
            if tg.get("preHash") == "preHash":
                continue
            ps = tg["parameterSet"]
            alg_id, _, _, _, sig_len = ALGS[ps]
            iface = tg["signatureInterface"]
            det = tg["deterministic"]
            for tc in tg["tests"]:
                sg_tasks.append((ps, alg_id, sig_len, iface, det, tc))

        def run_sg(item):
            ps, alg_id, sig_len, iface, det, tc = item
            local_ws = (C.c_uint8 * 32768)()
            wsv = View(C.cast(local_ws, C.POINTER(C.c_uint8)), 1)
            _, skv = mk(bytes.fromhex(tc["sk"]))
            _, mv = mk(bytes.fromhex(tc["message"]))
            want_sig = bytes.fromhex(tc["signature"])
            sig = (C.c_uint8 * sig_len)()
            if iface == "internal":
                rnd_b = b"" if det else bytes.fromhex(tc["additionalRandomness"])
                _, rndv = mk(rnd_b)
                assert lib.slh_sign_internal(alg_id, wsv, skv, mv, rndv, v(sig))
            else:
                _, ctxv = mk(bytes.fromhex(tc.get("context", "")))
                if det:
                    assert lib.slh_sign_det(alg_id, wsv, skv, mv, ctxv, v(sig))
                else:
                    _, rndv = mk(bytes.fromhex(tc["additionalRandomness"]))
                    assert lib.slh_sign_hedged(alg_id, wsv, skv, mv, ctxv, rndv, v(sig))
            assert bytes(sig) == want_sig, f"Coax SLH SigGen mismatch tcId={tc['tcId']} ({ps})"
            return 1

        with ThreadPoolExecutor(max_workers=os.cpu_count() or 8) as pool:
            sg_cnt = sum(pool.map(run_sg, sg_tasks))

        sv_doc = load_acvp("SLH-DSA-sigVer-FIPS205")
        sv_cnt = 0
        for tg in sv_doc["testGroups"]:
            if tg.get("preHash") == "preHash":
                continue
            alg_id, _, _, _, _ = ALGS[tg["parameterSet"]]
            iface = tg["signatureInterface"]
            for tc in tg["tests"]:
                _, pkv = mk(bytes.fromhex(tc["pk"]))
                _, mv = mk(bytes.fromhex(tc["message"]))
                _, sigv = mk(bytes.fromhex(tc["signature"]))
                if iface == "internal":
                    got = bool(lib.slh_verify_internal(alg_id, ws_view, pkv, mv, sigv))
                else:
                    _, ctxv = mk(bytes.fromhex(tc.get("context", "")))
                    got = bool(lib.slh_verify(alg_id, ws_view, pkv, mv, ctxv, sigv))
                assert got == tc["testPassed"], f"Coax SLH SigVer mismatch tcId={tc['tcId']} ({tg['parameterSet']})"
                sv_cnt += 1

        print(f"PASS Coax C11 NIST ACVP FIPS 205: KeyGen={kg_cnt}, SigGen={sg_cnt}, SigVer={sv_cnt} (total {kg_cnt + sg_cnt + sv_cnt}/264)")


if __name__ == "__main__":
    verify_acvp_and_openssl()
    coax_env = os.environ.get("COAX_REPO", "")
    if coax_env and Path(coax_env).is_dir():
        verify_coax(Path(coax_env))
