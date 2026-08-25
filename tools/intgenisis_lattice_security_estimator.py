"""Estimate implementation-aligned IntGenISIS lattice security surfaces.

The script models the parts that malb's lattice-estimator can represent:

* Ajtai/MLWE commitment hiding and MSIS binding for c = C_M*M + A_s*s + e,
  with all 1024 coefficients of M, s, and e in {-1, 0, 1}.
* NTRU/vSIS short-preimage security for the public signature equation A*u = T.
* A bounded-linear h_tran surrogate that is not a live security reduction.

The live h_tran sampler uses uniform R_q witnesses for mu_sig, x0, and x1, and
the inverse witness Z is not range-bounded. Therefore the h_tran section is
reported as a surrogate only, not as a valid reduction for the retained construction.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import subprocess
import sys
from pathlib import Path

PROFILES = [
    {
        "name": "intgenisis-ternary-n1024",
        "profile_surface": "seventeen retained profiles: fifteen paper-aligned and two high-grinding extensions",
        "N": 1024,
        "q": 1017857,
        "ell_M": 1,
        "k_s": 1,
        "n_c": 1,
        "message_bound": 1,
        "commitment_bound": 1,
        "payload_trit_len": 928,
        "prf_key_trit_len": 96,
        "prf_carrier_digit_len": 48,
        "prf_carrier_base": 9,
        "prf_key_packed_coordinates": 8,
        "ell_mu_sig": 1,
        "ell_x0": 1,
        "ell_x1": 1,
        "ntru_beta": 6142,
        "mlwe_bits_recorded": 131.113,
        "mlwe_attack_recorded": "dual_hybrid",
        "msis_bits_recorded": 0,
        "msis_infinite_recorded": True,
    },
]

SECURITY_LAMBDA = 128
DEFAULT_C_SMOOTHING = 1.32
ANTRAG_ALPHA = 1.25
ANTRAG_SLACK = 1.042
HTRAN_SURROGATE_SEED_BOUND = 7
EXPECTED_ESTIMATOR_COMMIT = "3e48ef421ec256afddb3e7d2249a77eab6e9ba12"
EXPECTED_ESTIMATOR_SOURCE = "https://github.com/malb/lattice-estimator.git"
EXPECTED_SAGE_VERSION = "10.9"
EXPECTED_PYTHON_VERSION = "3.12.13"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--estimator-path",
        required=True,
        help="path containing the pinned estimator Python package",
    )
    parser.add_argument("--pretty", action="store_true", help="pretty-print JSON")
    return parser.parse_args()


def resolve_estimator_path(raw_path: str) -> Path:
    path = Path(raw_path).resolve()
    if not (path / "estimator").is_dir():
        raise SystemExit(f"{path} does not contain the estimator Python package")
    return path


def git_output(path: Path, *arguments: str) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(path), *arguments],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"cannot inspect estimator checkout: {error}") from error


def estimator_provenance(path: Path, sage_version: str) -> dict:
    commit = git_output(path, "rev-parse", "HEAD")
    if commit != EXPECTED_ESTIMATOR_COMMIT:
        raise SystemExit(
            "wrong estimator commit: "
            f"got {commit}, require {EXPECTED_ESTIMATOR_COMMIT}"
        )
    if git_output(path, "status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("estimator checkout has tracked modifications")
    remote = git_output(path, "remote", "get-url", "origin")
    if remote != EXPECTED_ESTIMATOR_SOURCE:
        raise SystemExit(
            "wrong estimator origin: "
            f"got {remote}, require {EXPECTED_ESTIMATOR_SOURCE}"
        )

    python_version = platform.python_version()
    if sage_version != EXPECTED_SAGE_VERSION:
        raise SystemExit(
            f"wrong Sage version: got {sage_version}, require {EXPECTED_SAGE_VERSION}"
        )
    if python_version != EXPECTED_PYTHON_VERSION:
        raise SystemExit(
            "wrong Python version: "
            f"got {python_version}, require {EXPECTED_PYTHON_VERSION}"
        )

    return {
        "source": EXPECTED_ESTIMATOR_SOURCE,
        "remote": remote,
        "commit": commit,
        "tracked_worktree_clean": True,
        "mode": "rough",
        "sage_version": sage_version,
        "python_version": python_version,
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }


def log2_value(value, oo) -> float | str:
    if value == oo or str(value) in {"+Infinity", "Infinity", "inf"}:
        return "inf"
    as_float = float(value)
    if math.isinf(as_float):
        return "inf"
    return round(float(math.log2(as_float)), 3)


def summarize_estimate(result, oo) -> dict:
    entries = []
    for attack, cost in result.items():
        entries.append(
            {
                "attack": attack,
                "log2_rop": log2_value(cost.get("rop"), oo),
                "bkz_beta": int(cost["beta"]) if "beta" in cost and cost["beta"] is not None else None,
                "tag": str(cost.get("tag")) if cost.get("tag") is not None else "",
            }
        )
    finite = [entry for entry in entries if entry["log2_rop"] != "inf"]
    best = min(finite, key=lambda entry: entry["log2_rop"]) if finite else None
    return {
        "best": best or {"attack": "", "log2_rop": "inf", "bkz_beta": None, "tag": ""},
        "entries": entries,
    }


def statistical_hiding_slack(profile: dict) -> float:
    n = profile["N"]
    q = profile["q"]
    k_s = profile["k_s"]
    n_c = profile["n_c"]
    b = profile["commitment_bound"]
    randomness = n * (k_s + n_c) * math.log2(2 * b + 1)
    required = n * n_c * math.log2(q) + 2 * SECURITY_LAMBDA
    return randomness - required


def statistical_binding_slack(profile: dict) -> float:
    n = profile["N"]
    q = profile["q"]
    n_c = profile["n_c"]
    codomain = n * n_c * math.log2(q)
    diff_space = binding_diff_space_bits(profile)
    return codomain - diff_space


def message_coefficients(profile: dict) -> int:
    coefficients = profile["payload_trit_len"] + profile["prf_key_trit_len"]
    expected = profile["N"] * profile["ell_M"]
    if coefficients != expected:
        raise ValueError(
            f"payload/key layout has {coefficients} coefficients, expected {expected}"
        )
    if profile["prf_key_trit_len"] != 2 * profile["prf_carrier_digit_len"]:
        raise ValueError("PRF trits do not pair exactly into the carrier digits")
    return coefficients


def commitment_binding_l2_bound(profile: dict) -> float:
    n = profile["N"]
    message_coeffs = message_coefficients(profile)
    se_coeffs = n * (profile["k_s"] + profile["n_c"])
    message = 2 * profile["message_bound"]
    se = 2 * profile["commitment_bound"]
    return math.sqrt(
        message_coeffs * message * message + se_coeffs * se * se
    )


def commitment_binding_linf_bound(profile: dict) -> int:
    return max(
        2 * profile["message_bound"],
        2 * profile["commitment_bound"],
    )


def binding_diff_space_bits(profile: dict) -> float:
    n = profile["N"]
    message_coeffs = message_coefficients(profile)
    se_coeffs = n * (profile["k_s"] + profile["n_c"])
    return (
        message_coeffs * math.log2(4 * profile["message_bound"] + 1)
        + se_coeffs * math.log2(4 * profile["commitment_bound"] + 1)
    )


def ntru_c_l2_bound(profile: dict) -> float:
    n = profile["N"]
    q = profile["q"]
    return math.sqrt(
        2
        * n
        * (DEFAULT_C_SMOOTHING**2)
        * (ANTRAG_ALPHA**2)
        * q
        * (ANTRAG_SLACK**2)
    )


def ntru_default_linf_bound(profile: dict) -> float:
    q = profile["q"]
    return 4 * ANTRAG_SLACK * math.sqrt((DEFAULT_C_SMOOTHING**2) * (ANTRAG_ALPHA**2) * q)


def main() -> int:
    args = parse_args()
    estimator_path = resolve_estimator_path(args.estimator_path)
    sys.path.insert(0, str(estimator_path))

    from estimator import LWE, ND, SIS
    from sage.all import oo, sqrt
    from sage.env import SAGE_VERSION

    provenance = estimator_provenance(estimator_path, SAGE_VERSION)

    estimates = []
    for profile in PROFILES:
        n = profile["N"]
        q = profile["q"]
        ell_m = profile["ell_M"]
        k_s = profile["k_s"]
        n_c = profile["n_c"]
        b = profile["commitment_bound"]
        distribution = ND.Uniform(-b, b)

        lwe = LWE.Parameters(n=n * k_s, q=q, Xs=distribution, Xe=distribution, m=n * n_c)
        bind_len = ell_m + k_s + n_c
        commitment_l2 = SIS.Parameters(
            n=n * n_c,
            q=q,
            length_bound=float(commitment_binding_l2_bound(profile)),
            m=n * bind_len,
            norm=2,
            tag=f"{profile['name']}-commitment-msis-l2",
        )
        commitment_inf = SIS.Parameters(
            n=n * n_c,
            q=q,
            length_bound=commitment_binding_linf_bound(profile),
            m=n * bind_len,
            norm=oo,
            tag=f"{profile['name']}-commitment-msis-inf",
        )

        signature_linf = SIS.Parameters(
            n=n,
            q=q,
            length_bound=float(profile["ntru_beta"]),
            m=2 * n,
            norm=oo,
            tag=f"{profile['name']}-ntru-vsis-linf-beta",
        )
        signature_l2 = SIS.Parameters(
            n=n,
            q=q,
            length_bound=float(ntru_c_l2_bound(profile)),
            m=2 * n,
            norm=2,
            tag=f"{profile['name']}-ntru-vsis-cstyle-l2",
        )

        htran_rows = profile["ell_mu_sig"] + profile["ell_x0"] + 1
        htran_delta = 2 * HTRAN_SURROGATE_SEED_BOUND
        htran_linf = SIS.Parameters(
            n=n,
            q=q,
            length_bound=htran_delta,
            m=htran_rows * n,
            norm=oo,
            tag=f"{profile['name']}-htran-linear-surrogate-linf",
        )
        htran_l2 = SIS.Parameters(
            n=n,
            q=q,
            length_bound=float(htran_delta * sqrt(htran_rows * n)),
            m=htran_rows * n,
            norm=2,
            tag=f"{profile['name']}-htran-linear-surrogate-l2",
        )

        estimates.append(
            {
                "profile": profile,
                "commitment": {
                    "mlwe_hiding": summarize_estimate(LWE.estimate.rough(lwe, quiet=True), oo),
                    "msis_binding_l2": summarize_estimate(SIS.estimate.rough(commitment_l2, quiet=True), oo),
                    "msis_binding_inf": summarize_estimate(SIS.estimate.rough(commitment_inf, quiet=True), oo),
                    "binding_l2_bound": round(commitment_binding_l2_bound(profile), 3),
                    "binding_linf_bound": commitment_binding_linf_bound(profile),
                    "binding_diff_space_bits": round(binding_diff_space_bits(profile), 3),
                    "statistical_hiding_satisfied": statistical_hiding_slack(profile) >= 0,
                    "statistical_hiding_slack_bits": round(statistical_hiding_slack(profile), 3),
                    "statistical_binding_slack_bits": round(statistical_binding_slack(profile), 3),
                },
                "ntru_vsis_signature": {
                    "model": "SIS/ISIS surrogate for A*u=T with A in R_q^{1x2}; estimates ignore trapdoor leakage and model short-preimage hardness only.",
                    "linf_beta": profile["ntru_beta"],
                    "cstyle_l2_bound": round(ntru_c_l2_bound(profile), 3),
                    "default_residual_linf_bound": round(ntru_default_linf_bound(profile), 3),
                    "sis_linf_beta": summarize_estimate(SIS.estimate.rough(signature_linf, quiet=True), oo),
                    "sis_l2_cstyle": summarize_estimate(SIS.estimate.rough(signature_l2, quiet=True), oo),
                },
                "h_tran": {
                    "model_status": "SURROGATE_ONLY_NOT_A_LIVE_REDUCTION",
                    "supports_live_security_claim": False,
                    "current_sampler": "mu_sig, x0, x1 sampled uniformly over R_q; Z=(B3-x1)^(-1) is not range-bounded",
                    "estimator_applicability": "no direct lattice-estimator SIS/vSIS model for the live rational inverse relation with unbounded Z",
                    "bounded_linear_surrogate": {
                        "model_status": "SURROGATE_ONLY",
                        "warning": "NOT A PROOF OR ESTIMATE OF LIVE h_tran SECURITY; assumes bounded deltas for mu_sig, x0, and Z with |delta|<=14",
                        "rows": htran_rows,
                        "delta_bound": htran_delta,
                        "sis_linf": summarize_estimate(SIS.estimate.rough(htran_linf, quiet=True), oo),
                        "sis_l2": summarize_estimate(SIS.estimate.rough(htran_l2, quiet=True), oo),
                    },
                },
            }
        )

    semantic_record = {
        "schema": "spruce.security-estimator-reproduction",
        "estimator": provenance,
        "assumptions": {
            "security_lambda": SECURITY_LAMBDA,
            "ntru_c_smoothing": DEFAULT_C_SMOOTHING,
            "ntru_alpha": ANTRAG_ALPHA,
            "ntru_slack": ANTRAG_SLACK,
            "htran_surrogate_seed_bound": HTRAN_SURROGATE_SEED_BOUND,
        },
        "estimates": estimates,
    }
    canonical = json.dumps(
        semantic_record, separators=(",", ":"), sort_keys=True
    ).encode()
    output = {
        **semantic_record,
        "command_line": [
            sys.executable,
            str(Path(__file__).resolve()),
            *sys.argv[1:],
        ],
        "estimator_path": str(estimator_path),
        "content_digest": hashlib.sha256(canonical).hexdigest(),
    }
    print(json.dumps(output, indent=2 if args.pretty else None, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
