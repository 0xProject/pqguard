#!/usr/bin/env python3
"""Independent verification suites for analysis/security_bounds.py.

Checks five core invariants:
1. Fast factored partition transition builder matches brute-force Bell(q) enumeration.
2. Independent-subtree fallback stochastically dominates exact binary Merkle-tree DP (1D and 2D).
3. Partition-indexed and m-state L_p operators dominate exact q = 2 Markov DP.
4. Combined L_p and 2D active/singleton DP bounds dominate exact single-bucket DAG Monte Carlo.
5. One-bucket exact Multinomial extraction dominates exact Multinomial Monte Carlo.
"""

import math
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy.stats import binom, poisson

sys.path.insert(0, str(Path(__file__).resolve().parent))
import security_bounds as sb

rng = np.random.default_rng(20261209)


def exact_dag_W(q, L, r, O, cb_arr, c, rng_local):
    """Exact single-bucket DAG DP simulation for q signatures."""
    t = 1 << L
    N = len(cb_arr)
    o0 = rng_local.integers(0, O, size=q)
    xs = rng_local.integers(0, t, size=(r, q))
    es = rng_local.integers(0, N, size=(r, q))
    F = defaultdict(int)
    for s in range(q):
        F[int(o0[s])] = 1
    for i in range(r):
        by_o = defaultdict(list)
        for s in range(q):
            own = int(o0[s]) if i == 0 else int(xs[i - 1, s])
            by_o[own].append((int(xs[i, s]), int(es[i, s])))
        F_nxt = defaultdict(int)
        for own, sigs in by_o.items():
            f_in = F[own]
            by_x = defaultdict(list)
            for x, e_idx in sigs:
                by_x[x].append(cb_arr[e_idx])
            same_max = {x: np.max(np.stack(fs, axis=0), axis=0) for x, fs in by_x.items()}
            for x, d0 in same_max.items():
                dmax = d0.copy()
                for x2, d2 in same_max.items():
                    if x2 == x:
                        continue
                    j = L - (x ^ x2).bit_length()
                    for k in range(j):
                        if d2[k] > dmax[k]:
                            dmax[k] = d2[k]
                    if c[j] > dmax[j]:
                        dmax[j] = c[j]
                w = int(np.all(cb_arr <= dmax, axis=1).sum())
                F_nxt[x] += f_in * w
        F = F_nxt
    return sum(F.values())


def test_1_factored_transitions():
    print("=== TEST 1: Fast Factored Transition Builder vs Brute-Force Enumeration ===")
    for q, t in [(3, 32), (4, 32), (5, 32), (6, 32), (4, 64)]:
        _, states, st_idx, edges_fast = sb.get_partition_transitions_fast(q, t)
        all_pi1 = list(sb.set_partitions(list(range(q))))
        fall = [1.0] * (q + 1)
        for k in range(1, q + 1):
            fall[k] = fall[k - 1] * (t - k + 1) / t
        max_diff = 0.0
        for s0_i, (lam0, m_rep) in enumerate(states):
            blocks0 = []
            pos = 0
            for m in lam0:
                blocks0.append((m, sum(1 << (pos + i) for i in range(m))))
                pos += m
            rep_idx = next(idx for idx, (m, _) in enumerate(blocks0) if m == m_rep)
            _, rep_mk = blocks0[rep_idx]
            oth_blocks = [b for idx, b in enumerate(blocks0) if idx != rep_idx]
            bf = defaultdict(float)
            for pi1 in all_pi1:
                k1 = len(pi1)
                pr = fall[k1] / (t ** (q - k1))
                lam1 = tuple(sorted((len(b) for b in pi1), reverse=True))
                masks1 = [sum(1 << x for x in b) for b in pi1]
                rep_hits = []
                for m1, b in zip(masks1, pi1):
                    inter = (rep_mk & m1).bit_count()
                    if inter > 0:
                        rep_hits.append((inter, m1, len(b)))
                rho_all = tuple(sorted((x[0] for x in rep_hits), reverse=True))
                for r0, m1, sz1 in rep_hits:
                    idx = rho_all.index(r0)
                    rho_oth = rho_all[:idx] + rho_all[idx + 1 :]
                    oth_sig = []
                    for ma, mka in oth_blocks:
                        h = (mka & m1).bit_count()
                        if h > 0:
                            oth_sig.append((ma, h))
                    oth_sig = tuple(sorted(oth_sig, reverse=True))
                    bf[(st_idx[(lam1, sz1)], r0, rho_oth, oth_sig)] += pr
            fd = dict(edges_fast[s0_i])
            for k in set(bf) | set(fd):
                max_diff = max(max_diff, abs(bf.get(k, 0.0) - fd.get(k, 0.0)))
        assert max_diff < 1e-13, f"Mismatch at q={q}, t={t}: {max_diff}"
        print(f"  PASS q={q}, t={t}: max_diff = {max_diff:.2e}")


def test_2_tree_indep_dominance():
    print("\n=== TEST 2: Independent-Subtree Fallback Dominates Exact Merkle DP (1D & 2D) ===")
    for name, c, E in [("G", [0, 0, 1, 1, 1, 2], 2), ("F2", [0, 1, 1, 1, 1, 2], 2), ("Opt1", [0, 1, 1, 1, 1, 1, 2], 3)]:
        prim = sb.OwnerPrimitives(c, E, m_max=6, m_ex1d=6, m_ex2d=5)
        for rho in [(1, 1, 1), (2, 1, 1), (1, 1, 1, 1), (2, 2, 1)]:
            p_ex = prim._solve_1d_exact(0, rho, ())[()]
            p_ti = prim._solve_ti1d(0, rho, -1)
            lmax = max(len(p_ex), len(p_ti))
            e_pad = np.zeros(lmax)
            e_pad[: len(p_ex)] = p_ex
            t_pad = np.zeros(lmax)
            t_pad[: len(p_ti)] = p_ti
            U_ex = np.cumsum(e_pad[::-1])[::-1]
            U_ti = np.cumsum(t_pad[::-1])[::-1]
            min_gap = float(np.min(U_ti - U_ex))
            assert min_gap >= -1e-13, f"1D dominance failed on {name} {rho}: {min_gap}"
        for items in [((2, 1), (1, 1), (1, 0)), ((1, 1), (1, 0), (1, 0), (1, 0))]:
            d_ex = prim._solve_2d_exact(0, items, ())[()]
            d_ti = prim._solve_ti2d(0, items, -1)
            maxA = max(max(a for a, _ in d_ex), max(a for a, _ in d_ti))
            maxB = max(max(b for _, b in d_ex), max(b for _, b in d_ti))
            for a0 in range(maxA + 1):
                for b0 in range(maxB + 1):
                    p1 = sum(pr for (a, b), pr in d_ex.items() if a >= a0 and b >= b0)
                    p2 = sum(pr for (a, b), pr in d_ti.items() if a >= a0 and b >= b0)
                    assert p2 >= p1 - 1e-12, f"2D dominance failed at ({a0}, {b0})"
        print(f"  PASS {name}: 1D & 2D fallback >= exact everywhere")


def test_3_lp_vs_exact_q2():
    print("\n=== TEST 3: L_p Operators vs Exact q=2 Markov DP ===")
    p_grid = [1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.5, 8.0, 10.0, 13.0, 16.0, 20.0, 25.0, 32.0]
    for cfg in sb.BENCHMARK_SETS:
        prim = sb.OwnerPrimitives(cfg["c"], cfg["E"], m_max=4, m_ex1d=4, m_ex2d=4)
        S_pmf = prim.build_S_pmf_by_m(3)
        grid = sb.build_excess_grid(50_000.0, n_lin=25, n_log=120)
        W2 = sb.exact_q2_W(prim, cfg["r"], 1 << cfg["u"])
        U2_ex = np.zeros(len(grid))
        for w, pr in W2.items():
            y = max(0, w - 2)
            if y > 0:
                idx = int(np.searchsorted(grid, y, side="left"))
                if idx > 0:
                    U2_ex[:idx] += pr
        U2_lp = sb.run_bt1_partition_lp(prim, 2, cfg["r"], 1 << cfg["u"], grid, S_pmf, p_grid, c_cap=16)
        U2_mM = sb.run_bt1_mM_lp(prim, 2, cfg["r"], 1 << cfg["u"], grid, S_pmf, p_grid)
        min_d1 = float(np.min(U2_lp - U2_ex))
        min_d2 = float(np.min(U2_mM - U2_ex))
        assert min_d1 >= -1e-12 and min_d2 >= -1e-12, f"L_p failed on {cfg['name']}: {min_d1}, {min_d2}"
        print(f"  PASS {cfg['name']:4s}: min(B1_part - exact)={min_d1:+.2e}, min(B1_mM - exact)={min_d2:+.2e}")


def test_4_bounds_vs_exact_dag_mc():
    print("\n=== TEST 4: L_p & 2D DP Bounds vs Exact DAG Monte Carlo (q=3..6) ===")
    p_grid = [1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.5, 8.0, 10.0, 13.0, 16.0, 20.0, 25.0, 32.0]
    by_name = {cfg["name"]: cfg for cfg in sb.BENCHMARK_SETS}
    for name in ["F2", "Opt1", "G"]:
        cfg = by_name[name]
        prim = sb.OwnerPrimitives(cfg["c"], cfg["E"], m_max=7, m_ex1d=6, m_ex2d=6)
        S_pmf = prim.build_S_pmf_by_m(6)
        cb_arr = np.array(prim.cb, dtype=np.int32)
        grid = sb.build_excess_grid(10_000.0, n_lin=25, n_log=150)
        for q in [3, 4, 5, 6]:
            U_lp = sb.run_bt1_partition_lp(prim, q, cfg["r"], 1 << cfg["u"], grid, S_pmf, p_grid, c_cap=16)
            U_mM = sb.run_bt1_mM_lp(prim, q, cfg["r"], 1 << cfg["u"], grid, S_pmf, p_grid)
            U_dp = sb.run_bt2_2d_dp(prim, q, cfg["r"], 1 << cfg["u"], grid, S_pmf, n_logA=180, n_logB=80)
            U_min = np.minimum(U_lp, U_dp)
            n_mc = 10_000
            ys = np.array(
                [max(0, exact_dag_W(q, cfg["L"], cfg["r"], 1 << cfg["u"], cb_arr, cfg["c"], rng) - 2) for _ in range(n_mc)]
            )
            worst_z = -999.0
            for gi, yval in enumerate(grid):
                k_hit = int(np.sum(ys > yval))
                if k_hit >= 10:
                    p_mc = k_hit / n_mc
                    se = math.sqrt(max(p_mc * (1.0 - p_mc), 1.0 / n_mc) / n_mc)
                    z = (p_mc - U_min[gi]) / max(se, 1e-12)
                    if z > worst_z:
                        worst_z = z
                    assert U_min[gi] >= p_mc - 4.0 * se - 1e-12
                    assert U_mM[gi] >= p_mc - 4.0 * se - 1e-12
            print(f"  PASS {name:4s} q={q}: 10k exact DAG MC | max_z = {worst_z:+.2f}")


def test_5_multinomial_extraction():
    print("\n=== TEST 5: One-Bucket Multinomial Extraction vs 200k Multinomial MC ===")
    Q_t, B_t, b_t, q_max_t = 32, 16, 4, 12
    grid_t = sb.build_excess_grid(200.0, n_lin=25, n_log=100)
    G_t = len(grid_t)
    Y_pmf_t = {}
    U_t = {}
    for q in range(2, q_max_t + 1):
        p_g = 0.35
        base = np.array([((1 - p_g) ** k) * p_g for k in range(101)])
        base[-1] += 1.0 - base.sum()
        cur = base.copy()
        for _ in range(q - 2):
            cur = np.convolve(cur, base)
            cur[100] += cur[101:].sum()
            cur = cur[:101]
        Y_pmf_t[q] = cur
        U_q = np.zeros(G_t)
        for g, yv in enumerate(grid_t):
            iv = int(math.floor(yv)) + 1
            U_q[g] = float(cur[iv:].sum()) if iv <= 100 else 0.0
        U_t[q] = U_q

    conv_t = sb.FastAddConvolver(grid_t)
    U_bin = np.full(G_t, float(binom.sf(q_max_t, Q_t, 1.0 / B_t)))
    for q in range(2, q_max_t + 1):
        U_bin += binom.pmf(q, Q_t, 1.0 / B_t) * U_t[q]
    pmf_bin = sb.tail_to_grid_pmf(U_bin)

    def p_pmf(rate):
        U_p = np.full(G_t, float(poisson.sf(q_max_t, rate)))
        for q in range(2, q_max_t + 1):
            U_p += poisson.pmf(q, rate) * U_t[q]
        return sb.tail_to_grid_pmf(U_p)

    U_best = np.ones(G_t)
    for lam in [32.0, 36.0, 42.0, 48.0]:
        p_B, _ = conv_t.pow_B_and_Bm1(p_pmf(lam / B_t), b_t)
        U_best = np.minimum(U_best, np.cumsum(p_B[1:][::-1])[::-1] / float(poisson.sf(Q_t - 1, lam)))
    for lam in [38.0, 44.0, 50.0]:
        d0 = float(poisson.sf(Q_t - 1, lam))
        d1 = float(poisson.sf(Q_t - 3, lam))
        p_B_base = p_pmf(lam / B_t)
        _, p_rest = conv_t.pow_B_and_Bm1(p_pmf(lam / (B_t - 1.0)), b_t)
        for ci in [10, 20, 30, 45, 60, 80, G_t - 2]:
            pc = p_B_base.copy()
            pc[ci] += pc[ci + 1 :].sum()
            pc[ci + 1 :] = 0.0
            pt1, _ = conv_t.pow_B_and_Bm1(pc, b_t)
            t1 = np.cumsum(pt1[1:][::-1])[::-1] / d0
            pb_big = np.zeros(G_t + 1)
            pb_big[ci + 1 :] = pmf_bin[ci + 1 :]
            t2 = (B_t / d1) * np.cumsum(conv_t.conv(pb_big, p_rest)[1:][::-1])[::-1]
            U_best = np.minimum(U_best, t1 + t2)
    U_sum_t = np.minimum.accumulate(np.minimum(1.0, U_best))

    n_mc = 200_000
    counts = rng.multinomial(Q_t, [1.0 / B_t] * B_t, size=(3, n_mc))
    cdfs = {q: np.cumsum(Y_pmf_t[q]) for q in range(2, q_max_t + 1)}
    S_mc = np.zeros((3, n_mc), dtype=np.int64)
    for q in range(2, q_max_t + 1):
        mask = counts == q
        n_q = int(mask.sum())
        if n_q > 0:
            vals = np.searchsorted(cdfs[q], rng.random(n_q))
            tmp = np.zeros_like(counts, dtype=np.int64)
            tmp[mask] = vals
            S_mc += tmp.sum(axis=2)

    S0 = S_mc[0]
    for gi, yv in enumerate(grid_t):
        k_hit = int(np.sum(S0 > yv))
        if k_hit >= 20:
            p_mc = k_hit / n_mc
            se = math.sqrt(max(p_mc * (1.0 - p_mc), 1.0 / n_mc) / n_mc)
            assert U_sum_t[gi] >= p_mc - 4.0 * se - 1e-12

    T_mc = Q_t + S_mc
    for K_t, th in [(2, 3500.0), (2, 6000.0), (3, 150000.0), (3, 300000.0)]:
        bnd = sb.k_fold_product_tail(U_sum_t, grid_t, K_t, th, Q=Q_t)
        p_mc = float(np.mean(np.prod(T_mc[:K_t], axis=0) > th))
        se = math.sqrt(max(p_mc * (1.0 - p_mc), 1e-12) / n_mc)
        assert bnd >= p_mc - 4.0 * se - 1e-12
        print(f"  PASS Toy K={K_t} thresh={th:8.0f}: bound={bnd:.4e} >= MC={p_mc:.4e}")


if __name__ == "__main__":
    test_1_factored_transitions()
    test_2_tree_indep_dominance()
    test_3_lp_vs_exact_q2()
    test_4_bounds_vs_exact_dag_mc()
    test_5_multinomial_extraction()
    print("\nALL 5 VERIFICATION SUITES PASSED!")
