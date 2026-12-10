#!/usr/bin/env python3
"""Provable security bounds for standalone BGS-CC parameter sets in pqguard.

Computes two rigorous quantities for a standalone BGS-CC key (no hypertree, h = 0)
with parameters (K, L, r, b, u, c, E, delta):

1. Exact average-case coverage security -log2(rho(Q)) from Ren and Yu
   (ePrint 2026/2502, equations 21-28) across signing budgets Q = 256..65,536,
   evaluated with exact Python big-integer arithmetic for local covering tables
   f(m, v).
2. A provable upper bound on the unlucky-key probability Pr_H[S(H) < lambda] at
   Q = 256 signatures, where S(H) = -log2(P_forge(H)) is the realized security of
   one concrete key history H. The bound combines:
   - Pointwise monotone bucket excess Y = max(0, W - 2), satisfying T <= Q + sum Y.
   - Exact binary Merkle-tree prefix-coupled DP for owner-tree weight sums (1D and
     2D), with a dominating independent-subtree fallback for wide prefix spaces.
   - A collision-stratified partition-indexed L_p moment operator with layer-adaptive
     Holder merge weights and deterministic collision-stratified DAG caps.
   - A 2D active/singleton forward DP with Strassen 2D monotone-curve dominance for
     multi-active-block transitions.
   - One-bucket exact Multinomial extraction with tilted Poissonization and exact
     (B - 1)-fold upward-rounded convolution.

Usage:
    python3 analysis/security_bounds.py          # verify the locked-in F2 set (~15s)
    python3 analysis/security_bounds.py --all    # run all benchmark candidates (~2m)
"""

import argparse
import math
import time
from collections import defaultdict
from itertools import product

import numpy as np
from scipy.stats import binom, poisson

Q_DESIGN = 256
TARGET_LAMBDA = 127.0
Q_STEPS = [256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536]

# Locked-in pqguard parameter set (F2) and Pareto comparison candidates.
F2_SPEC = dict(
    name="F2",
    K=2,
    L=5,
    r=6,
    b=11,
    u=6,
    c=[0, 1, 1, 1, 1, 2],
    E=2,
    delta=65_536,
    q_dp=6,
    q_part=10,
    m_ex1d=9,
    m_ex2d=6,
)

BENCHMARK_SETS = [
    F2_SPEC,
    dict(name="Opt1", K=2, L=6, r=5, b=10, u=3, c=[0, 1, 1, 1, 1, 1, 2], E=3, delta=42_255, q_dp=5, q_part=10, m_ex1d=6, m_ex2d=5),
    dict(name="C",    K=2, L=6, r=5, b=10, u=3, c=[1, 1, 1, 1, 1, 1, 2], E=3, delta=38_428, q_dp=6, q_part=10, m_ex1d=5, m_ex2d=4),
    dict(name="D",    K=2, L=6, r=5, b=10, u=4, c=[1, 1, 1, 1, 1, 1, 2], E=3, delta=39_753, q_dp=6, q_part=10, m_ex1d=5, m_ex2d=4),
    dict(name="E",    K=2, L=6, r=5, b=10, u=5, c=[1, 1, 1, 1, 1, 1, 2], E=3, delta=43_668, q_dp=6, q_part=10, m_ex1d=5, m_ex2d=4),
    dict(name="Opt2", K=3, L=5, r=4, b=11, u=3, c=[0, 1, 1, 1, 1, 2],    E=2, delta=60_188, q_dp=6, q_part=11, m_ex1d=9, m_ex2d=6),
    dict(name="G",    K=3, L=5, r=4, b=11, u=5, c=[0, 0, 1, 1, 1, 2],    E=2, delta=35_540, q_dp=7, q_part=11, m_ex1d=9, m_ex2d=6),
    dict(name="H",    K=3, L=5, r=4, b=11, u=6, c=[0, 0, 1, 1, 1, 2],    E=2, delta=35_540, q_dp=7, q_part=11, m_ex1d=9, m_ex2d=6),
]


def int_partitions(n, max_v=None):
    if max_v is None:
        max_v = n
    if n == 0:
        yield ()
        return
    for v in range(min(n, max_v), 0, -1):
        for rest in int_partitions(n - v, v):
            yield (v,) + rest


def set_partitions(elems):
    if not elems:
        yield []
        return
    first = elems[0]
    for rest in set_partitions(elems[1:]):
        yield [(first,)] + rest
        for i in range(len(rest)):
            yield rest[:i] + [(first,) + rest[i]] + rest[i + 1 :]


def codebook(c, E):
    res = []

    def rec(idx, rem, cur):
        if idx == len(c):
            if rem == 0:
                res.append(tuple(cur))
            return
        for v in range(min(c[idx], rem) + 1):
            cur.append(v)
            rec(idx + 1, rem - v, cur)
            cur.pop()

    rec(0, E, [])
    return res


def conv2d_dict(d1, d2):
    out = defaultdict(float)
    for (a1, b1), p1 in d1.items():
        for (a2, b2), p2 in d2.items():
            out[(a1 + a2, b1 + b2)] += p1 * p2
    return dict(out)


def count_bounded_sum(caps, target):
    if target < 0 or any(cap < 0 for cap in caps):
        return 0
    dp = [0] * (target + 1)
    dp[0] = 1
    for cap in caps:
        ndp = [0] * (target + 1)
        s = 0
        for x in range(target + 1):
            s += dp[x]
            if x - cap - 1 >= 0:
                s -= dp[x - cap - 1]
            ndp[x] = s
        dp = ndp
    return dp[target]


def exact_average_security(cfg, q_steps=Q_STEPS):
    """Exact Ren & Yu (2026) average coverage security -log2(rho(Q)) across q_steps."""
    K, L, r, b, u = cfg["K"], cfg["L"], cfg["r"], cfg["b"], cfg["u"]
    c = tuple(cfg["c"])
    E = cfg["E"]
    t = 1 << L
    B = 1 << b
    O = 1 << u
    k = L + 1
    codewords = codebook(c, E)
    N = len(codewords)

    cw_space = N ** (K * r)
    cw_bits = (cw_space - 1).bit_length()
    eta = cw_space / (1 << cw_bits)
    tau = (cfg["delta"] / (1 << 32)) * eta

    # Choose q_max large enough that Bin(max(q_steps), 1/B) tail is negligible (< 1e-30).
    mu_max = max(q_steps) / B
    q_max = max(30, int(mu_max + 15.0 * math.sqrt(mu_max + 1.0) + 20))

    cbs_cache = {}

    def cbs(caps):
        if caps not in cbs_cache:
            cbs_cache[caps] = count_bounded_sum(caps, E)
        return cbs_cache[caps]

    h_ad = defaultdict(int)
    for e in codewords:
        for mask in range(1 << k):
            caps = tuple((e[j] - 1) if ((mask >> j) & 1) else c[j] for j in range(k))
            Ae = cbs(caps)
            De = 0
            for j in range(L):
                if not ((mask >> j) & 1):
                    pmask = mask & ((1 << j) - 1)
                    pcaps = tuple((e[x] - 1) if ((pmask >> x) & 1) else c[x] for x in range(k))
                    De += (1 << (L - 1 - j)) * cbs(pcaps)
            h_ad[(Ae, De)] += -1 if (mask.bit_count() & 1) else 1
    h_ad_items = [(a, d, co) for (a, d), co in h_ad.items() if co != 0]

    a_vals = sorted(set(a for a, _, _ in h_ad_items))
    d_vals = sorted(set(d for _, d, _ in h_ad_items))
    a_pows = {a: [1] * (q_max + 1) for a in a_vals}
    for a in a_vals:
        for v in range(1, q_max + 1):
            a_pows[a][v] = a_pows[a][v - 1] * a
    d_pows = {d: [1] * (q_max + 1) for d in d_vals}
    for d in d_vals:
        for w in range(1, q_max + 1):
            d_pows[d][w] = d_pows[d][w - 1] * d
    N_pows = [1] * (q_max + 2)
    tm1_pows = [1] * (q_max + 1)
    for i in range(1, q_max + 2):
        N_pows[i] = N_pows[i - 1] * N
    for i in range(1, q_max + 1):
        tm1_pows[i] = tm1_pows[i - 1] * (t - 1)

    def int_ratio_float(num, den):
        if num <= 0:
            return 0.0
        sn = max(0, num.bit_length() - 80)
        sd = max(0, den.bit_length() - 80)
        return math.ldexp((num >> sn) / (den >> sd), sn - sd)

    f_mat = np.zeros((q_max + 1, q_max + 1), dtype=np.float64)
    for m in range(1, q_max + 1):
        Nm1 = N_pows[m + 1]
        for v in range(1, m + 1):
            w = m - v
            num = 0
            for a, d, co in h_ad_items:
                if a == 0 and v > 0:
                    continue
                if d == 0 and w > 0:
                    continue
                num += co * a_pows[a][v] * d_pows[d][w]
            f_mat[m, v] = int_ratio_float(num, Nm1 * tm1_pows[w])

    b_t = [binom.pmf(np.arange(n + 1), n, 1.0 / t) for n in range(q_max + 1)]
    C = np.zeros(q_max + 1, dtype=np.float64)
    for q in range(1, q_max + 1):
        M = np.zeros((q, q), dtype=np.float64)
        for j in range(1, q + 1):
            bv = b_t[j]
            bu = b_t[q - j]
            for v in range(1, j + 1):
                M[j - 1, v - 1 : v + q - j] += (bv[v] * f_mat[j, v]) * bu
        vec = binom.pmf(np.arange(1, q + 1), q, 1.0 / O)
        for _ in range(r):
            vec = vec @ M
        C[q] = float(np.sum(vec))

    qs = np.arange(q_max + 1)
    out = {}
    for Q_val in q_steps:
        pmf = binom.pmf(qs, Q_val, 1.0 / B)
        tail = float(binom.sf(q_max, Q_val, 1.0 / B))
        db = float(np.dot(pmf, C)) + tail
        out[Q_val] = -math.log2(tau * (db ** K))
    return out


class OwnerPrimitives:
    """Exact and dominating local leaf-weight distributions inside one height-L owner tree."""

    def __init__(self, c, E, m_max=15, m_ex1d=9, m_ex2d=6):
        self.c = list(c)
        self.E = E
        self.L = len(c) - 1
        self.t = 1 << self.L
        self.cb = codebook(c, E)
        self.N = len(self.cb)
        self.m_max = m_max
        self.m_ex1d = m_ex1d
        self.m_ex2d = m_ex2d

        dims = [ci + 1 for ci in c]
        n_states = 1
        for d in dims:
            n_states *= d
        self.n_states = n_states
        strides = []
        s = 1
        for d in reversed(dims):
            strides.append(s)
            s *= d
        strides.reverse()
        self.strides = strides

        def enc(v):
            return sum(a * b for a, b in zip(v, strides))

        def dec(idx):
            v = [0] * (self.L + 1)
            rem = idx
            for k in range(self.L + 1):
                v[k] = rem // strides[k]
                rem %= strides[k]
            return tuple(v)

        self.enc = enc
        self.states = [dec(i) for i in range(n_states)]
        self.w_of = np.array(
            [sum(1 for e in self.cb if all(ei <= di for ei, di in zip(e, st))) for st in self.states],
            dtype=np.int64,
        )
        self.max_tbl = np.array(
            [
                [enc([max(a, b) for a, b in zip(self.states[i], self.states[j])]) for j in range(n_states)]
                for i in range(n_states)
            ],
            dtype=np.int32,
        )
        self.max_flat = self.max_tbl.ravel()

        p_s1 = np.zeros(n_states)
        for f in self.cb:
            p_s1[enc(f)] += 1.0 / self.N
        self.same_pow = [np.zeros(n_states)]
        self.same_pow[0][0] = 1.0
        for _ in range(m_max):
            self.same_pow.append(self.conv_st(self.same_pow[-1], p_s1))

        self.same_m = {}
        for m in range(1, m_max + 1):
            wd = np.zeros(self.N + 1)
            np.add.at(wd, self.w_of, self.same_pow[m])
            self.same_m[m] = [(int(w), float(wd[w])) for w in np.nonzero(wd)[0]]

        proj_j = np.zeros((self.L, n_states), dtype=np.int32)
        for j in range(self.L):
            for st_i, st in enumerate(self.states):
                proj_j[j, st_i] = enc(list(st[:j]) + [c[j]] + [0] * (self.L - j))
        self.proj_j = proj_j
        pj_arr = [(1 << (self.L - 1 - j)) / (self.t - 1.0) for j in range(self.L)]
        w1_j = [self.w_of[self.max_tbl[np.arange(n_states)[:, None], proj_j[j][None, :]]] for j in range(self.L)]
        w2_j = [self.w_of[self.max_tbl[np.arange(n_states)[None, :], proj_j[j][:, None]]] for j in range(self.L)]
        self.joint2 = {}
        for r1 in range(1, m_max):
            for r2 in range(1, m_max - r1 + 1):
                pmat = np.outer(self.same_pow[r1], self.same_pow[r2])
                nz1, nz2 = np.nonzero(pmat)
                probs = pmat[nz1, nz2]
                acc = np.zeros((self.N + 1, self.N + 1))
                for j in range(self.L):
                    np.add.at(acc, (w1_j[j][nz1, nz2], w2_j[j][nz1, nz2]), probs * pj_arr[j])
                a1, a2 = np.nonzero(acc)
                self.joint2[(r1, r2)] = [(int(x), int(y), float(acc[x, y])) for x, y in zip(a1, a2)]

        self.proj_j_dist = {}
        for j in range(self.L):
            for r in range(1, m_max + 1):
                pmf = np.zeros(n_states)
                np.add.at(pmf, proj_j[j], self.same_pow[r])
                self.proj_j_dist[(j, r)] = pmf
        self.bucket_sizes = [1 << (self.L - 1 - j) for j in range(self.L)]
        self.rem_sizes = [sum(self.bucket_sizes[j:]) for j in range(self.L + 1)]
        self._memo_other_st = {}
        self._w_single_cache = {}

        # Dominating per-leaf weights when all depths <= jmax are capped to c_k.
        self.w_tail_arr = {}
        self.w_tail_dict = {}
        for jmax in range(-1, self.L):
            cap_st = enc(list(c[: jmax + 1]) + [0] * (self.L - jmax))
            w_mapped = self.w_of[self.max_tbl[:, cap_st]]
            for ru in range(1, m_max + 1):
                pmf = np.zeros(self.N + 1)
                np.add.at(pmf, w_mapped, self.same_pow[ru])
                self.w_tail_arr[(ru, jmax)] = pmf[: int(np.nonzero(pmf)[0][-1]) + 1]
                self.w_tail_dict[(ru, jmax)] = {int(w): float(pmf[w]) for w in np.nonzero(pmf)[0]}

        self._memo_ti1d = {}
        self._memo_ti2d = {}
        self._reach_cache = {}
        self._leaf1d_cache = {}
        self._marg1d_cache = {}
        self._memo1d = {}
        self._leaf2d_cache = {}
        self._marg2d_cache = {}
        self._memo2d = {}

    def conv_st(self, p1, p2):
        return np.bincount(self.max_flat, weights=np.outer(p1, p2).ravel(), minlength=self.n_states)

    def _exact_other_st(self, j, items):
        """Exact without-replacement hypergeometric distribution over divergence buckets D_0..D_{L-1}."""
        key = (j, items)
        if key in self._memo_other_st:
            return self._memo_other_st[key]
        s_rem = len(items)
        if s_rem == 0:
            p = np.zeros(self.n_states)
            p[0] = 1.0
            self._memo_other_st[key] = p
            return p
        if j == self.L - 1:
            if s_rem > self.bucket_sizes[j]:
                return None
            p = self.proj_j_dist[(j, items[0])].copy()
            for rv in items[1:]:
                p = self.conv_st(p, self.proj_j_dist[(j, rv)])
            self._memo_other_st[key] = p
            return p
        Dj = self.bucket_sizes[j]
        R_tot = self.rem_sizes[j]
        R_nxt = self.rem_sizes[j + 1]
        groups = [(rv, items.count(rv)) for rv in sorted(set(items), reverse=True)]
        denom = math.comb(R_tot, s_rem)
        out = np.zeros(self.n_states)

        def rec(gi, ways, in_j, rest):
            if gi == len(groups):
                kj = len(in_j)
                kr = len(rest)
                if kj > Dj or kr > R_nxt:
                    return
                pr = ways * math.comb(Dj, kj) * math.comb(R_nxt, kr) / (denom * math.comb(s_rem, kj))
                if pr == 0.0:
                    return
                p_rest = self._exact_other_st(j + 1, tuple(sorted(rest, reverse=True)))
                if p_rest is None:
                    return
                p_cur = p_rest
                for rv in in_j:
                    p_cur = self.conv_st(p_cur, self.proj_j_dist[(j, rv)])
                out[:] += pr * p_cur
                return
            rv, cnt = groups[gi]
            for a in range(cnt + 1):
                rec(gi + 1, ways * math.comb(cnt, a), in_j + [rv] * a, rest + [rv] * (cnt - a))

        rec(0, 1, [], [])
        self._memo_other_st[key] = out
        return out

    def exact_w_single_pmf(self, r0, other_items):
        key = (r0, tuple(sorted(other_items, reverse=True)))
        if key in self._w_single_cache:
            return self._w_single_cache[key]
        p_o = self._exact_other_st(0, key[1])
        p_tot = self.conv_st(self.same_pow[r0], p_o)
        wd = np.zeros(self.N + 1)
        np.add.at(wd, self.w_of, p_tot)
        self._w_single_cache[key] = wd
        return wd

    def _pmax(self, u1, u2):
        return tuple(a if a >= b else b for a, b in zip(u1, u2))

    def _reach_prefs(self, d, tot_m):
        key = (d, tot_m)
        if key in self._reach_cache:
            return self._reach_cache[key]
        p_vec = self.same_pow[min(tot_m, self.m_max)]
        prefs = sorted(set(self.states[i][:d] for i in np.nonzero(p_vec)[0]))
        self._reach_cache[key] = prefs
        return prefs

    def _get_leaf_1d(self, d, ru, u):
        key = (d, ru, u)
        if key in self._leaf1d_cache:
            return self._leaf1d_cache[key]
        u_full = self.enc(list(u) + [0] * (self.L + 1 - d))
        p_vec = self.same_pow[ru]
        nz = np.nonzero(p_vec)[0]
        res = {}
        for st_i in nz:
            pr = float(p_vec[st_i])
            pk = self.states[st_i][:d]
            w = int(self.w_of[self.max_tbl[st_i, u_full]])
            arr = res.get(pk)
            if arr is None:
                arr = np.zeros(self.N + 1)
                res[pk] = arr
            arr[w] += pr
        res = {k: v[: int(np.nonzero(v)[0][-1]) + 1] for k, v in res.items()}
        self._leaf1d_cache[key] = res
        return res

    def _solve_1d_marg(self, dp, rho, u_ch):
        key = (dp, rho, u_ch)
        if key in self._marg1d_cache:
            return self._marg1d_cache[key]
        sub = self._solve_1d_exact(dp + 1, rho, u_ch)
        out = {}
        for pc, arr in sub.items():
            pk = pc[:dp]
            cur = out.get(pk)
            if cur is None:
                out[pk] = arr.copy()
            elif len(arr) > len(cur):
                n = arr.copy()
                n[: len(cur)] += cur
                out[pk] = n
            else:
                cur[: len(arr)] += arr
        self._marg1d_cache[key] = out
        return out

    def _solve_1d_exact(self, d, rho, u):
        """Exact binary Merkle-tree prefix-coupled DP for the sum of leaf weights."""
        key = (d, rho, u)
        if key in self._memo1d:
            return self._memo1d[key]
        s = len(rho)
        if s == 1:
            res = self._get_leaf_1d(d, rho[0], u)
            self._memo1d[key] = res
            return res
        h = self.L - d
        half = 1 << (h - 1)
        full = 1 << h
        groups = [(rv, rho.count(rv)) for rv in sorted(set(rho), reverse=True)]
        denom = math.comb(full, s)
        out = {}
        cd = self.c[d]

        def add_to(pk, arr, sc):
            cur = out.get(pk)
            if cur is None:
                out[pk] = arr * sc
            elif len(arr) > len(cur):
                n = arr * sc
                n[: len(cur)] += cur
                out[pk] = n
            else:
                cur[: len(arr)] += arr * sc

        def rec(gi, ways, lL, lR):
            if gi == len(groups):
                kL = len(lL)
                kR = len(lR)
                if kL > half or kR > half:
                    return
                pr = ways * math.comb(half, kL) * math.comb(half, kR) / (denom * math.comb(s, kL))
                if pr == 0.0:
                    return
                if kL == 0 or kR == 0:
                    for pk, arr in self._solve_1d_marg(d, rho, u + (0,)).items():
                        add_to(pk, arr, pr)
                else:
                    rL = tuple(sorted(lL, reverse=True))
                    rR = tuple(sorted(lR, reverse=True))
                    pL = self._reach_prefs(d, sum(rL))
                    pR = self._reach_prefs(d, sum(rR))
                    Lb = {b: self._solve_1d_marg(d, rL, self._pmax(u, b) + (cd,)) for b in pR}
                    Ra = {a: self._solve_1d_marg(d, rR, self._pmax(u, a) + (cd,)) for a in pL}
                    for a in pL:
                        mR = Ra[a]
                        for b in pR:
                            aL = Lb[b].get(a)
                            aR = mR.get(b)
                            if aL is not None and aR is not None:
                                add_to(self._pmax(a, b), np.convolve(aL, aR), pr)
                return
            rv, cnt = groups[gi]
            for a in range(cnt + 1):
                rec(gi + 1, ways * math.comb(cnt, a), lL + [rv] * a, lR + [rv] * (cnt - a))

        rec(0, 1, [], [])
        self._memo1d[key] = out
        return out

    def _solve_ti1d(self, d, rho, d_ext):
        """Dominating independent-subtree DP tracking only deepest external split depth."""
        key = (d, rho, d_ext)
        if key in self._memo_ti1d:
            return self._memo_ti1d[key]
        s = len(rho)
        if s == 1:
            res = self.w_tail_arr[(rho[0], d_ext)]
            self._memo_ti1d[key] = res
            return res
        h = self.L - d
        half = 1 << (h - 1)
        full = 1 << h
        groups = [(rv, rho.count(rv)) for rv in sorted(set(rho), reverse=True)]
        denom = math.comb(full, s)
        out = np.zeros(s * self.N + 1)

        def rec(gi, ways, lL, lR):
            if gi == len(groups):
                kL = len(lL)
                kR = len(lR)
                if kL > half or kR > half:
                    return
                pr = ways * math.comb(half, kL) * math.comb(half, kR) / (denom * math.comb(s, kL))
                if pr == 0.0:
                    return
                if kL == 0 or kR == 0:
                    sub = self._solve_ti1d(d + 1, rho, d_ext)
                else:
                    sub = np.convolve(
                        self._solve_ti1d(d + 1, tuple(sorted(lL, reverse=True)), d),
                        self._solve_ti1d(d + 1, tuple(sorted(lR, reverse=True)), d),
                    )
                out[: len(sub)] += pr * sub
                return
            rv, cnt = groups[gi]
            for a in range(cnt + 1):
                rec(gi + 1, ways * math.comb(cnt, a), lL + [rv] * a, lR + [rv] * (cnt - a))

        rec(0, 1, [], [])
        nz = np.nonzero(out)[0]
        res = out[: int(nz[-1]) + 1] if len(nz) > 0 else np.array([1.0])
        self._memo_ti1d[key] = res
        return res

    def S_pmf_for_rho(self, rho):
        s = len(rho)
        if s == 1:
            arr = np.zeros(self.N + 1)
            for w, pr in self.same_m[rho[0]]:
                arr[w] = pr
            return arr
        if s == 2:
            arr = np.zeros(2 * self.N + 1)
            for w1, w2, pr in self.joint2[(rho[0], rho[1])]:
                arr[w1 + w2] += pr
            return arr
        if sum(rho) <= self.m_ex1d:
            return self._solve_1d_exact(0, tuple(sorted(rho, reverse=True)), ())[()]
        return self._solve_ti1d(0, tuple(sorted(rho, reverse=True)), -1)

    def build_S_pmf_by_m(self, m_cap):
        fall = [1.0] * (m_cap + 1)
        for k in range(1, m_cap + 1):
            fall[k] = fall[k - 1] * (self.t - k + 1) / self.t
        S_pmf = {}
        for m in range(1, m_cap + 1):
            mf = math.factorial(m)
            tot = np.zeros(m * self.N + 1)
            for rho in int_partitions(m):
                k = len(rho)
                den = 1
                for rv in rho:
                    den *= math.factorial(rv)
                for rv in set(rho):
                    den *= math.factorial(rho.count(rv))
                pr_rho = (mf // den) * fall[k] / (self.t ** (m - k))
                pmf_r = self.S_pmf_for_rho(rho)
                tot[: len(pmf_r)] += pr_rho * pmf_r
            S_pmf[m] = tot
        return S_pmf

    def _get_leaf_2d(self, d, ru, isA, u):
        key = (d, ru, isA, u)
        if key in self._leaf2d_cache:
            return self._leaf2d_cache[key]
        u_full = self.enc(list(u) + [0] * (self.L + 1 - d))
        p_vec = self.same_pow[ru]
        nz = np.nonzero(p_vec)[0]
        res = {}
        for st_i in nz:
            pr = float(p_vec[st_i])
            pk = self.states[st_i][:d]
            w = int(self.w_of[self.max_tbl[st_i, u_full]])
            d_p = res.get(pk)
            if d_p is None:
                d_p = {}
                res[pk] = d_p
            k2 = (w, 0) if isA else (0, w)
            d_p[k2] = d_p.get(k2, 0.0) + pr
        self._leaf2d_cache[key] = res
        return res

    def _solve_2d_marg(self, dp, items, u_ch):
        key = (dp, items, u_ch)
        if key in self._marg2d_cache:
            return self._marg2d_cache[key]
        sub = self._solve_2d_exact(dp + 1, items, u_ch)
        out = {}
        for pc, d2 in sub.items():
            pk = pc[:dp]
            cur = out.get(pk)
            if cur is None:
                out[pk] = dict(d2)
            else:
                for k2, pv in d2.items():
                    cur[k2] = cur.get(k2, 0.0) + pv
        self._marg2d_cache[key] = out
        return out

    def _solve_2d_exact(self, d, items, u):
        key = (d, items, u)
        if key in self._memo2d:
            return self._memo2d[key]
        s = len(items)
        if s == 1:
            res = self._get_leaf_2d(d, items[0][0], items[0][1], u)
            self._memo2d[key] = res
            return res
        h = self.L - d
        half = 1 << (h - 1)
        full = 1 << h
        groups = [(it, items.count(it)) for it in sorted(set(items), reverse=True)]
        denom = math.comb(full, s)
        out = {}
        cd = self.c[d]

        def add_to(pk, d2, sc):
            cur = out.get(pk)
            if cur is None:
                out[pk] = {k2: pv * sc for k2, pv in d2.items()}
            else:
                for k2, pv in d2.items():
                    cur[k2] = cur.get(k2, 0.0) + pv * sc

        def rec(gi, ways, lL, lR):
            if gi == len(groups):
                kL = len(lL)
                kR = len(lR)
                if kL > half or kR > half:
                    return
                pr = ways * math.comb(half, kL) * math.comb(half, kR) / (denom * math.comb(s, kL))
                if pr == 0.0:
                    return
                if kL == 0 or kR == 0:
                    for pk, d2 in self._solve_2d_marg(d, items, u + (0,)).items():
                        add_to(pk, d2, pr)
                else:
                    itL = tuple(sorted(lL, reverse=True))
                    itR = tuple(sorted(lR, reverse=True))
                    pL = self._reach_prefs(d, sum(x[0] for x in itL))
                    pR = self._reach_prefs(d, sum(x[0] for x in itR))
                    Lb = {b: self._solve_2d_marg(d, itL, self._pmax(u, b) + (cd,)) for b in pR}
                    Ra = {a: self._solve_2d_marg(d, itR, self._pmax(u, a) + (cd,)) for a in pL}
                    for a in pL:
                        mR = Ra[a]
                        for b in pR:
                            dL = Lb[b].get(a)
                            dR = mR.get(b)
                            if dL is not None and dR is not None:
                                add_to(self._pmax(a, b), conv2d_dict(dL, dR), pr)
                return
            it, cnt = groups[gi]
            for a in range(cnt + 1):
                rec(gi + 1, ways * math.comb(cnt, a), lL + [it] * a, lR + [it] * (cnt - a))

        rec(0, 1, [], [])
        self._memo2d[key] = out
        return out

    def _solve_ti2d(self, d, items, d_ext):
        key = (d, items, d_ext)
        if key in self._memo_ti2d:
            return self._memo_ti2d[key]
        s = len(items)
        if s == 1:
            ru, isA = items[0]
            res = {(w, 0) if isA else (0, w): pr for w, pr in self.w_tail_dict[(ru, d_ext)].items()}
            self._memo_ti2d[key] = res
            return res
        h = self.L - d
        half = 1 << (h - 1)
        full = 1 << h
        groups = [(it, items.count(it)) for it in sorted(set(items), reverse=True)]
        denom = math.comb(full, s)
        out = defaultdict(float)

        def rec(gi, ways, lL, lR):
            if gi == len(groups):
                kL = len(lL)
                kR = len(lR)
                if kL > half or kR > half:
                    return
                pr = ways * math.comb(half, kL) * math.comb(half, kR) / (denom * math.comb(s, kL))
                if pr == 0.0:
                    return
                if kL == 0 or kR == 0:
                    for k, pv in self._solve_ti2d(d + 1, items, d_ext).items():
                        out[k] += pr * pv
                else:
                    dL = self._solve_ti2d(d + 1, tuple(sorted(lL, reverse=True)), d)
                    dR = self._solve_ti2d(d + 1, tuple(sorted(lR, reverse=True)), d)
                    for k, pv in conv2d_dict(dL, dR).items():
                        out[k] += pr * pv
                return
            it, cnt = groups[gi]
            for a in range(cnt + 1):
                rec(gi + 1, ways * math.comb(cnt, a), lL + [it] * a, lR + [it] * (cnt - a))

        rec(0, 1, [], [])
        self._memo_ti2d[key] = dict(out)
        return self._memo_ti2d[key]

    def joint_2d_single_block(self, m, rA, nB):
        s = len(rA) + nB
        if s == 1:
            return [(w, 0, pr) for w, pr in self.same_m[m]]
        if s == 2:
            if len(rA) == 2:
                acc = defaultdict(float)
                for w1, w2, pr in self.joint2[(rA[0], rA[1])]:
                    acc[w1 + w2] += pr
                return [(sv, 0, pr) for sv, pr in acc.items()]
            if len(rA) == 0:
                acc = defaultdict(float)
                for w1, w2, pr in self.joint2[(1, 1)]:
                    acc[w1 + w2] += pr
                return [(0, sv, pr) for sv, pr in acc.items()]
            return self.joint2[(rA[0], 1)]
        items = tuple(sorted([(rv, 1) for rv in rA] + [(1, 0)] * nB, reverse=True))
        if m <= self.m_ex2d:
            d2 = self._solve_2d_exact(0, items, ())[()]
        else:
            d2 = self._solve_ti2d(0, items, -1)
        # Keep every positive probability mass so ultra-rare bounds cannot drop tail mass.
        return [(a, b, pr) for (a, b), pr in d2.items() if pr > 0.0]


def exact_q2_W(prim, r_layers, O):
    """Exact 2-state Markov DP for q = 2 signatures in one bucket."""
    t = prim.t
    same_pmf = prim.same_m[2]
    split_sum = defaultdict(float)
    for w1, w2, pr in prim.joint2[(1, 1)]:
        split_sum[w1 + w2] += pr
    split_pmf = list(split_sum.items())
    dp_same = {1: 1.0 / O}
    dp_diff = {2: (O - 1.0) / O}
    for _ in range(r_layers - 1):
        ns = defaultdict(float)
        nd = defaultdict(float)
        for f, pr in dp_same.items():
            for w, pw in same_pmf:
                ns[f * w] += pr * (1.0 / t) * pw
            for sv, ps in split_pmf:
                nd[f * sv] += pr * ((t - 1.0) / t) * ps
        for f, pr in dp_diff.items():
            ns[f] += pr * (1.0 / t)
            nd[f] += pr * ((t - 1.0) / t)
        dp_same, dp_diff = ns, nd
    W_pmf = defaultdict(float)
    for f, pr in dp_same.items():
        for w, pw in same_pmf:
            W_pmf[f * w] += pr * (1.0 / t) * pw
        for sv, ps in split_pmf:
            W_pmf[f * sv] += pr * ((t - 1.0) / t) * ps
    for f, pr in dp_diff.items():
        W_pmf[f] += pr
    return dict(W_pmf)


def compute_W_det_stratified(prim, q, r_layers, O, S_pmf_by_m, c_cap=16):
    """Deterministic upper bound on W conditioned on cumulative collision count c."""
    Smax = {
        m: (int(np.nonzero(S_pmf_by_m[m])[0][-1]) if m in S_pmf_by_m else m * prim.N)
        for m in range(1, q + 1)
    }
    Smax_mono = {1: 1}
    for m in range(2, q + 1):
        Smax_mono[m] = max(Smax_mono[m - 1], Smax[m])
    layer0 = {}
    for lam in int_partitions(q):
        if len(lam) > O:
            continue
        dc0 = q - len(lam)
        val = sum(Smax_mono[m] for m in lam)
        if dc0 not in layer0 or val > layer0[dc0]:
            layer0[dc0] = val
    cur = layer0
    for _ in range(1, r_layers):
        nxt = {}
        for c_prev, v_prev in cur.items():
            for dc in range(0, q):
                c_new = c_prev + dc
                val = v_prev * Smax_mono[dc + 1]
                if c_new not in nxt or val > nxt[c_new]:
                    nxt[c_new] = val
        cur = nxt
    W_det_c = [0] * (c_cap + 1)
    for c_tot, val in cur.items():
        idx = min(c_tot, c_cap)
        if val > W_det_c[idx]:
            W_det_c[idx] = val
    return W_det_c


_TRANS_CACHE = {}


def get_partition_transitions_fast(q, t):
    """Exact factored transition builder avoiding O(Bell(q)) set-partition enumeration."""
    key = (q, t)
    if key in _TRANS_CACHE:
        return _TRANS_CACHE[key]
    parts = list(int_partitions(q))
    states = [(lam, m) for lam in parts for m in sorted(set(lam), reverse=True)]
    st_idx = {st: i for i, st in enumerate(states)}
    fall = [1.0] * (q + 1)
    for k in range(1, q + 1):
        fall[k] = fall[k - 1] * (t - k + 1) / t

    dp_urns_init = {}

    def dist_with_init(n_rem, init_ex, k_emp):
        key_d = (n_rem, init_ex, k_emp)
        if key_d in dp_urns_init:
            return dp_urns_init[key_d]
        tot_u = float(len(init_ex) + k_emp)
        cur = {init_ex: 1.0}
        for _ in range(n_rem):
            nxt = defaultdict(float)
            for urns, pr in cur.items():
                k_occ = len(urns)
                i = 0
                while i < k_occ:
                    v = urns[i]
                    j = i + 1
                    while j < k_occ and urns[j] == v:
                        j += 1
                    nu = list(urns)
                    nu[i] = v + 1
                    nu.sort(reverse=True)
                    nxt[tuple(nu)] += pr * ((j - i) / tot_u)
                    i = j
                if k_occ < tot_u:
                    nxt[urns + (1,)] += pr * ((tot_u - k_occ) / tot_u)
            cur = nxt
        dp_urns_init[key_d] = dict(cur)
        return dp_urns_init[key_d]

    edges = defaultdict(list)
    inv_t = 1.0 / t
    one_m = 1.0 - inv_t
    bin_p = {
        (m, h): math.comb(m, h) * (inv_t ** h) * (one_m ** (m - h))
        for m in range(1, q + 1)
        for h in range(m + 1)
    }

    for s0_i, (lam0, m_rep) in enumerate(states):
        oth_blocks = list(lam0)
        oth_blocks.remove(m_rep)
        hit_dist = {(0, ()): 1.0}
        for ma in oth_blocks:
            nxt = defaultdict(float)
            for (hs, sig), pr in hit_dist.items():
                nxt[(hs, sig)] += pr * bin_p[(ma, 0)]
                for h in range(1, ma + 1):
                    ns = tuple(sorted(sig + ((ma, h),), reverse=True))
                    nxt[(hs + h, ns)] += pr * bin_p[(ma, h)]
            hit_dist = nxt

        mf = math.factorial(m_rep)
        edge_agg = defaultdict(float)
        for rho in int_partitions(m_rep):
            s = len(rho)
            den = 1
            for rv in rho:
                den *= math.factorial(rv)
            for rv in set(rho):
                den *= math.factorial(rho.count(rv))
            pr_rho = (mf // den) * fall[s] / (t ** (m_rep - s))
            for r0 in sorted(set(rho), reverse=True):
                cnt_r0 = rho.count(r0)
                idx_r0 = rho.index(r0)
                rho_oth = rho[:idx_r0] + rho[idx_r0 + 1 :]
                for (hs, oth_sig), pr_h in hit_dist.items():
                    m_new = r0 + hs
                    n_rem = (q - m_rep) - hs
                    pr_base = pr_rho * cnt_r0 * pr_h
                    for other_urns, pr_u in dist_with_init(n_rem, rho_oth, t - s).items():
                        lam1 = tuple(sorted(other_urns + (m_new,), reverse=True))
                        edge_agg[(st_idx[(lam1, m_new)], r0, rho_oth, oth_sig)] += pr_base * pr_u
        edges[s0_i] = list(edge_agg.items())
    res = (parts, states, st_idx, edges)
    _TRANS_CACHE[key] = res
    return res


def run_bt1_partition_lp(prim, q, r_layers, O, out_grid, S_pmf_by_m, p_grid, c_cap=16):
    """Collision-stratified partition-indexed L_p moment operator with Holder merge weights."""
    t = prim.t
    parts, states, st_idx, edges = get_partition_transitions_fast(q, t)
    n_st = len(states)
    dc_of_st = np.array([q - len(lam) for lam, _ in states], dtype=np.int32)
    count_of_st = np.array([lam.count(m) for lam, m in states], dtype=np.float64)
    m_of_st = np.array([m for _, m in states], dtype=np.int32)
    W_det_c = compute_W_det_stratified(prim, q, r_layers, O, S_pmf_by_m, c_cap=c_cap)

    w_keys = set()
    for s0_i in range(n_st):
        for (_, r0, rho_oth, _), _ in edges[s0_i]:
            w_keys.add((r0, rho_oth))
    w_pmfs = {k: prim.exact_w_single_pmf(k[0], k[1]) for k in w_keys}

    no_merge_items = {}
    merge_edges_raw = []
    for s0_i in range(n_st):
        lam0, _ = states[s0_i]
        by_m = {}
        by_0 = {}
        for (s1_i, r0, rho_oth, oth_sig), pr_e in edges[s0_i]:
            if not oth_sig:
                by_0.setdefault(s1_i, []).append(((r0, rho_oth), pr_e))
            else:
                oth_sts = tuple(sorted(st_idx[(lam0, ma)] for ma, _ in oth_sig))
                by_m.setdefault((s1_i, oth_sts), []).append(((r0, rho_oth), pr_e))
        no_merge_items[s0_i] = list(by_0.items())
        for (s1_i, oth_sts), items in by_m.items():
            merge_edges_raw.append((s0_i, s1_i, oth_sts, items))

    n_me = len(merge_edges_raw)
    me_s0 = np.array([x[0] for x in merge_edges_raw], dtype=np.int32)
    me_s1 = np.array([x[1] for x in merge_edges_raw], dtype=np.int32)
    me_dc1 = dc_of_st[me_s1]
    me_oth_e = []
    me_oth_s = []
    for ei, (_, _, oth_sts, _) in enumerate(merge_edges_raw):
        for ost in oth_sts:
            me_oth_e.append(ei)
            me_oth_s.append(ost)
    me_oth_e = np.array(me_oth_e, dtype=np.int32)
    me_oth_s = np.array(me_oth_s, dtype=np.int32)
    n_tot = (c_cap + 1) * n_st

    lam_to_sts = {}
    for idx, (lam, m) in enumerate(states):
        lam_to_sts.setdefault(lam, []).append((idx, m))

    fall_O = [1.0] * (q + 1)
    for k in range(1, q + 1):
        fall_O[k] = fall_O[k - 1] * max(0, O - k + 1) / O
    qf = math.factorial(q)
    init_V = np.zeros((c_cap + 1, n_st))
    for lam in parts:
        k = len(lam)
        if k > O:
            continue
        den = 1
        for m in lam:
            den *= math.factorial(m)
        for m in set(lam):
            den *= math.factorial(lam.count(m))
        pr_lam = (qf // den) * fall_O[k] / (O ** (q - k))
        c0 = min(q - k, c_cap)
        for m in set(lam):
            init_V[c0, st_idx[(lam, m)]] += pr_lam * lam.count(m)

    def col_pmf(n_urns):
        d = np.zeros(q)
        f_u = [1.0] * (q + 1)
        for k in range(1, q + 1):
            f_u[k] = f_u[k - 1] * max(0, n_urns - k + 1) / n_urns
        for lam in parts:
            k = len(lam)
            if k > n_urns:
                continue
            den = 1
            for m in lam:
                den *= math.factorial(m)
            for m in set(lam):
                den *= math.factorial(lam.count(m))
            d[q - k] += (qf // den) * f_u[k] / (n_urns ** (q - k))
        return d

    pc = col_pmf(O)
    pt = col_pmf(t)
    for _ in range(r_layers - 1):
        pc = np.convolve(pc, pt)
    P_C = np.zeros(c_cap + 1)
    for c_tot, pr in enumerate(pc):
        P_C[min(c_tot, c_cap)] += pr

    G = len(out_grid)
    w_thresh = out_grid + 3.0
    log_w = np.log(w_thresh)
    U_c = np.broadcast_to(P_C[:, None], (c_cap + 1, G)).copy()
    for c_i in range(c_cap + 1):
        U_c[c_i, w_thresh > W_det_c[c_i]] = 0.0

    for p in p_grid:
        if p * math.log(max(2, prim.N)) > 650.0:
            continue
        vals_N = np.arange(prim.N + 1, dtype=np.float64) ** p
        Ew = {k: float(np.dot(pmf, vals_N)) for k, pmf in w_pmfs.items()}
        log_ES = {}
        for m in range(1, q + 1):
            pmf_s = S_pmf_by_m[m]
            nz = np.nonzero(pmf_s)[0]
            terms = np.log(pmf_s[nz]) + p * np.log(nz.astype(np.float64))
            tm = float(terms.max())
            log_ES[m] = tm + math.log(float(np.sum(np.exp(terms - tm))))
        w_scale_m = np.array(
            [0.0] + [(sum(pr * (w ** p) for w, pr in prim.same_m[m])) ** (1.0 / p) for m in range(1, q + 1)]
        )
        w_scale_st = w_scale_m[m_of_st]

        M0 = np.zeros((n_st, n_st))
        for s0_i in range(n_st):
            for s1_i, items in no_merge_items[s0_i]:
                M0[s0_i, s1_i] = sum(pr_e * Ew[wk] for wk, pr_e in items)
        me_csum = np.array([sum(pr_e * Ew[wk] for wk, pr_e in x[3]) for x in merge_edges_raw], dtype=np.float64)

        inv_p = 1.0 / p
        one_m_p = 1.0 - p
        V = init_V.copy()
        row_log = np.zeros(c_cap + 1)
        for _ in range(r_layers - 1):
            V_nxt = np.zeros((c_cap + 1, n_st))
            m_scale = max(float(M0.max()), float(me_csum.max()) if n_me > 0 else 0.0, 1.0)
            M0_s = M0 / m_scale
            me_s = me_csum / m_scale
            log_ms = math.log(m_scale)
            r_max = V.max(axis=1)
            pos_r = r_max > 0.0
            V_unit = np.zeros_like(V)
            V_unit[pos_r] = V[pos_r] / r_max[pos_r, None]
            assert np.all((V[pos_r] > 0.0) == (V_unit[pos_r] > 0.0)), "V_unit underflow"
            cur_rlog = row_log.copy()
            cur_rlog[pos_r] += np.log(r_max[pos_r]) + log_ms

            VM0 = V_unit @ M0_s
            if n_me > 0:
                mu = np.where(V_unit > 0.0, ((V_unit / count_of_st[None, :]) ** inv_p) * w_scale_st[None, :], 0.0)
                mu_self = mu[:, me_s0]
                tot_mu = mu_self.copy()
                np.add.at(tot_mu, (slice(None), me_oth_e), mu[:, me_oth_s])
                with np.errstate(divide="ignore", invalid="ignore"):
                    ratio = np.where(mu_self > 0.0, mu_self / tot_mu, 1.0)
                pen = np.where(mu_self > 0.0, ratio ** one_m_p, 0.0)
                me_contrib = V_unit[:, me_s0] * pen * me_s[None, :]

            nxt_rlog = np.full(c_cap + 1, -1e300)
            for c0 in range(c_cap + 1):
                if not pos_r[c0]:
                    continue
                rl = cur_rlog[c0]
                for dc in range(q):
                    c1 = min(c_cap, c0 + dc)
                    if rl > nxt_rlog[c1]:
                        nxt_rlog[c1] = rl
            for c0 in range(c_cap + 1):
                if not pos_r[c0]:
                    continue
                rl = cur_rlog[c0]
                for dc in range(q):
                    mask = dc_of_st == dc
                    if not np.any(mask):
                        continue
                    c1 = min(c_cap, c0 + dc)
                    diff = rl - nxt_rlog[c1]
                    if diff > -700.0:
                        V_nxt[c1, mask] += VM0[c0, mask] * math.exp(diff)
            if n_me > 0:
                for c0 in range(c_cap + 1):
                    if not pos_r[c0]:
                        continue
                    rl = cur_rlog[c0]
                    c1_vec = np.minimum(c_cap, c0 + me_dc1)
                    diffs = rl - nxt_rlog[c1_vec]
                    sc = np.where(diffs > -700.0, np.exp(np.maximum(diffs, -700.0)), 0.0)
                    w_row = me_contrib[c0] * sc
                    dst = c1_vec * n_st + me_s1
                    V_nxt += np.bincount(dst, weights=w_row, minlength=n_tot).reshape(c_cap + 1, n_st)
            V = V_nxt
            row_log = np.where(nxt_rlog > -1e290, nxt_rlog, 0.0)

        for c_i in range(c_cap + 1):
            if W_det_c[c_i] < w_thresh[0]:
                continue
            rl = row_log[c_i]
            log_terms = []
            for lam, st_list in lam_to_sts.items():
                sub_logs = []
                for idx, m in st_list:
                    val = V[c_i, idx]
                    if val > 0.0:
                        log_v_es = rl + math.log(val) + log_ES[m]
                        sub_logs.append((1.0 - inv_p) * math.log(lam.count(m)) + inv_p * log_v_es)
                if sub_logs:
                    mx = max(sub_logs)
                    log_smink = mx + math.log(sum(math.exp(x - mx) for x in sub_logs))
                    log_terms.append(p * log_smink)
            if log_terms:
                mx = max(log_terms)
                log_E = mx + math.log(sum(math.exp(x - mx) for x in log_terms))
                bnd = np.exp(np.clip(log_E - p * log_w, -700.0, 0.0))
                U_c[c_i] = np.minimum(U_c[c_i], bnd)
    return np.minimum.accumulate(np.minimum(1.0, U_c.sum(axis=0)))


def run_bt1_mM_lp(prim, q, r_layers, O, out_grid, S_pmf_by_m, p_grid):
    """Log-rescaled q-state L_p moment upper bound for rare high occupancies q > q_part."""
    t = prim.t
    N = prim.N
    inv_t = 1.0 / t
    init_V = np.array([(q / m) * binom.pmf(m - 1, q - 1, 1.0 / O) for m in range(1, q + 1)], dtype=np.float64)
    fall = [1.0] * (q + 1)
    for k in range(1, q + 1):
        fall[k] = fall[k - 1] * (t - k + 1) / t
    rho_mix = {}
    for m in range(1, min(q, 6) + 1):
        mf = math.factorial(m)
        mix = defaultdict(float)
        for rho in int_partitions(m):
            s = len(rho)
            den = 1
            for rv in rho:
                den *= math.factorial(rv)
            for rv in set(rho):
                den *= math.factorial(rho.count(rv))
            pr_rho = (mf // den) * fall[s] / (t ** (m - s))
            for r0 in set(rho):
                idx = rho.index(r0)
                oth = rho[:idx] + rho[idx + 1 :]
                mix[(r0, oth)] += pr_rho * rho.count(r0)
        rho_mix[m] = [(r0, oth, pr, prim.exact_w_single_pmf(r0, oth)) for (r0, oth), pr in mix.items()]

    G = len(out_grid)
    w_thresh = out_grid + 3.0
    log_w = np.log(w_thresh)
    U = np.ones(G)
    W_det_q = max(compute_W_det_stratified(prim, q, r_layers, O, S_pmf_by_m, c_cap=1))
    U[w_thresh > W_det_q] = 0.0

    for p in p_grid:
        if p * math.log(max(2, N)) > 650.0:
            continue
        vals_N = np.arange(N + 1, dtype=np.float64) ** p
        M = np.zeros((q, q))
        for m in range(1, q + 1):
            h_probs = [binom.pmf(h, q - m, inv_t) for h in range(q - m + 1)]
            if m in rho_mix:
                ew_by_r0 = defaultdict(float)
                for r0, _, pr, pmf in rho_mix[m]:
                    ew_by_r0[r0] += pr * float(np.dot(pmf, vals_N))
                for r0, ew_pr in ew_by_r0.items():
                    for h, ph in enumerate(h_probs):
                        if ph > 0.0:
                            M[m - 1, r0 + h - 1] += ew_pr * ph * ((1.0 + h) ** (p - 1.0))
            else:
                for r0 in range(1, m + 1):
                    pr_r0 = (m / r0) * binom.pmf(r0 - 1, m - 1, inv_t)
                    ew = sum(pr * (w ** p) for w, pr in prim.same_m[m]) if r0 == m else float(N ** p)
                    for h, ph in enumerate(h_probs):
                        if ph > 0.0:
                            M[m - 1, r0 + h - 1] += pr_r0 * ew * ph * ((1.0 + h) ** (p - 1.0))
        m_sc = max(float(M.max()), 1.0)
        M_s = M / m_sc
        log_sc = 0.0
        V = init_V.copy()
        for _ in range(r_layers - 1):
            V = V @ M_s
            log_sc += math.log(m_sc)
            vm = float(V.max())
            if vm > 0.0:
                V /= vm
                log_sc += math.log(vm)
        log_terms = []
        for m in range(1, q + 1):
            if V[m - 1] <= 0.0:
                continue
            if m in S_pmf_by_m:
                pmf_s = S_pmf_by_m[m]
                nz = np.nonzero(pmf_s)[0]
                ts = np.log(pmf_s[nz]) + p * np.log(nz.astype(np.float64))
                tm = float(ts.max())
                les = tm + math.log(float(np.sum(np.exp(ts - tm))))
            else:
                les = p * math.log(float(m * N))
            log_terms.append(log_sc + math.log(float(V[m - 1])) + les)
        if log_terms:
            mx = max(log_terms)
            log_E = (p - 1.0) * math.log(q) + mx + math.log(sum(math.exp(x - mx) for x in log_terms))
            bnd = np.exp(np.clip(log_E - p * log_w, -700.0, 0.0))
            U = np.minimum(U, bnd)
    return np.minimum.accumulate(U)


def monotone_curve_2d(U_A, U_B):
    """Construct a joint PMF on a staircase path dominating any (X, Y) with tails <= (U_A, U_B)."""
    maxA = len(U_A) - 2
    maxB = len(U_B) - 2
    a = 0
    b = 0
    while a < maxA and U_A[a + 1] >= 1.0 - 1e-15:
        a += 1
    while b < maxB and U_B[b + 1] >= 1.0 - 1e-15:
        b += 1
    pts = []
    p_cur = 1.0
    while p_cur > 1e-300:
        pA = U_A[a + 1] if a + 1 < len(U_A) else 0.0
        pB = U_B[b + 1] if b + 1 < len(U_B) else 0.0
        p_next = min(p_cur, pA + pB)
        if p_cur - p_next > 0.0:
            pts.append((a, b, p_cur - p_next))
            p_cur = p_next
        if p_next <= 1e-300:
            break
        if pA >= pB and a < maxA:
            a += 1
        elif b < maxB:
            b += 1
        elif a < maxA:
            a += 1
        else:
            break
    if p_cur > 0.0:
        pts.append((maxA, maxB, p_cur))
    return pts


def tail_to_pmf_list(U):
    U = np.minimum.accumulate(np.minimum(1.0, U))
    out = []
    for x in range(len(U) - 1):
        pr = U[x] - U[x + 1]
        if pr > 0.0:
            out.append((x, float(pr)))
    if U[-1] > 0.0:
        out.append((len(U) - 1, float(U[-1])))
    return out


def run_bt2_2d_dp(prim, q, r_layers, O, out_grid, S_pmf_by_m, n_logA=280, n_logB=120):
    """Exact-partition 2D (active sum A, singleton sum B) upward-rounded forward DP."""
    t = prim.t
    parts = list(int_partitions(q))
    part_idx = {lam: i for i, lam in enumerate(parts)}
    all_pi1 = list(set_partitions(list(range(q))))
    fall = [1.0] * (q + 1)
    for k in range(1, q + 1):
        fall[k] = fall[k - 1] * (t - k + 1) / t
    pi1_info = [
        (
            fall[len(pi1)] / (t ** (q - len(pi1))),
            tuple(sorted((len(b) for b in pi1), reverse=True)),
            [sum(1 << x for x in b) for b in pi1],
            [len(b) for b in pi1],
        )
        for pi1 in all_pi1
    ]

    act_cache = {}

    def get_active_pmf(act_sig):
        if act_sig in act_cache:
            return act_cache[act_sig]
        if not act_sig:
            act_cache[act_sig] = [(0, 0, 1.0)]
            return act_cache[act_sig]
        if len(act_sig) == 1:
            pmf = prim.joint_2d_single_block(*act_sig[0])
            act_cache[act_sig] = pmf
            return pmf
        per_A = []
        per_B = []
        maxA = 0
        maxB = 0
        for m, rA, nB in act_sig:
            pmf_b = prim.joint_2d_single_block(m, rA, nB)
            mA_b = max(a for a, _, _ in pmf_b)
            mB_b = max(b for _, b, _ in pmf_b)
            pA = np.zeros(mA_b + 1)
            pB = np.zeros(mB_b + 1)
            for a, b, pr in pmf_b:
                pA[a] += pr
                pB[b] += pr
            UA = np.zeros(mA_b + 2)
            UA[:-1] = np.cumsum(pA[::-1])[::-1]
            UB = np.zeros(mB_b + 2)
            UB[:-1] = np.cumsum(pB[::-1])[::-1]
            per_A.append(UA)
            per_B.append(UB)
            maxA = max(maxA, mA_b + 1)
            maxB = max(maxB, mB_b + 1)
        UA_t = np.zeros(maxA + 1)
        UB_t = np.zeros(maxB + 1)
        for UA in per_A:
            UA_t[: len(UA)] += UA
        for UB in per_B:
            UB_t[: len(UB)] += UB
        UA_t = np.minimum(1.0, UA_t)
        UB_t = np.minimum(1.0, UB_t)
        UA_t[-1] = 0.0
        UB_t[-1] = 0.0
        if maxA <= 1:
            pmf = [(0, b, pr) for b, pr in tail_to_pmf_list(UB_t)]
        elif maxB <= 1:
            pmf = [(a, 0, pr) for a, pr in tail_to_pmf_list(UA_t)]
        else:
            pmf = monotone_curve_2d(UA_t, UB_t)
        act_cache[act_sig] = pmf
        return pmf

    trans_by_lam = {}
    for lam0 in parts:
        blocks0 = []
        pos = 0
        for m in lam0:
            blocks0.append((m, sum(1 << (pos + i) for i in range(m))))
            pos += m
        act_blocks = [(m, mk) for m, mk in blocks0 if m >= 2]
        sing_blocks = [mk for m, mk in blocks0 if m == 1]
        agg = defaultdict(float)
        for prob, lam1, masks1, sizes1 in pi1_info:
            mask_A1 = 0
            for m1, sz1 in zip(masks1, sizes1):
                if sz1 >= 2:
                    mask_A1 |= m1
            kA = sum(1 for smk in sing_blocks if (smk & mask_A1))
            kB = len(sing_blocks) - kA
            act_sig = []
            for m, mk in act_blocks:
                rA = []
                nB = 0
                for m1, sz1 in zip(masks1, sizes1):
                    inter = (mk & m1).bit_count()
                    if inter > 0:
                        if sz1 >= 2:
                            rA.append(inter)
                        else:
                            nB += 1
                act_sig.append((m, tuple(sorted(rA, reverse=True)), nB))
            agg[(part_idx[lam1], kA, kB, tuple(sorted(act_sig, reverse=True)))] += prob
        folded = defaultdict(float)
        for (l1_i, kA, kB, act_sig), p_tr in agg.items():
            for mA, mB, p_w in get_active_pmf(act_sig):
                folded[(l1_i, kA, kB, mA, mB)] += p_tr * p_w
        trans_by_lam[part_idx[lam0]] = list(folded.items())

    U_Stot = {}
    for m in range(2, q + 1):
        pmf_m = S_pmf_by_m[m]
        U_m = np.zeros(len(pmf_m) + 1)
        U_m[:-1] = np.cumsum(pmf_m[::-1])[::-1]
        U_Stot[m] = U_m

    final_by_lam = {}
    for i, lam in enumerate(parts):
        acts = [m for m in lam if m >= 2]
        if not acts:
            final_by_lam[i] = [(0, 1.0)]
        elif len(acts) == 1:
            final_by_lam[i] = tail_to_pmf_list(U_Stot[acts[0]])
        else:
            ml = max(len(U_Stot[m]) for m in acts)
            Ut = np.zeros(ml)
            for m in acts:
                Ut[: len(U_Stot[m])] += U_Stot[m]
            Ut = np.minimum(1.0, Ut)
            Ut[-1] = 0.0
            final_by_lam[i] = tail_to_pmf_list(Ut)

    def bgrid(mx, nl, nlg):
        vals = list(range(nl + 1))
        ratio = (mx / nl) ** (1.0 / nlg)
        cur = float(nl)
        for _ in range(nlg):
            cur *= ratio
            iv = int(math.ceil(cur))
            if iv > vals[-1]:
                vals.append(iv)
        return np.array(vals, dtype=np.float64)

    n_p = len(parts)
    max_W = float(out_grid[-1]) + 3.0
    gA = bgrid(max_W, 12, n_logA)
    gB = bgrid(max_W, 12, n_logB)
    GA = len(gA)
    GB = len(gB)
    fall_O = [1.0] * (q + 1)
    for k in range(1, q + 1):
        fall_O[k] = fall_O[k - 1] * max(0, O - k + 1) / O
    qf = math.factorial(q)
    P = [np.zeros((GA, GB)) for _ in range(n_p)]
    p_ov = 0.0
    for i, lam in enumerate(parts):
        k = len(lam)
        if k > O:
            continue
        den = 1
        for m in lam:
            den *= math.factorial(m)
        for m in set(lam):
            den *= math.factorial(lam.count(m))
        P[i][sum(1 for m in lam if m >= 2), sum(1 for m in lam if m == 1)] = (qf // den) * fall_O[k] / (O ** (q - k))

    for _ in range(r_layers - 1):
        P_nxt = [np.zeros((GA, GB)) for _ in range(n_p)]
        for l0 in range(n_p):
            mat = P[l0]
            nzA, nzB = np.nonzero(mat)
            if len(nzA) == 0:
                continue
            valsA = gA[nzA]
            valsB = gB[nzB]
            probs = mat[nzA, nzB]
            for (l1, kA, kB, mA, mB), pr_t in trans_by_lam[l0]:
                if kA == 0:
                    sA = 0.0
                    sB = valsB
                elif kB == 0:
                    sA = valsB
                    sB = 0.0
                else:
                    sA = np.maximum(0.0, valsB - kB)
                    sB = np.maximum(0.0, valsB - kA)
                nA = valsA * mA + sA
                nB = valsA * mB + sB
                iA = np.searchsorted(gA, nA, side="left")
                iB = np.searchsorted(gB, nB, side="left")
                ok = (iA < GA) & (iB < GB)
                wa = probs * pr_t
                if not np.all(ok):
                    p_ov += float(wa[~ok].sum())
                    iA = iA[ok]
                    iB = iB[ok]
                    wa = wa[ok]
                if len(iA) > 0:
                    P_nxt[l1] += np.bincount(iA * GB + iB, weights=wa, minlength=GA * GB).reshape(GA, GB)
        P = P_nxt

    G_out = len(out_grid)
    diff_arr = np.zeros(G_out + 1)
    diff_arr[G_out] += p_ov
    for l0 in range(n_p):
        mat = P[l0]
        nzA, nzB = np.nonzero(mat)
        if len(nzA) == 0:
            continue
        valsA = gA[nzA]
        valsB = gB[nzB]
        probs = mat[nzA, nzB]
        for mult, pr_f in final_by_lam[l0]:
            Y_vals = np.maximum(0.0, valsA * mult + valsB - 2.0)
            np.add.at(diff_arr, np.searchsorted(out_grid, Y_vals, side="left"), probs * pr_f)
    return np.minimum.accumulate(np.minimum(1.0, np.cumsum(diff_arr[1:][::-1])[::-1]))


class FastAddConvolver:
    """Upward-rounded additive convolution on a fixed increasing grid with overflow slot."""

    def __init__(self, grid):
        self.grid = np.asarray(grid, dtype=np.float64)
        self.G = len(grid)
        self.G1 = self.G + 1
        sums = self.grid[:, None] + self.grid[None, :]
        idx = np.minimum(np.searchsorted(self.grid, sums, side="left"), self.G)
        full = np.full((self.G1, self.G1), self.G, dtype=np.int32)
        full[: self.G, : self.G] = idx
        self.idx_flat = full.ravel()

    def conv(self, p1, p2):
        return np.bincount(self.idx_flat, weights=np.outer(p1, p2).ravel(), minlength=self.G1)

    def pow_B_and_Bm1(self, p, b):
        cur = p.copy()
        acc = p.copy()
        for step in range(b):
            cur = self.conv(cur, cur)
            if step < b - 1:
                acc = self.conv(acc, cur)
        return cur, acc


def tail_to_grid_pmf(U):
    G = len(U)
    U = np.minimum.accumulate(np.minimum(1.0, np.maximum(0.0, U)))
    pmf = np.zeros(G + 1)
    pmf[0] = 1.0 - U[0]
    pmf[1:G] = U[:-1] - U[1:]
    pmf[G] = U[-1]
    return pmf


def aggregate_coordinate_bt3(U_by_q, q_max, B, b, grid, conv, Q=Q_DESIGN):
    """One-bucket exact Multinomial extraction with tilted Poissonization."""
    G = len(grid)
    U_bin = np.full(G, float(binom.sf(q_max, Q, 1.0 / B)))
    for q in range(2, q_max + 1):
        U_bin += binom.pmf(q, Q, 1.0 / B) * U_by_q[q]
    pmf_bin = tail_to_grid_pmf(U_bin)

    def pois_bucket_pmf(rate):
        U_p = np.full(G, float(poisson.sf(q_max, rate)))
        for q in range(2, q_max + 1):
            U_p += poisson.pmf(q, rate) * U_by_q[q]
        return tail_to_grid_pmf(U_p)

    U_best = np.ones(G)
    for lam in [256.0, 270.0, 285.0, 300.0, 315.0, 330.0]:
        denom = float(poisson.sf(Q - 1, lam))
        p_B, _ = conv.pow_B_and_Bm1(pois_bucket_pmf(lam / B), b)
        U_best = np.minimum(U_best, np.cumsum(p_B[1:][::-1])[::-1] / denom)

    cap_indices = sorted(
        set([int(G * f) for f in [0.15, 0.25, 0.35, 0.45, 0.55, 0.65, 0.75, 0.85, 0.92]] + [G - 2])
    )
    for lam in [280.0, 295.0, 310.0, 325.0]:
        denom0 = float(poisson.sf(Q - 1, lam))
        denom1 = float(poisson.sf(Q - 3, lam))
        p_pois_B = pois_bucket_pmf(lam / B)
        _, p_rest_Bm1 = conv.pow_B_and_Bm1(pois_bucket_pmf(lam / (B - 1.0)), b)
        for ci in cap_indices:
            p_cap = p_pois_B.copy()
            p_cap[ci] += p_cap[ci + 1 :].sum()
            p_cap[ci + 1 :] = 0.0
            p_t1, _ = conv.pow_B_and_Bm1(p_cap, b)
            tail1 = np.cumsum(p_t1[1:][::-1])[::-1] / denom0
            p_big = np.zeros(G + 1)
            p_big[ci + 1 :] = pmf_bin[ci + 1 :]
            p_t2 = conv.conv(p_big, p_rest_Bm1)
            tail2 = (B / denom1) * np.cumsum(p_t2[1:][::-1])[::-1]
            U_best = np.minimum(U_best, tail1 + tail2)
    U_res = np.minimum.accumulate(np.minimum(1.0, U_best))

    # Guard against float64 cancellation in rare tails.
    mask_small = (B * U_bin < 0.05) & (U_bin > 1e-250)
    if np.any(mask_small):
        min_ratio = float(np.min(U_res[mask_small] / (B * U_bin[mask_small])))
        assert min_ratio >= 0.90, f"Floating-point cancellation detected: ratio={min_ratio}"
    return U_res


def k_fold_product_tail(U_sum, grid, K, thresh_prod, Q=Q_DESIGN):
    """Upper bound on Pr[prod_{nu=0}^{K-1} (Q + S_nu) > thresh_prod] via log-space convolution."""
    G = len(grid)
    pmf = tail_to_grid_pmf(U_sum)
    log_T = np.log(Q + grid)
    log_th = math.log(thresh_prod)
    M = 2500
    lo = math.log(float(Q))
    step = (log_th - lo) / M
    p1 = np.zeros(M + 2)
    idxs = np.clip(np.ceil((log_T - lo) / step + 1e-12).astype(np.int64), 0, M + 1)
    np.add.at(p1, idxs, pmf[:G])
    p1[M + 1] += pmf[G]
    p_ov = p1[M + 1]
    p_no_ov = p1[: M + 1]
    conv_k = p_no_ov.copy()
    for _ in range(K - 1):
        conv_k = np.convolve(conv_k, p_no_ov)
    J_cut = int(math.floor((log_th - K * lo) / step - 1e-11))
    return min(1.0, float(conv_k[max(0, J_cut) :].sum()) + K * float(p_ov))


def build_excess_grid(max_Y, n_lin=25, n_log=460):
    vals = list(range(n_lin + 1))
    ratio = (max_Y / n_lin) ** (1.0 / n_log)
    cur = float(n_lin)
    for _ in range(n_log):
        cur *= ratio
        iv = int(math.ceil(cur))
        if iv > vals[-1]:
            vals.append(iv)
    return np.array(vals, dtype=np.float64)


def evaluate_set(cfg, target_lambdas=(127.0, 125.0), compute_avg=True):
    """Compute structural costs, exact average security, and strict provable tail bounds."""
    t_start = time.time()
    K, L, r, b, u = cfg["K"], cfg["L"], cfg["r"], cfg["b"], cfg["u"]
    B = 1 << b
    O = 1 << u
    t = 1 << L
    c = cfg["c"]
    E = cfg["E"]
    N = len(codebook(c, E))

    cw_space = N ** (K * r)
    cw_bits = (cw_space - 1).bit_length()
    eta = cw_space / (1 << cw_bits)
    tau = (cfg["delta"] / (1 << 32)) * eta
    D_coord = B * O * ((t * N) ** r)

    # Structural and work metrics
    sig_bytes = 4 + 16 + 16 * K * (b + u + r * (L + 1))
    v1 = K * r * (E + sum(c[:L]))
    v2 = K * (r * (L + 1) + u + b) + (K - 1)
    v_total = 2 + v1 + v2
    J = (t // 2) + t * c[L] + t + sum((2 << d) * c[d] for d in range(L)) + (t - 1)
    g_bucket = (O + (r - 1) * t) * J + (O - 1)
    keygen_hashes = K * (B * g_bucket + (B - 1)) + (K - 1)
    sign_rebuild = K * g_bucket
    sign_search = 1.0 / tau
    enc_bits = 32 + K * (b + u + r * L) + cw_bits
    pos_bits = (
        ((K - 1).bit_length() if K > 1 else 0)
        + b
        + ((r - 1).bit_length() if r > 1 else 0)
        + max(u, L)
        + 1
        + (L + 1)
        + max(c).bit_length()
    )
    # Log2 probability of counter exhaustion over Q_DESIGN signatures: Q * (1 - tau)^(2^32)
    log2_exhaust = math.log2(Q_DESIGN) + (1 << 32) * math.log1p(-tau) / math.log(2.0)

    # Provable unlucky-key upper bound at Q = Q_DESIGN
    min_lam = min(target_lambdas)
    thresh_for_grid = (2.0 ** (-min_lam)) * (D_coord ** K) / tau
    single_thresh_grid = thresh_for_grid / (Q_DESIGN ** (K - 1))

    q_max = 15
    q_dp = cfg["q_dp"]
    q_part = cfg["q_part"]
    grid = build_excess_grid(single_thresh_grid * 1.02, n_lin=25, n_log=460)
    conv = FastAddConvolver(grid)

    prim = OwnerPrimitives(c, E, m_max=q_max, m_ex1d=cfg["m_ex1d"], m_ex2d=cfg["m_ex2d"])
    S_pmf_by_m = prim.build_S_pmf_by_m(q_part)

    U_by_q = {}
    W2 = exact_q2_W(prim, r, O)
    U2 = np.zeros(len(grid))
    for w, pr in W2.items():
        y = max(0, w - 2)
        if y > 0:
            idx = int(np.searchsorted(grid, y, side="left"))
            if idx > 0:
                U2[:idx] += pr
    U_by_q[2] = np.minimum.accumulate(np.minimum(1.0, U2))

    p_grid = [1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.5, 8.0, 10.0, 13.0, 16.0, 20.0, 25.0, 32.0]
    U_lp = {}
    for q in range(3, q_part + 1):
        U_lp[q] = run_bt1_partition_lp(prim, q, r, O, grid, S_pmf_by_m, p_grid, c_cap=16)
    for q in range(q_part + 1, q_max + 1):
        U_lp[q] = run_bt1_mM_lp(prim, q, r, O, grid, S_pmf_by_m, p_grid)

    U_dp = {}
    for q in range(3, q_dp + 1):
        nA = 350 if q <= 4 else (240 if q == 5 else (180 if q == 6 else 140))
        nB = 140 if q <= 4 else (100 if q == 5 else (80 if q == 6 else 70))
        U_dp[q] = run_bt2_2d_dp(prim, q, r, O, grid, S_pmf_by_m, n_logA=nA, n_logB=nB)

    for q in range(3, q_max + 1):
        U_by_q[q] = np.minimum(U_lp[q], U_dp[q]) if q in U_dp else U_lp[q]

    U_sum = aggregate_coordinate_bt3(U_by_q, q_max, B, b, grid, conv, Q=Q_DESIGN)
    bounds = {}
    for lam in target_lambdas:
        thresh_prod = (2.0 ** (-lam)) * (D_coord ** K) / tau
        bounds[lam] = k_fold_product_tail(U_sum, grid, K, thresh_prod, Q=Q_DESIGN)

    avg_sec = exact_average_security(cfg, Q_STEPS) if compute_avg else None
    elapsed = time.time() - t_start
    return dict(
        name=cfg["name"],
        N=N,
        sig_bytes=sig_bytes,
        v_total=v_total,
        v1=v1,
        v2=v2,
        keygen_hashes=keygen_hashes,
        sign_rebuild=sign_rebuild,
        sign_search=sign_search,
        enc_bits=enc_bits,
        pos_bits=pos_bits,
        cache_bytes=16 * K * B,
        log2_exhaust=log2_exhaust,
        bounds=bounds,
        avg_sec=avg_sec,
        elapsed=elapsed,
    )


def main():
    parser = argparse.ArgumentParser(description="Verify BGS-CC provable unlucky-key and average-case bounds.")
    parser.add_argument("--all", action="store_true", help="Evaluate all Pareto comparison parameter sets.")
    parser.add_argument("--no-avg", action="store_true", help="Skip Q=256..65536 average-case curve.")
    args = parser.parse_args()

    sets = BENCHMARK_SETS if args.all else [F2_SPEC]
    for cfg in sets:
        res = evaluate_set(cfg, target_lambdas=(127.0, 125.0), compute_avg=not args.no_avg)
        print(
            f"=== {res['name']} (K={cfg['K']}, L={cfg['L']}, r={cfg['r']}, b={cfg['b']}, u={cfg['u']}, "
            f"c={cfg['c']}, E={cfg['E']}, N={res['N']}, delta={cfg['delta']}) ===",
            flush=True,
        )
        print(
            f"  Layout:   sig={res['sig_bytes']} B, verify={res['v_total']} hashes "
            f"({res['v1']} chain + {res['v2']} combine + 2 msg/enc), enc={res['enc_bits']} b, pos={res['pos_bits']} b",
            flush=True,
        )
        print(
            f"  Work:     keygen={res['keygen_hashes']:,} ({res['keygen_hashes']/1e6:.2f}M), "
            f"sign={res['sign_rebuild']+res['sign_search']:,.0f} "
            f"(rebuild={res['sign_rebuild']:,} + search={res['sign_search']:,.0f}), "
            f"cache={res['cache_bytes']:,} B, counter_exhaust<=2^{res['log2_exhaust']:.0f}",
            flush=True,
        )
        print(
            f"  Provable @Q={Q_DESIGN}: P(S<127b) <= {res['bounds'][127.0]:.3e}, "
            f"P(S<125b) <= {res['bounds'][125.0]:.3e}  [{res['elapsed']:.1f}s]",
            flush=True,
        )
        if res["avg_sec"] is not None:
            curve = "  ".join(f"Q={q}:{res['avg_sec'][q]:.2f}b" for q in Q_STEPS)
            print(f"  Avg sec:  {curve}", flush=True)


if __name__ == "__main__":
    main()
