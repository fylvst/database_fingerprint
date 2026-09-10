"""Algebra checks for CLF HiddenFP v1; NOT a cryptographic implementation.

The toy group is additive integers modulo Q: discrete logs are public, randomness
is deterministic, and signatures/ORRC commitment validation are out of scope.
Run: python tests/check_clf_hidden_relation.py
"""

import copy
import hashlib
import itertools
import json
import random
import unittest

Q = 2**252 + 27742317777372353535851937790883648493
G, H = 1, 17  # Known relation is intentionally insecure; only checks algebra.
RNG = random.Random(20260907)


def scalar():
    return RNG.randrange(Q)


def dot(coefficients, values):
    return sum(p * values[name] for name, p in coefficients.items()) % Q


def relation(pub, T):
    """Verifier builds the variable slots, gates and rows from public data only."""
    L, ell1, indices = pub['L'], pub['ell1'], pub['indices']
    unique = sorted(set(indices))
    names = ([f'f{l}' for l in range(L)] + ['rho', 'x']
             + [f's{j}' for j in range(ell1)] + ['d', 'tau']
             + [f'u{j}' for j in range(ell1)]
             + [f'v{l}' for l in unique] + ['p']
             + [f'q{j}' for j in range(ell1)]
             + [f'r{l}' for l in unique] + ['a']
             + [f'z{j}' for j in range(ell1)])
    bits = [f'f{l}' for l in range(L)] + [f's{j}' for j in range(ell1)] + ['d']
    gates = [(v, v, v) for v in bits]
    gates += [('x', f's{j}', f'u{j}') for j in range(ell1)]
    gates += [('x', f'f{l}', f'v{l}') for l in unique]
    gates += [('d', 'x', 'p')]
    gates += [('d', f'u{j}', f'q{j}') for j in range(ell1)]
    gates += [('d', f'v{l}', f'r{l}') for l in unique]
    gates += [('tau', 'x', 'a')]
    gates += [('tau', f'u{j}', f'z{j}') for j in range(ell1)]
    g0 = sum(pub['g'][0]) % Q
    h0 = sum(pub['h'][0]) % Q
    dg = [(b - a) % Q for a, b in zip(*pub['g'])]
    dh = {l: sum(pub['h'][1][k] - pub['h'][0][k]
                 for k, index in enumerate(indices) if index == l) % Q
          for l in unique}
    A1, A2 = sum(pub['a1']) % Q, sum(pub['a2']) % Q
    alpha2 = sum(pub['fm'][v][k] for k, v in enumerate(pub['m_hat'])) % Q
    beta = sum(pub['bc'][v][k] for k, v in enumerate(pub['m_hat'])) % Q
    rows = [
        (pub['pk'], {'x': G}),
        (pub['com_f'], {'rho': G, **{f'f{l}': p for l, p in enumerate(pub['hf'])}}),
        ((-A1) % Q, {'d': -A1, 'x': -g0, 'p': g0,
                    **{f'u{j}': -p for j, p in enumerate(dg)},
                    **{f'q{j}': p for j, p in enumerate(dg)}}),
        ((-A2) % Q, {'d': -A2, 'x': -alpha2, 'p': alpha2}),
        (0, {'d': beta, 'p': -h0, **{f'r{l}': -p for l, p in dh.items()}}),
        (0, {'tau': A1, 'a': -g0, 'd': -T,
             **{f'z{j}': -p for j, p in enumerate(dg)}}),
    ]
    return names, gates, rows


def fixture(path, repeated=False):
    L, ell1, K = 4, 2, 2
    pub = dict(L=L, ell1=ell1, indices=[1, 1] if repeated else [1, 3],
               ctx='dataset-v1/SP-1/batch-1/entry-42')
    for name, width in [('g', ell1), ('h', K), ('fm', K)]:
        pub[name] = [[scalar() for _ in range(width)] for _ in range(2)]
    pub['hf'] = [scalar() for _ in range(L)]
    x, rho = scalar(), scalar()
    f, s, mask, message = [0, 1, 0, 1], [0, 1], [1, 0], [0, 1]
    shat = s.copy() if path == 0 else [1, 1]
    pub['pk'] = x * G % Q
    pub['a1'] = [x * pub['g'][v][j] % Q for j, v in enumerate(s)]
    pub['a2'] = [x * pub['fm'][v][k] % Q for k, v in enumerate(message)]
    pub['bc'] = [[x * pub['h'][mask[k] ^ v][k] % Q for k in range(K)]
                 for v in range(2)]
    pub['com_f'] = (rho * G + sum(v * p for v, p in zip(f, pub['hf']))) % Q
    pub['m_hat'] = message if path == 0 else [mask[k] ^ f[l] for k, l in enumerate(pub['indices'])]
    w = {f'f{l}': v for l, v in enumerate(f)}
    w.update(rho=rho, x=x, d=path, tau=RNG.randrange(1, Q))
    w.update({f's{j}': v for j, v in enumerate(shat)})
    w.update({f'u{j}': x * v % Q for j, v in enumerate(shat)})
    w.update({f'v{l}': x * f[l] % Q for l in sorted(set(pub['indices']))})
    w['p'], w['a'] = path * x % Q, w['tau'] * x % Q
    w.update({f'q{j}': path * w[f'u{j}'] % Q for j in range(ell1)})
    w.update({f'r{l}': path * w[f'v{l}'] % Q for l in sorted(set(pub['indices']))})
    w.update({f'z{j}': w['tau'] * w[f'u{j}'] % Q for j in range(ell1)})
    D1 = (sum(pub['a1']) - x * sum(pub['g'][v][j] for j, v in enumerate(shat))) % Q
    T = w['tau'] * D1 % Q if path else RNG.randrange(1, Q)
    return pub, w, T


def first_move(pub, w, T):
    names, gates, rows = relation(pub, T)
    blind = {v: scalar() for v in names}
    nonce = {v: scalar() for v in names}
    rnonce = {v: scalar() for v in names}
    C = {v: (w[v] * G + blind[v] * H) % Q for v in names}
    U = {v: (nonce[v] * G + rnonce[v] * H) % Q for v in names}
    V = [dot(row, nonce) for _, row in rows]
    mul_nonce = [(scalar(), scalar(), scalar()) for _ in gates]
    mul_first = [((a * G + b * H) % Q, (a * C[right] + c * H) % Q)
                 for (_, right, _), (a, b, c) in zip(gates, mul_nonce)]
    return dict(T=T, C=C, U=U, V=V, mul_first=mul_first), (blind, nonce, rnonce, mul_nonce)


def respond(pub, w, first, state, e):
    blind, nonce, rnonce, mul_nonce = state
    names, gates, _ = relation(pub, first['T'])
    z = {v: (nonce[v] + e * w[v]) % Q for v in names}
    zr = {v: (rnonce[v] + e * blind[v]) % Q for v in names}
    mul_response = [((a + e * w[left]) % Q,
                     (b + e * blind[left]) % Q,
                     (c + e * (blind[out] - w[left] * blind[right])) % Q)
                    for (left, right, out), (a, b, c) in zip(gates, mul_nonce)]
    return dict(z=z, zr=zr, mul_response=mul_response)


def challenge(pub, first):
    # Toy canonical JSON; the production binary encoding is specified in the doc.
    data = json.dumps(['CLF-HiddenFP-v1', pub, first], sort_keys=True,
                      separators=(',', ':')).encode()
    return int.from_bytes(hashlib.sha512(data).digest(), 'little') % Q


def verify_sigma(pub, first, response, e):
    """Interactive algebra verifier; not a production API with an e override."""
    if not 0 < first['T'] < Q:
        return False
    names, gates, rows = relation(pub, first['T'])
    C, U, V, z, zr = [first.get(k) for k in ('C', 'U', 'V')] + [response.get(k) for k in ('z', 'zr')]
    if any(set(values) != set(names) for values in (C, U, z, zr)):
        return False
    if len(V) != len(rows) or len(first['mul_first']) != len(gates) or len(response['mul_response']) != len(gates):
        return False
    if any((z[v] * G + zr[v] * H - U[v] - e * C[v]) % Q for v in names):
        return False
    if any((dot(row, z) - V[j] - e * target) % Q for j, (target, row) in enumerate(rows)):
        return False
    for (left, right, out), (D, E), (f, za, zb) in zip(gates, first['mul_first'], response['mul_response']):
        if (f * G + za * H - D - e * C[left]) % Q:
            return False
        if (f * C[right] + zb * H - E - e * C[out]) % Q:
            return False
    return True


def verify(pub, first, response):
    return verify_sigma(pub, first, response, challenge(pub, first))


def simulate(pub, T, e):
    """Special-HVZK simulator: uses public input, never a witness."""
    names, gates, rows = relation(pub, T)
    C, z, zr = ({v: scalar() for v in names} for _ in range(3))
    U = {v: (z[v] * G + zr[v] * H - e * C[v]) % Q for v in names}
    V = [(dot(row, z) - e * target) % Q for target, row in rows]
    responses = [(scalar(), scalar(), scalar()) for _ in gates]
    commitments = [((f * G + za * H - e * C[left]) % Q,
                    (f * C[right] + zb * H - e * C[out]) % Q)
                   for (left, right, out), (f, za, zb) in zip(gates, responses)]
    return dict(T=T, C=C, U=U, V=V, mul_first=commitments), dict(z=z, zr=zr, mul_response=responses)


class AlgebraChecks(unittest.TestCase):
    def test_branch_equivalence_exhaustive(self):
        # Independent small-field enumeration, including non-bit selectors.
        q = 7
        for D1, D2, D3, d in itertools.product(range(q), repeat=4):
            expected = (d == 0 and D1 == D2 == 0) or (d == 1 and D1 != 0 and D3 == 0)
            actual = (d * d - d) % q == 0 and (1-d) * D1 % q == 0 and (1-d) * D2 % q == 0 and d * D3 % q == 0
            actual = actual and any((tau * D1 - d * T) % q == 0
                                    for tau in range(q) for T in range(1, q))
            self.assertEqual(actual, expected)

    def test_honest_paths_and_duplicate_indices(self):
        for path, repeated in itertools.product(range(2), [False, True]):
            pub, w, T = fixture(path, repeated)
            names, gates, rows = relation(pub, T)
            J = len(set(pub['indices']))
            self.assertEqual(len(names), pub['L'] + 4 * pub['ell1'] + 2 * J + 6)
            self.assertEqual(len(gates), pub['L'] + 4 * pub['ell1'] + 2 * J + 3)
            self.assertTrue(all(w[a] * w[b] % Q == w[c] for a, b, c in gates))
            self.assertTrue(all(dot(row, w) == target for target, row in rows))
            first, state = first_move(pub, w, T)
            response = respond(pub, w, first, state, challenge(pub, first))
            self.assertTrue(verify(pub, first, response))

    def test_invalid_witness_not_just_prover_guard(self):
        for variable in ('f1', 's0', 'd', 'u0', 'v1', 'p', 'q0', 'r1', 'a', 'z0', 'rho', 'x', 'tau'):
            pub, w, T = fixture(1)
            w[variable] = (w[variable] + 2) % Q
            first, state = first_move(pub, w, T)  # No witness-validity assertion.
            response = respond(pub, w, first, state, challenge(pub, first))
            self.assertFalse(verify(pub, first, response), variable)

    def test_bitness_is_needed_even_when_linear_rows_hold(self):
        pub, w, T = fixture(1)
        # Construct a field-valued "fingerprint" and update all linear relations.
        # Only f1^2=f1 should fail, not merely an inconsistent com_f.
        w['f1'] = 2
        pub['com_f'] = (pub['com_f'] + pub['hf'][1]) % Q
        w['v1'] = 2 * w['x'] % Q
        w['r1'] = w['v1']
        bit = pub['m_hat'][0]
        pub['bc'][bit][0] = (pub['bc'][bit][0] + w['x'] * (pub['h'][1][0] - pub['h'][0][0])) % Q
        _, gates, rows = relation(pub, T)
        self.assertTrue(all(dot(row, w) == target for target, row in rows))
        self.assertEqual([g for g in gates if w[g[0]] * w[g[1]] % Q != w[g[2]]], [('f1', 'f1', 'f1')])
        first, state = first_move(pub, w, T)
        response = respond(pub, w, first, state, challenge(pub, first))
        self.assertFalse(verify(pub, first, response))

    def test_transcript_and_context_tampering(self):
        pub, w, T = fixture(1)
        first, state = first_move(pub, w, T)
        response = respond(pub, w, first, state, challenge(pub, first))
        for field in ('ctx', 'com_f', 'indices', 'm_hat', 'pk'):
            bad = copy.deepcopy(pub)
            if field == 'ctx':
                bad[field] += '/SP-2'
            elif field == 'indices':
                bad[field][0] = 2
            elif field == 'm_hat':
                bad[field][0] ^= 1
            else:
                bad[field] = (bad[field] + 1) % Q
            self.assertFalse(verify(bad, first, response), field)
        bad = copy.deepcopy(first)
        bad['T'] = 0
        self.assertFalse(verify(pub, bad, response))
        bad = copy.deepcopy(response)
        bad['z']['f1'] = (bad['z']['f1'] + 1) % Q
        self.assertFalse(verify(pub, first, bad))
        pub2, w2, T2 = fixture(1)
        first2, state2 = first_move(pub2, w2, T2)
        response2 = respond(pub2, w2, first2, state2, challenge(pub2, first2))
        self.assertFalse(verify(pub, first, response2))

    def test_two_challenge_extraction(self):
        pub, w, T = fixture(1)
        first, state = first_move(pub, w, T)
        e1, e2 = 19, 29  # Reuse first move ONLY for this extraction test.
        r1 = respond(pub, w, first, state, e1)
        r2 = respond(pub, w, first, state, e2)
        self.assertTrue(verify_sigma(pub, first, r1, e1))
        self.assertTrue(verify_sigma(pub, first, r2, e2))
        inv = pow((e1 - e2) % Q, -1, Q)
        extracted = {v: (r1['z'][v] - r2['z'][v]) * inv % Q for v in w}
        self.assertEqual(extracted, w)
        for (left, _, _), a, b in zip(relation(pub, T)[1], r1['mul_response'], r2['mul_response']):
            self.assertEqual((a[0] - b[0]) * inv % Q, w[left])

    def test_public_input_simulator(self):
        for path in range(2):
            pub, _, _ = fixture(path)
            T, e = RNG.randrange(1, Q), scalar()
            first, response = simulate(pub, T, e)
            self.assertTrue(verify_sigma(pub, first, response, e))
            # A simulated chosen-e transcript is not a real FS forgery.
            self.assertFalse(verify(pub, first, response))


if __name__ == '__main__':
    unittest.main(verbosity=2)
