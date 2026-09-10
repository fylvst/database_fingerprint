#include "test_framework.h"
#include "clf/hidden_fp.h"
#include "clf/hidden_fp_internal.h"
#include "clf/params.h"
#include "clf/setup.h"
#include "clf/commit_fingerprint.h"
#include <sodium.h>
#include <algorithm>
#include <chrono>
#include <limits>

namespace {
using namespace clf;
using namespace clf::hidden_detail;
struct Fixture {
    HiddenFPStatement X;
    HiddenFPWitness witness;
    HiddenFPExpectedRelease expected;
};
Fixture fixture(bool perturb=true,bool duplicate=false,int K=1) {
    Fixture f;
    auto params=clf_params_from_paper(std::log(3.0),K==1 ? 1 : 15,10);
    f.X.pp=setup_from_seed(params,91);
    auto keys=orrc::gen(f.X.pp.orrc_set.gen);
    f.X.owner_pk=keys.pk;
    f.X.context={1,"test-parameters-91","dataset-v1","SP-1","batch-1",42,3};
    std::vector<uint8_t> s(params.ell1,0),t(params.K,1),m(params.K,0);
    auto cr=orrc::commit(f.X.pp.orrc_set,m,{s,t});
    f.X.c=cr.c; f.X.pi_star=cr.proof;
    f.X.signature=orrc::sign(cr.c,f.X.pp.orrc_set.gen,keys.pk,keys.sk);
    f.witness.x=cr.k; f.witness.s_hat=s;
    if (perturb) f.witness.s_hat[0]=1;
    f.witness.fingerprint.set_bit(1,true); f.witness.fingerprint.set_bit(3,true);
    auto fc=commit_fingerprint(f.X.pp,f.witness.fingerprint,"internal-id");
    f.X.com_f=fc.com_f; f.witness.rho=fc.rho_c;
    std::vector<uint8_t> selected;
    for (int k=0;k<params.K;++k) {
        f.X.indices.push_back(duplicate ? 1 : k+1);
        selected.push_back(f.witness.fingerprint.get_bit(f.X.indices.back()));
    }
    auto opened=orrc::openldp(f.X.pp.orrc_set,cr.k,cr.c,{f.witness.s_hat,selected});
    ASSERT_TRUE(orrc::ver_openldp(f.X.pp.orrc_set,cr.c,opened.hat_m,opened.vec_h,opened.vec_y_p,
                                opened.proof,{f.witness.s_hat,selected}));
    f.X.m_hat=opened.hat_m;
    for (int k=0;k<params.K;++k) ASSERT_EQ(f.X.m_hat[k],perturb ? (1^selected[k]) : 0);
    f.expected={f.X.context,hidden_fp_statement_digest(f.X)};
    return f;
}
template<class Fn> void rejects(Fn fn) {
    bool threw=false;
    try { fn(); } catch (const std::invalid_argument&) { threw=true; }
    ASSERT_TRUE(threw);
}

// Independent construction of all scalar witness slots, for adversarial tests.
// Unlike the public prover, this intentionally has no validity checks.
void fill_witness(const Fixture& f,const Layout& s,std::vector<Scalar>& w) {
    for (std::size_t l=0;l<s.L;++l) w[l]=f.witness.fingerprint.get_bit(l) ? Scalar::one() : Scalar::zero();
    w[s.rho]=f.witness.rho; w[s.x]=f.witness.x; w[s.tau]=Scalar::one()+Scalar::one();
    Point D1;
    for (std::size_t j=0;j<s.ell1;++j) {
        w[s.shat+j]=f.witness.s_hat[j] ? Scalar::one() : Scalar::zero();
        w[s.u+j]=w[s.x]*w[s.shat+j];
        D1=D1+f.X.c.a1[j]-w[s.x]*f.X.pp.orrc_set.g_[f.witness.s_hat[j]][j];
    }
    w[s.d]=D1.is_identity() ? Scalar::zero() : Scalar::one();
    for (std::size_t l=0;l<s.J;++l) { w[s.v+l]=w[s.x]*w[s.unique[l]]; w[s.r+l]=w[s.d]*w[s.v+l]; }
    w[s.p]=w[s.d]*w[s.x]; w[s.a]=w[s.tau]*w[s.x];
    for (std::size_t j=0;j<s.ell1;++j) { w[s.q+j]=w[s.d]*w[s.u+j]; w[s.z+j]=w[s.tau]*w[s.u+j]; }
}
Point auxiliary(const Fixture& f,const Layout& s,const std::vector<Scalar>& w) {
    Point D1;
    for (std::size_t j=0;j<s.ell1;++j)
        D1=D1+f.X.c.a1[j]-w[s.x]*f.X.pp.orrc_set.g_[f.witness.s_hat[j]][j];
    return D1.is_identity() ? Point::base() : w[s.tau]*D1;
}
HiddenFPProofV1 unchecked(const HiddenFPStatement& X,const std::vector<Scalar>& w,const Point& T) {
    auto rel=make_relation(X,T); HiddenFPProofV1 proof; proof.T=T;
    Nonces state(rel.slots.n,rel.gates.size());
    first_move(rel,w,proof,state); respond(rel,w,state,challenge(X,proof),proof); return proof;
}

void honest_and_roundtrip() {
    for (bool perturb:{false,true}) for (bool duplicate:{false,true}) {
        auto f=fixture(perturb,duplicate,duplicate ? 5 : 1);
        const auto start=std::chrono::steady_clock::now();
        auto proof=prove_hidden_fp_v1(f.X,f.witness);
        const auto generated=std::chrono::steady_clock::now();
        // Verification inputs below contain no witness, key, mask or seed.
        ASSERT_TRUE(verify_fp(f.expected,f.X,proof));
        const auto verified=std::chrono::steady_clock::now();
        auto bytes=encode_hidden_fp_proof(f.X,proof);
        ASSERT_EQ(bytes.size(),hidden_fp_proof_size(f.X));
        ASSERT_EQ(bytes.size(),duplicate ? 44672u : 40064u);
        auto decoded=decode_hidden_fp_proof(f.X,bytes);
        ASSERT_TRUE(verify_fp(f.expected,f.X,decoded));
        ASSERT_TRUE(bytes==encode_hidden_fp_proof(f.X,decoded));
        fprintf(stdout,"    HiddenFP K=%d duplicate=%d branch=%d: %zu B, prove %.2f ms, verify %.2f ms\n",
                f.X.pp.params.K,duplicate,perturb,bytes.size(),
                std::chrono::duration<double,std::milli>(generated-start).count(),
                std::chrono::duration<double,std::milli>(verified-generated).count());
    }
}
void full_k5_size() {
    auto f=fixture(true,false,5);
    auto proof=prove_hidden_fp_v1(f.X,f.witness);
    ASSERT_TRUE(verify_fp(f.expected,f.X,proof));
    ASSERT_EQ(encode_hidden_fp_proof(f.X,proof).size(),46976u);
}
void randomized_proofs() {
    auto f=fixture(); auto p=prove_hidden_fp_v1(f.X,f.witness); auto q=prove_hidden_fp_v1(f.X,f.witness);
    ASSERT_TRUE(verify_fp(f.expected,f.X,q));
    ASSERT_TRUE(encode_hidden_fp_proof(f.X,p)!=encode_hidden_fp_proof(f.X,q));
    ASSERT_TRUE(hidden_fp_blinding_generator()!=Point::base());
    ASSERT_TRUE(!hidden_fp_blinding_generator().is_identity());
}
void statement_tampering() {
    auto f=fixture(); auto proof=prove_hidden_fp_v1(f.X,f.witness);
    auto reject=[&](const HiddenFPStatement& bad) { ASSERT_TRUE(!verify_hidden_fp_v1(bad,proof)); };
    auto bad=f.X; bad.context.sp_id="SP-2"; reject(bad);
    bad=f.X; ++bad.context.primary_key; reject(bad);
    bad=f.X; bad.context.batch="batch-2"; reject(bad);
    bad=f.X; bad.com_f=bad.com_f+Point::base(); reject(bad);
    bad=f.X; bad.indices[0]=2; reject(bad);
    bad=f.X; bad.m_hat[0]^=1; reject(bad);
    bad=f.X; bad.c.a2[0]=bad.c.a2[0]+Point::base(); reject(bad);
    bad=f.X; bad.owner_pk=Point::random(); reject(bad);
    bad=f.X; bad.signature.z+=Scalar::one(); reject(bad);
    bad=f.X; bad.pi_star.proofa1[0].responses[0]+=Scalar::one(); reject(bad);
    bad=f.X; bad.pp.params.epsilon+=0.1; reject(bad);
}
void authentication_pin() {
    auto f=fixture(); auto proof=prove_hidden_fp_v1(f.X,f.witness);
    auto expected=f.expected; expected.statement_digest[0]^=1;
    ASSERT_TRUE(!verify_fp(expected,f.X,proof));
    expected=f.expected; expected.context.sp_id="SP-2";
    ASSERT_TRUE(!verify_fp(expected,f.X,proof));
    // Even a new VALID proof for a changed context cannot bypass the trusted pin.
    f.X.context.sp_id="SP-2";
    auto other=prove_hidden_fp_v1(f.X,f.witness);
    ASSERT_TRUE(verify_hidden_fp_v1(f.X,other));
    ASSERT_TRUE(!verify_fp(f.expected,f.X,other));
}
void proof_tampering() {
    auto f=fixture(); auto p=prove_hidden_fp_v1(f.X,f.witness); auto q=p;
    auto reject=[&] { ASSERT_TRUE(!verify_hidden_fp_v1(f.X,q)); };
    q.T=Point::identity(); reject();
    q=p; q.C[0]=q.C[0]+Point::base(); reject();
    q=p; q.U[0]=q.U[0]+Point::base(); reject();
    q=p; q.V[3]=q.V[3]+Point::base(); reject();
    q=p; q.s[0]+=Scalar::one(); reject();
    q=p; q.t[0]+=Scalar::one(); reject();
    q=p; q.multiplication_first[0][1]=q.multiplication_first[0][1]+Point::base(); reject();
    q=p; q.multiplication_response[0][2]+=Scalar::one(); reject();
    q=p; q.multiplication_response.pop_back(); reject();
    auto other=prove_hidden_fp_v1(f.X,f.witness);
    q=p; q.multiplication_response=other.multiplication_response; reject();
}
void parsing_and_bounds() {
    auto f=fixture(); auto p=prove_hidden_fp_v1(f.X,f.witness);
    auto bytes=encode_hidden_fp_proof(f.X,p),bad=bytes;
    bad.pop_back(); rejects([&]{decode_hidden_fp_proof(f.X,bad);});
    bad=bytes; bad.push_back(0); rejects([&]{decode_hidden_fp_proof(f.X,bad);});
    bad=bytes; std::fill_n(bad.begin(),32,0); rejects([&]{decode_hidden_fp_proof(f.X,bad);});
    bad=bytes; std::fill_n(bad.begin()+32,32,0xff); rejects([&]{decode_hidden_fp_proof(f.X,bad);});
    Layout slots(f.X); const auto m=slots.L+4*slots.ell1+2*slots.J+3;
    auto response_offset=32*(1+2*slots.n+6+2*m);
    bad=bytes; std::fill_n(bad.begin()+response_offset,32,0xff);
    rejects([&]{decode_hidden_fp_proof(f.X,bad);});
    std::array<uint8_t,32> ff; ff.fill(0xff);
    p.s[0]=Scalar(ff); ASSERT_TRUE(!verify_hidden_fp_v1(f.X,p));
    p=decode_hidden_fp_proof(f.X,bytes); p.C[0]=Point(ff);
    ASSERT_TRUE(!verify_hidden_fp_v1(f.X,p));
    auto badX=f.X; badX.pp.params.ell1=std::numeric_limits<std::size_t>::max();
    rejects([&]{hidden_fp_proof_size(badX);});
    badX=f.X; badX.context.version=2; ASSERT_TRUE(!verify_hidden_fp_v1(badX,p));
    badX=f.X; badX.context.sp_id=std::string(1,static_cast<char>(0xff));
    rejects([&]{hidden_fp_statement_digest(badX);});
    badX=f.X; badX.pp.params.epsilon=std::numeric_limits<double>::quiet_NaN();
    rejects([&]{hidden_fp_statement_digest(badX);});
    badX=f.X; badX.pi_star.proofa1[0].responses.clear(); ASSERT_TRUE(!verify_hidden_fp_v1(badX,p));
    badX=f.X; badX.indices[0]=-1; rejects([&]{hidden_fp_proof_size(badX);});
}
void invalid_witnesses_without_guard() {
    auto f=fixture(); Layout s(f.X); SecretScalars good(s.n); fill_witness(f,s,good.values);
    const auto T=auxiliary(f,s,good.values);
    // Use raw proof engine: no prover check. Rejections must come from verifier.
    for (auto slot:{std::size_t(1),s.shat,s.d,s.u,s.v,s.p,s.q,s.r,s.a,s.z,s.rho,s.x,s.tau}) {
        SecretScalars w(s.n); w.values=good.values; w.values[slot]+=Scalar::one()+Scalar::one();
        auto proof=unchecked(f.X,w.values,T);
        ASSERT_TRUE(!verify_hidden_fp_v1(f.X,proof));
    }
}
void bitness_gate_independent() {
    // Keep branch makes all selected-bit product relations irrelevant to output;
    // change f1 to 2 and com_f consistently, so ONLY its bitness gate fails.
    auto f=fixture(false); Layout s(f.X); SecretScalars w(s.n); fill_witness(f,s,w.values);
    w.values[1]=Scalar::one()+Scalar::one(); f.X.com_f=f.X.com_f+f.X.pp.h_fp[1];
    w.values[s.v]=w.values[s.x]*w.values[1];
    auto T=auxiliary(f,s,w.values); auto rel=make_relation(f.X,T);
    for (const auto& row:rel.rows) ASSERT_TRUE(evaluate(row,w.values)==row.target);
    std::size_t bad_gates=0;
    for (const auto& g:rel.gates) if (w.values[g[0]]*w.values[g[1]]!=w.values[g[2]]) ++bad_gates;
    ASSERT_EQ(bad_gates,1u);
    auto proof=unchecked(f.X,w.values,T); ASSERT_TRUE(!verify_hidden_fp_v1(f.X,proof));
}
void extraction_and_simulation() {
    auto f=fixture(); Layout s(f.X); SecretScalars w(s.n); fill_witness(f,s,w.values);
    HiddenFPProofV1 first; first.T=auxiliary(f,s,w.values); auto rel=make_relation(f.X,first.T);
    Nonces nonce(s.n,rel.gates.size()); first_move(rel,w.values,first,nonce);
    const auto e1=Scalar::one(),e2=e1+e1;
    auto p=first,q=first; respond(rel,w.values,nonce,e1,p); respond(rel,w.values,nonce,e2,q);
    ASSERT_TRUE(verify_algebra(rel,p,e1) && verify_algebra(rel,q,e2));
    auto inverse=Scalar::invert(e1-e2);
    for (std::size_t i=0;i<s.n;++i) ASSERT_TRUE((p.s[i]-q.s[i])*inverse==w.values[i]);
    for (std::size_t i=0;i<rel.gates.size();++i)
        ASSERT_TRUE((p.multiplication_response[i][0]-q.multiplication_response[i][0])*inverse==w.values[rel.gates[i][0]]);
    // Simulator uses only public statement, random T and a chosen challenge.
    HiddenFPProofV1 sim; sim.T=Point::random(); rel=make_relation(f.X,sim.T);
    auto G=Point::base(),H=hidden_fp_blinding_generator(); auto e=Scalar::random();
    sim.C.resize(s.n); sim.U.resize(s.n); sim.s.resize(s.n); sim.t.resize(s.n);
    for (std::size_t i=0;i<s.n;++i) {
        sim.C[i]=Point::random(); sim.s[i]=Scalar::random(); sim.t[i]=Scalar::random();
        sim.U[i]=sim.s[i]*G+sim.t[i]*H-e*sim.C[i];
    }
    for (std::size_t j=0;j<6;++j) sim.V[j]=evaluate(rel.rows[j],sim.s)-e*rel.rows[j].target;
    for (const auto& gate:rel.gates) {
        auto F=Scalar::random(),Z0=Scalar::random(),Z1=Scalar::random();
        sim.multiplication_response.push_back({F,Z0,Z1});
        sim.multiplication_first.push_back({F*G+Z0*H-e*sim.C[gate[0]],F*sim.C[gate[1]]+Z1*H-e*sim.C[gate[2]]});
    }
    ASSERT_TRUE(verify_algebra(rel,sim,e));
    ASSERT_TRUE(!verify_hidden_fp_v1(f.X,sim)); // No programmable hash in the real verifier.
}
} // namespace

void run_clf_hidden_fp_tests() {
    run_test("clf_hidden_honest_paths_roundtrip",honest_and_roundtrip);
    run_test("clf_hidden_full_k5_size",full_k5_size);
    run_test("clf_hidden_randomized_proofs",randomized_proofs);
    run_test("clf_hidden_statement_tampering",statement_tampering);
    run_test("clf_hidden_authenticated_release_pin",authentication_pin);
    run_test("clf_hidden_proof_tampering",proof_tampering);
    run_test("clf_hidden_canonical_parsing_and_bounds",parsing_and_bounds);
    run_test("clf_hidden_bad_witness_bypasses_prover_guard",invalid_witnesses_without_guard);
    run_test("clf_hidden_bitness_gate_independent",bitness_gate_independent);
    run_test("clf_hidden_real_group_extraction_simulation",extraction_and_simulation);
}
