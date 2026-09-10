#include "hidden_fp_internal.h"

#include <sodium.h>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace clf {
using namespace hidden_detail;
namespace {
using Bytes = std::vector<uint8_t>;

void require(bool ok) {
    if (!ok) throw std::invalid_argument("CLF HiddenFP v1: invalid input");
}
void initialize() {
    static const int status = sodium_init();
    if (status < 0) throw std::runtime_error("CLF HiddenFP: sodium_init failed");
}
bool bitstring(const std::vector<uint8_t>& v, std::size_t n) {
    return v.size() == n && std::all_of(v.begin(), v.end(), [](uint8_t b){ return b <= 1; });
}
bool utf8(const std::string& s) {
    if (s.empty() || s.size() > 4096) return false;
    for (std::size_t i=0; i<s.size();) {
        uint32_t c = static_cast<uint8_t>(s[i++]);
        if (c < 128) continue;
        unsigned n; uint32_t minimum;
        if (c >= 0xc2 && c <= 0xdf) { n=1; c &= 31; minimum=0x80; }
        else if (c >= 0xe0 && c <= 0xef) { n=2; c &= 15; minimum=0x800; }
        else if (c >= 0xf0 && c <= 0xf4) { n=3; c &= 7; minimum=0x10000; }
        else return false;
        if (i+n > s.size()) return false;
        while (n--) {
            uint8_t b = static_cast<uint8_t>(s[i++]);
            if ((b & 0xc0) != 0x80) return false;
            c = (c << 6) | (b & 63);
        }
        if (c < minimum || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff)) return false;
    }
    return true;
}
bool point_ok(const Point& p, bool nonzero=false) {
    return p.is_valid() && (!nonzero || !p.is_identity());
}
void points(const std::vector<Point>& v, std::size_t n, bool nonzero=false) {
    require(v.size()==n);
    for (const auto& p:v) require(point_ok(p, nonzero));
}
void scalars(const std::vector<Scalar>& v, std::size_t n) {
    require(v.size()==n);
    for (const auto& s:v) require(canonical(s));
}
void validate_statement(const HiddenFPStatement& X) {
    initialize();
    const auto& p=X.pp.params; const auto& set=X.pp.orrc_set;
    require(X.context.version==1 && utf8(X.context.parameter_set) && utf8(X.context.dataset_version)
            && utf8(X.context.sp_id) && utf8(X.context.batch));
    // v1 profile matches the fixed Fingerprint type and the M3 256-bit seed.
    require(p.L==Fingerprint::LENGTH_BITS && p.K>=1 && p.K<=32 && p.ell1>=1
            && p.ell1<=255 && p.ell2==static_cast<std::size_t>(p.K) && p.ell1+p.ell2<=256);
    require(std::isfinite(p.epsilon) && p.epsilon>0 && std::isfinite(p.p) && p.p>0 && p.p<1
            && p.sensitivity>0 && p.C>0 && p.D>=0 && p.D<=p.L);
    require(set.l1==p.ell1 && set.l2==p.ell2 && set.gen==Point::base());
    for (const auto* matrix:{&set.g_,&set.f_,&set.h_}) {
        require(matrix->size()==2);
        for (const auto& row:*matrix) points(row, matrix==&set.g_ ? p.ell1 : p.ell2, true);
    }
    points(X.pp.h_fp, p.L, true);
    require(point_ok(X.owner_pk,true) && point_ok(X.c.pk,true) && point_ok(X.com_f));
    points(X.c.a1,p.ell1); points(X.c.a2,p.ell2); points(X.c.b0,p.ell2); points(X.c.b1,p.ell2);
    require(bitstring(X.m_hat,p.ell2) && X.indices.size()==p.ell2);
    for (int l:X.indices) require(l>=0 && l<p.L);
    require(X.pi_star.proofa1.size()==p.ell1 && X.pi_star.proofa2.size()==p.ell2 && X.pi_star.proofb.size()==p.ell2);
    for (const auto* list:{&X.pi_star.proofa1,&X.pi_star.proofa2}) {
        for (const auto& a:*list) {
            points(a.commitment0,2); points(a.commitments,2);
            scalars(a.challenges,2); scalars(a.responses,2);
        }
    }
    for (const auto& b:X.pi_star.proofb) {
        points(b.commitment0,2); points(b.commitments1,2); points(b.commitments2,2);
        require(canonical(b.challenge1) && canonical(b.response1) && canonical(b.challenge2) && canonical(b.response2));
    }
    require(point_ok(X.signature.r,true) && canonical(X.signature.z));
}
bool verify_source(const HiddenFPStatement& X) {
    return orrc::ver_commit(X.pp.orrc_set,X.c,X.pi_star)
        && orrc::ver(X.c,X.pp.orrc_set.gen,X.owner_pk,X.signature);
}
void integer(Bytes& out,uint64_t v,unsigned bytes) {
    for (unsigned i=bytes;i>0;--i) out.push_back(static_cast<uint8_t>(v >> (8*(i-1))));
}
void text(Bytes& out,const std::string& s) {
    integer(out,s.size(),4); out.insert(out.end(),s.begin(),s.end());
}
template<class T> void element(Bytes& out,const T& v) {
    const auto& b=v.to_bytes(); out.insert(out.end(),b.begin(),b.end());
}
template<class T> void array(Bytes& out,const std::vector<T>& v) {
    integer(out,v.size(),4); for (const auto& x:v) element(out,x);
}
void real(Bytes& out,double value) {
    static_assert(sizeof(double)==8 && std::numeric_limits<double>::is_iec559);
    uint64_t bits; std::memcpy(&bits,&value,8); integer(out,bits,8);
}
Bytes encode_statement(const HiddenFPStatement& X) {
    Bytes out;
    integer(out,X.context.version,4);
    for (const auto* s:{&X.context.parameter_set,&X.context.dataset_version,&X.context.sp_id,&X.context.batch}) text(out,*s);
    integer(out,X.context.primary_key,8); integer(out,X.context.attribute,2);
    const auto& set=X.pp.orrc_set; const auto& p=X.pp.params;
    element(out,set.gen); element(out,hidden_fp_blinding_generator());
    for (const auto* m:{&set.g_,&set.f_,&set.h_}) {
        integer(out,m->size(),4); for (const auto& row:*m) array(out,row);
    }
    array(out,X.pp.h_fp);
    for (auto n:{p.ell1,p.ell2,static_cast<std::size_t>(p.K),static_cast<std::size_t>(p.L)}) integer(out,n,4);
    real(out,p.epsilon); integer(out,static_cast<uint32_t>(p.sensitivity),4); real(out,p.p);
    integer(out,p.C,4); integer(out,p.D,4);
    element(out,X.owner_pk); element(out,X.c.pk);
    for (const auto* v:{&X.c.a1,&X.c.a2,&X.c.b0,&X.c.b1}) array(out,*v);
    for (const auto* list:{&X.pi_star.proofa1,&X.pi_star.proofa2}) {
        integer(out,list->size(),4);
        for (const auto& a:*list) {
            array(out,a.commitment0); array(out,a.commitments); array(out,a.challenges); array(out,a.responses);
        }
    }
    integer(out,X.pi_star.proofb.size(),4);
    for (const auto& b:X.pi_star.proofb) {
        array(out,b.commitment0); array(out,b.commitments1); element(out,b.challenge1); element(out,b.response1);
        array(out,b.commitments2); element(out,b.challenge2); element(out,b.response2);
    }
    element(out,X.signature.r); element(out,X.signature.z); element(out,X.com_f);
    integer(out,X.m_hat.size(),4); out.insert(out.end(),X.m_hat.begin(),X.m_hat.end());
    integer(out,X.indices.size(),4); for (int l:X.indices) integer(out,l,4);
    return out;
}
void encode_first(Bytes& out,const HiddenFPProofV1& p) {
    element(out,p.T);
    for (const auto* v:{&p.C,&p.U}) for (const auto& x:*v) element(out,x);
    for (const auto& x:p.V) element(out,x);
    for (const auto& pair:p.multiplication_first) for (const auto& x:pair) element(out,x);
}
HiddenFPDigest hash(const char* domain,const Bytes& bytes) {
    crypto_hash_sha512_state state;
    crypto_hash_sha512_init(&state);
    crypto_hash_sha512_update(&state,reinterpret_cast<const uint8_t*>(domain),std::strlen(domain));
    crypto_hash_sha512_update(&state,bytes.data(),bytes.size());
    HiddenFPDigest digest{}; crypto_hash_sha512_final(&state,digest.data()); return digest;
}
std::size_t gates_count(const Layout& s) { return s.L+4*s.ell1+2*s.J+3; }
void validate_proof(const Layout& s,const HiddenFPProofV1& p) {
    require(point_ok(p.T,true)); points(p.C,s.n); points(p.U,s.n);
    for (const auto& x:p.V) require(point_ok(x));
    const auto m=gates_count(s);
    require(p.multiplication_first.size()==m && p.multiplication_response.size()==m);
    for (const auto& pair:p.multiplication_first) for (const auto& x:pair) require(point_ok(x));
    scalars(p.s,s.n); scalars(p.t,s.n);
    for (const auto& triple:p.multiplication_response) for (const auto& x:triple) require(canonical(x));
}
Scalar nonzero() {
    auto value=Scalar::random(); while (value.is_zero()) value=Scalar::random(); return value;
}
} // namespace

bool HiddenFPContext::operator==(const HiddenFPContext& o) const {
    return version==o.version && parameter_set==o.parameter_set && dataset_version==o.dataset_version
        && sp_id==o.sp_id && batch==o.batch && primary_key==o.primary_key && attribute==o.attribute;
}
Point hidden_fp_blinding_generator() {
    initialize();
    static const Point H=[] {
        for (uint64_t counter=0;counter<=UINT32_MAX;++counter) {
            Bytes b; integer(b,counter,4);
            auto h=Point::from_hash(hash("CLF/HiddenFP/v1/H",b));
            if (!h.is_identity() && h!=Point::base()) return h;
        }
        throw std::runtime_error("CLF HiddenFP: generator derivation exhausted");
    }();
    return H;
}

namespace hidden_detail {
bool canonical(const Scalar& s) {
    return Scalar::from_bytes_mod_order(s.to_bytes())==s;
}
SecretScalars::~SecretScalars() {
    for (auto& x:values) x.zeroize();
}
Layout::Layout(const HiddenFPStatement& X) {
    L=X.pp.params.L; ell1=X.pp.params.ell1;
    unique=X.indices; std::sort(unique.begin(),unique.end());
    unique.erase(std::unique(unique.begin(),unique.end()),unique.end()); J=unique.size();
    rho=L; x=rho+1; shat=x+1; d=shat+ell1; tau=d+1; u=tau+1; v=u+ell1;
    p=v+J; q=p+1; r=q+ell1; a=r+J; z=a+1; n=z+ell1;
}
Relation make_relation(const HiddenFPStatement& X,const Point& T) {
    Relation rel{Layout(X),{}, {}}; const auto& s=rel.slots;
    for (std::size_t i=0;i<s.L;++i) rel.gates.push_back({i,i,i});
    for (std::size_t j=0;j<s.ell1;++j) rel.gates.push_back({s.shat+j,s.shat+j,s.shat+j});
    rel.gates.push_back({s.d,s.d,s.d});
    for (std::size_t j=0;j<s.ell1;++j) rel.gates.push_back({s.x,s.shat+j,s.u+j});
    for (std::size_t l=0;l<s.J;++l) rel.gates.push_back({s.x,static_cast<std::size_t>(s.unique[l]),s.v+l});
    rel.gates.push_back({s.d,s.x,s.p});
    for (std::size_t j=0;j<s.ell1;++j) rel.gates.push_back({s.d,s.u+j,s.q+j});
    for (std::size_t l=0;l<s.J;++l) rel.gates.push_back({s.d,s.v+l,s.r+l});
    rel.gates.push_back({s.tau,s.x,s.a});
    for (std::size_t j=0;j<s.ell1;++j) rel.gates.push_back({s.tau,s.u+j,s.z+j});
    const auto& set=X.pp.orrc_set;
    Point A1,A2,G0,H0,alpha2,beta;
    for (std::size_t j=0;j<s.ell1;++j) { A1=A1+X.c.a1[j]; G0=G0+set.g_[0][j]; }
    std::vector<Point> dh(s.J);
    for (std::size_t k=0;k<X.indices.size();++k) {
        A2=A2+X.c.a2[k]; H0=H0+set.h_[0][k];
        alpha2=alpha2+set.f_[X.m_hat[k]][k]; beta=beta+(X.m_hat[k] ? X.c.b1[k] : X.c.b0[k]);
        auto l=std::lower_bound(s.unique.begin(),s.unique.end(),X.indices[k])-s.unique.begin();
        dh[l]=dh[l]+set.h_[1][k]-set.h_[0][k];
    }
    rel.rows[0]={X.c.pk,{{s.x,set.gen}}};
    rel.rows[1]={X.com_f,{{s.rho,set.gen}}};
    for (std::size_t l=0;l<s.L;++l) rel.rows[1].terms.push_back({l,X.pp.h_fp[l]});
    rel.rows[2]={-A1,{{s.d,-A1},{s.x,-G0},{s.p,G0}}};
    rel.rows[3]={-A2,{{s.d,-A2},{s.x,-alpha2},{s.p,alpha2}}};
    rel.rows[4]={Point::identity(),{{s.d,beta},{s.p,-H0}}};
    rel.rows[5]={Point::identity(),{{s.tau,A1},{s.a,-G0},{s.d,-T}}};
    for (std::size_t j=0;j<s.ell1;++j) {
        auto dg=set.g_[1][j]-set.g_[0][j];
        rel.rows[2].terms.push_back({s.u+j,-dg}); rel.rows[2].terms.push_back({s.q+j,dg});
        rel.rows[5].terms.push_back({s.z+j,-dg});
    }
    for (std::size_t l=0;l<s.J;++l) rel.rows[4].terms.push_back({s.r+l,-dh[l]});
    return rel;
}
Point evaluate(const Row& row,const std::vector<Scalar>& values) {
    Point result;
    for (const auto& term:row.terms) result=result+values[term.first]*term.second;
    return result;
}
void first_move(const Relation& rel,const std::vector<Scalar>& w,HiddenFPProofV1& proof,Nonces& nonce) {
    const auto n=rel.slots.n; const auto H=hidden_fp_blinding_generator(); const auto G=Point::base();
    require(w.size()==n && nonce.blind.values.size()==n && nonce.multiplication.values.size()==3*rel.gates.size());
    proof.C.resize(n); proof.U.resize(n); proof.multiplication_first.resize(rel.gates.size());
    for (std::size_t i=0;i<n;++i) {
        auto& r=nonce.blind.values[i]; auto& a=nonce.alpha.values[i]; auto& b=nonce.beta.values[i];
        r=Scalar::random(); a=Scalar::random(); b=Scalar::random();
        proof.C[i]=w[i]*G+r*H; proof.U[i]=a*G+b*H;
    }
    for (std::size_t j=0;j<6;++j) proof.V[j]=evaluate(rel.rows[j],nonce.alpha.values);
    for (std::size_t g=0;g<rel.gates.size();++g) {
        auto& d=nonce.multiplication.values[3*g]; auto& r0=nonce.multiplication.values[3*g+1];
        auto& r1=nonce.multiplication.values[3*g+2];
        d=Scalar::random(); r0=Scalar::random(); r1=Scalar::random();
        proof.multiplication_first[g]={d*G+r0*H,d*proof.C[rel.gates[g][1]]+r1*H};
    }
}
void respond(const Relation& rel,const std::vector<Scalar>& w,const Nonces& nonce,const Scalar& e,HiddenFPProofV1& proof) {
    const auto n=rel.slots.n; const auto& r=nonce.blind.values;
    proof.s.resize(n); proof.t.resize(n); proof.multiplication_response.resize(rel.gates.size());
    for (std::size_t i=0;i<n;++i) {
        proof.s[i]=nonce.alpha.values[i]+e*w[i]; proof.t[i]=nonce.beta.values[i]+e*r[i];
    }
    for (std::size_t g=0;g<rel.gates.size();++g) {
        auto gate=rel.gates[g]; auto i=gate[0],j=gate[1],k=gate[2];
        proof.multiplication_response[g]={nonce.multiplication.values[3*g]+e*w[i],
            nonce.multiplication.values[3*g+1]+e*r[i],
            nonce.multiplication.values[3*g+2]+e*(r[k]-w[i]*r[j])};
    }
}
Scalar challenge(const HiddenFPStatement& X,const HiddenFPProofV1& proof) {
    auto bytes=encode_statement(X); encode_first(bytes,proof);
    return Scalar::from_bytes_mod_order_wide(hash("CLF/HiddenFP/v1/challenge",bytes));
}
bool verify_algebra(const Relation& rel,const HiddenFPProofV1& p,const Scalar& e) {
    validate_proof(rel.slots,p); require(canonical(e));
    auto G=Point::base(),H=hidden_fp_blinding_generator();
    for (std::size_t i=0;i<rel.slots.n;++i)
        if (p.s[i]*G+p.t[i]*H != p.U[i]+e*p.C[i]) return false;
    for (std::size_t j=0;j<6;++j)
        if (evaluate(rel.rows[j],p.s) != p.V[j]+e*rel.rows[j].target) return false;
    for (std::size_t g=0;g<rel.gates.size();++g) {
        const auto& gate=rel.gates[g]; const auto& first=p.multiplication_first[g];
        const auto& resp=p.multiplication_response[g];
        if (resp[0]*G+resp[1]*H != first[0]+e*p.C[gate[0]]) return false;
        if (resp[0]*p.C[gate[1]]+resp[2]*H != first[1]+e*p.C[gate[2]]) return false;
    }
    return true;
}
} // namespace hidden_detail

HiddenFPDigest hidden_fp_statement_digest(const HiddenFPStatement& X) {
    validate_statement(X); return hash("CLF/HiddenFP/v1/statement",encode_statement(X));
}
HiddenFPProofV1 prove_hidden_fp_v1(const HiddenFPStatement& X,const HiddenFPWitness& witness) {
    validate_statement(X); require(verify_source(X));
    require(canonical(witness.x) && !witness.x.is_zero() && canonical(witness.rho)
            && bitstring(witness.s_hat,X.pp.params.ell1));
    Layout s(X); SecretScalars secret(s.n); auto& w=secret.values;
    for (std::size_t l=0;l<s.L;++l) w[l]=witness.fingerprint.get_bit(l) ? Scalar::one() : Scalar::zero();
    w[s.rho]=witness.rho; w[s.x]=witness.x; w[s.tau]=nonzero();
    Point difference;
    for (std::size_t j=0;j<s.ell1;++j) {
        w[s.shat+j]=witness.s_hat[j] ? Scalar::one() : Scalar::zero();
        w[s.u+j]=w[s.x]*w[s.shat+j];
        difference=difference+X.c.a1[j]-w[s.x]*X.pp.orrc_set.g_[witness.s_hat[j]][j];
    }
    w[s.d]=difference.is_identity() ? Scalar::zero() : Scalar::one();
    for (std::size_t l=0;l<s.J;++l) { w[s.v+l]=w[s.x]*w[s.unique[l]]; w[s.r+l]=w[s.d]*w[s.v+l]; }
    w[s.p]=w[s.d]*w[s.x]; w[s.a]=w[s.tau]*w[s.x];
    for (std::size_t j=0;j<s.ell1;++j) { w[s.q+j]=w[s.d]*w[s.u+j]; w[s.z+j]=w[s.tau]*w[s.u+j]; }
    HiddenFPProofV1 proof;
    proof.T=difference.is_identity() ? nonzero()*Point::base() : w[s.tau]*difference;
    auto rel=make_relation(X,proof.T);
    for (const auto& row:rel.rows) require(evaluate(row,w)==row.target);
    Nonces nonce(s.n,rel.gates.size());
    first_move(rel,w,proof,nonce);
    respond(rel,w,nonce,challenge(X,proof),proof);
    return proof;
}
bool verify_hidden_fp_v1(const HiddenFPStatement& X,const HiddenFPProofV1& proof) {
    try {
        validate_statement(X); Layout s(X); validate_proof(s,proof);
        if (!verify_source(X)) return false;
        auto rel=make_relation(X,proof.T);
        return verify_algebra(rel,proof,challenge(X,proof));
    } catch (const std::exception&) { return false; }
}
bool verify_fp(const HiddenFPExpectedRelease& expected,const HiddenFPStatement& X,const HiddenFPProofV1& proof) {
    try {
        if (!(expected.context==X.context)) return false;
        auto digest=hidden_fp_statement_digest(X);
        if (sodium_memcmp(digest.data(),expected.statement_digest.data(),digest.size())!=0) return false;
        return verify_hidden_fp_v1(X,proof);
    } catch (const std::exception&) { return false; }
}
std::size_t hidden_fp_proof_size(const HiddenFPStatement& X) {
    validate_statement(X); Layout s(X);
    // Bounded by the v1 profile before arithmetic/allocation (n <= 1220).
    return 32*(4*s.n+5*gates_count(s)+7);
}
Bytes encode_hidden_fp_proof(const HiddenFPStatement& X,const HiddenFPProofV1& proof) {
    auto size=hidden_fp_proof_size(X); validate_proof(Layout(X),proof);
    Bytes bytes; bytes.reserve(size); encode_first(bytes,proof);
    for (const auto* v:{&proof.s,&proof.t}) for (const auto& x:*v) element(bytes,x);
    for (const auto& triple:proof.multiplication_response) for (const auto& x:triple) element(bytes,x);
    require(bytes.size()==size); return bytes;
}
HiddenFPProofV1 decode_hidden_fp_proof(const HiddenFPStatement& X,const Bytes& bytes) {
    require(bytes.size()==hidden_fp_proof_size(X)); Layout s(X); auto m=gates_count(s);
    std::size_t pos=0;
    auto chunk=[&] { std::array<uint8_t,32> b{}; std::copy_n(bytes.begin()+pos,32,b.begin()); pos+=32; return b; };
    auto point=[&] { Point p(chunk()); require(point_ok(p)); return p; };
    auto scalar=[&] { Scalar value(chunk()); require(canonical(value)); return value; };
    HiddenFPProofV1 proof; proof.T=point(); require(!proof.T.is_identity());
    proof.C.resize(s.n); proof.U.resize(s.n); proof.multiplication_first.resize(m);
    for (auto* v:{&proof.C,&proof.U}) for (auto& p:*v) p=point();
    for (auto& p:proof.V) p=point();
    for (auto& pair:proof.multiplication_first) for (auto& p:pair) p=point();
    proof.s.resize(s.n); proof.t.resize(s.n); proof.multiplication_response.resize(m);
    for (auto* v:{&proof.s,&proof.t}) for (auto& value:*v) value=scalar();
    for (auto& triple:proof.multiplication_response) for (auto& value:triple) value=scalar();
    require(pos==bytes.size()); return proof;
}
} // namespace clf
