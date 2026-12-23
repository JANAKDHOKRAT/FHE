#include "ciphertext-ser.h"
#include "common.h"
#include "cryptocontext-ser.h"
#include "openfhe.h"
#include "scheme/bgvrns/bgvrns-ser.h"
#include <random>
using namespace lbcrypto;
using CT = Ciphertext<DCRTPoly>;
CryptoContext<DCRTPoly> c;
KeyPair<DCRTPoly> keys;
constexpr int P = 786433;
int rotations;
template <class T> size_t sizeOf(const T &obj) {
  ostringstream os;
  Serial::Serialize(obj, os, SerType::BINARY);
  return os.str().size();
}
CT times(CT x, const Row &w) {
  return c->EvalMult(x, c->MakePackedPlaintext(w));
}
CT rot(CT x, int i) {
  rotations++;
  return c->EvalRotate(x, i);
}
CT reduceSlots(CT x, int d, bool product = false, int stride = 1) {
  for (int i = stride; i < d; i *= 2) {
    auto y = rot(x, i);
    x = product ? c->EvalMult(x, y) : c->EvalAdd(x, y);
  }
  return x;
}
CT zeroTest(CT a, Plaintext one) {
  auto t = c->EvalMult(c->EvalSquare(a), a);
  for (int i = 0; i < 18; i++)
    t = c->EvalSquare(t);
  return c->EvalSub(one, t);
}
Row decrypt(CT x, int n) {
  Plaintext m;
  c->Decrypt(keys.secretKey, x, &m);
  m->SetLength(n);
  return m->GetPackedValue();
}
void run(const Case &z, double setup) {
  int d = z.d, n = 4 * d;
  bool hist = z.task == "Histogram";
  double start = now();
  vector<CT> reports;
  for (int i = 0; i < 4; i++) {
    Row v(n);
    copy(z.inputs[i].begin(), z.inputs[i].end(), v.begin() + i * d);
    reports.push_back(c->Encrypt(keys.publicKey, c->MakePackedPlaintext(v)));
  }
  double client = now() - start;
  size_t bytes = sizeOf(reports[0]);
  for (int round = 0; round < 2; round++) {
    bool randomized = (round + z.rep) % 2;
    rotations = 0;
    start = now();
    CT x;
    for (int i = 0; i < 4; i++) {
      Row m(n);
      fill_n(m.begin() + i * d, d, 1);
      auto y = times(reports[i], m);
      x = i ? c->EvalAdd(x, y) : y;
    }
    auto one = c->MakePackedPlaintext(Row(n, 1));
    auto e = c->EvalMult(x, c->EvalSub(x, one));
    CT extra, flag;
    if (hist)
      extra = c->EvalSub(reduceSlots(x, d), one);
    if (!randomized) {
      flag = reduceSlots(zeroTest(e, one), d, true);
      if (hist)
        flag = c->EvalMult(flag, zeroTest(extra, one));
    } else {
      random_device rng("/dev/urandom");
      uniform_int_distribution<int> coeff(0, P - 1);
      for (int h = 0; h < 2; h++) {
        Row weights(n);
        for (auto &w : weights)
          w = coeff(rng);
        auto mix = reduceSlots(times(e, weights), d);
        if (hist) {
          Row w(n);
          for (int i = 0; i < n; i += d)
            w[i] = coeff(rng);
          mix = c->EvalAdd(mix, times(extra, w));
        }
        auto check = zeroTest(mix, one);
        flag = h ? c->EvalMult(flag, check) : check;
      }
    }
    Row heads(n);
    for (int i = 0; i < n; i += d)
      heads[i] = 1;
    flag = times(flag, heads);
    auto broadcast = flag;
    for (int j = 1; j < d; j *= 2)
      broadcast = c->EvalAdd(broadcast, rot(broadcast, -j));
    auto sum = reduceSlots(c->EvalMult(x, broadcast), n, false, d);
    Row mask(d, 1);
    if (!hist && d > 1) {
      Row weights(d);
      for (int j = 0; j < d; j++) {
        weights[j] = 1 << (j % 4);
        mask[j] = (j % 4 == 0);
      }
      sum = reduceSlots(times(sum, weights), 4);
    }
    auto out = times(sum, mask);
    double eval = now() - start;
    start = now();
    auto decoded = decrypt(out, c->GetRingDimension());
    Row got;
    for (int j = 0; j < d; j++)
      if (mask[j]) {
        got.push_back(decoded[j]);
        decoded[j] = 0;
      }
    double collect = now() - start;
    for (auto a : decoded)
      if (a)
        throw runtime_error("unmasked output");
    auto f = decrypt(flag, n);
    Row checks;
    for (int j = 0; j < n; j += d)
      checks.push_back(f[j]);
    record(z, randomized ? "BGV-rand" : "BGV-det", setup, client, eval, collect,
           bytes, sizeOf(out), checks, got, rotations);
  }
}
int main(int argc, char **argv) try {
  double t = now();
  CCParams<CryptoContextBGVRNS> par;
  par.SetPlaintextModulus(P);
  par.SetMultiplicativeDepth(29);
  par.SetNumLargeDigits(5);
  par.SetSecurityLevel(HEStd_128_classic);
  c = GenCryptoContext(par);
  cerr << "N=" << c->GetRingDimension() << " logQ=" << c->GetModulus().GetMSB()
       << endl;
  if ((P - 1) % (2 * c->GetRingDimension()))
    throw runtime_error("not batchable");
  c->Enable(PKE);
  c->Enable(KEYSWITCH);
  c->Enable(LEVELEDSHE);
  keys = c->KeyGen();
  c->EvalMultKeyGen(keys.secretKey);
  c->EvalRotateKeyGen(keys.secretKey, {1, 2, 4, 8, 16, -1, -2, -4});
  double setup = now() - t;
  header();
  for (int r = 0; r < (argc > 1 ? 1 : 4); r++)
    for (string name : {"SumVec", "Histogram", "Sum", "Count"})
      run(Case(name, r), setup);
  return 0;
} catch (const exception &e) {
  cerr << e.what() << endl;
  return 1;
}
