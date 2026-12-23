#include "binfhecontext-ser.h"
#include "common.h"
using namespace lbcrypto;
using CT = LWECiphertext;
using Bits = vector<CT>;
BinFHEContext cc;
LWEPrivateKey sk;
CT low, high;
int gates;
CT gate(BINGATE op, CT x, CT y) {
  ++gates;
  return cc.EvalBinGate(op, x, y);
}
int64_t readBit(CT x) {
  LWEPlaintext v;
  cc.Decrypt(sk, x, &v);
  if (v != 0 && v != 1)
    throw runtime_error("not a bit");
  return v;
}
size_t bytes(const Bits &b) {
  ostringstream out;
  Serial::Serialize(b, out, SerType::BINARY);
  return out.str().size();
}
// Full addition, little endian. Width grows with each balanced tree level.
Bits add(const Bits &a, const Bits &b) {
  Bits out;
  auto carry = gate(AND, a[0], b[0]);
  out.push_back(gate(XOR, a[0], b[0]));
  for (size_t j = 1; j < a.size(); j++) {
    auto parity = gate(XOR, a[j], b[j]);
    out.push_back(gate(XOR, parity, carry));
    carry = gate(OR, gate(AND, a[j], b[j]), gate(AND, parity, carry));
  }
  out.push_back(carry);
  return out;
}
void run(const Case &z, double setup) {
  vector<Bits> reports;
  double t = now();
  for (const auto &row : z.inputs) {
    Bits report;
    for (auto val : row)
      report.push_back(cc.Encrypt(cc.GetPublicKey(), val, LARGE_DIM));
    reports.push_back(report);
  }
  double client = now() - t;
  auto size = bytes(reports.front());
  t = now();
  gates = 0;
  vector<Bits> masked;
  Bits flags;
  for (auto &report : reports) {
    CT flag = high;
    Bits bits;
    for (auto &large : report) {
      auto x = cc.SwitchCTtoqn(cc.GetSwitchKey(), large);
      auto ok = cc.EvalNOT(gate(AND, x, low));
      flag = gate(AND, flag, ok);
      bits.push_back(gate(OR, x, low));
    }
    if (z.task == "Histogram") {
      CT seen = bits[0];
      for (size_t j = 1; j < bits.size(); j++) {
        auto conflict = gate(AND, seen, bits[j]);
        flag = gate(AND, flag, cc.EvalNOT(conflict));
        seen = gate(OR, seen, bits[j]);
      }
      flag = gate(AND, flag, seen);
    }
    for (auto &x : bits)
      x = gate(AND, x, flag);
    masked.push_back(bits);
    flags.push_back(flag);
  }
  Bits out;
  int w = z.task == "Sum" || z.task == "SumVec" ? 4 : 1;
  for (int j = 0; j < z.d; j += w) {
    vector<Bits> words;
    for (auto &row : masked)
      words.emplace_back(row.begin() + j, row.begin() + j + w);
    auto sum = add(add(words[0], words[1]), add(words[2], words[3]));
    out.insert(out.end(), sum.begin(), sum.end());
  }
  double eval = now() - t;
  t = now();
  Row got;
  for (size_t i = 0; i < out.size(); i += w + 2) {
    int val = 0;
    for (int j = 0; j < w + 2; j++)
      val += readBit(out[i + j]) << j;
    got.push_back(val);
  }
  double collect = now() - t;
  Row checks;
  for (auto &x : flags)
    checks.push_back(readBit(x));
  record(z, "GINX", setup, client, eval, collect, size, bytes(out), checks, got,
         gates);
}
int main() try {
  double t = now();
  cc.GenerateBinFHEContext(STD128, GINX);
  sk = cc.KeyGen();
  cc.BTKeyGen(sk, PUB_ENCRYPT);
  low = cc.Encrypt(cc.GetPublicKey(), 0, SMALL_DIM);
  high = cc.Encrypt(cc.GetPublicKey(), 1, SMALL_DIM);
  double setup = now() - t;
  header();
  for (int r = 0; r < 4; r++)
    for (string name : {"SumVec", "Histogram", "Sum", "Count"})
      run(Case(name, r), setup);
  return 0;
} catch (const exception &e) {
  cerr << e.what() << endl;
  return 1;
}
