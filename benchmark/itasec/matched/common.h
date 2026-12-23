#pragma once
#include <chrono>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace std;
using Row = vector<int64_t>;
using Clock = chrono::steady_clock;
double now() {
  return chrono::duration<double>(Clock::now().time_since_epoch()).count();
}
struct Case {
  string task;
  int rep, d;
  vector<Row> inputs;
  Row flags, expected;
  Case(string name, int r)
      : task(name), rep(r), d(name == "Count"    ? 1
                              : name == "SumVec" ? 8
                                                 : 4) {
    bool hist = task == "Histogram";
    expected.assign(hist ? 4 : task == "SumVec" ? 2 : 1, 0);
    for (int i = 0; i < 4; i++) {
      Row x(d);
      int a = (15 - 3 * i + r * 5) % 16, b = (15 - i + r * 7) % 16;
      for (int j = 0; j < d; j++)
        x[j] = hist ? int(j == a % 4) : ((j < 4 ? a : b) >> (j % 4)) & 1;
      if (r < 3 && i == 2)
        x[d - 1] = 2;
      if (r < 3 && i == 3) {
        if (hist)
          x = r == 0   ? Row{1, 1, 0, 0}
              : r == 1 ? Row{0, 0, 0, 0}
                       : Row{1, 0, 1, 0};
        else
          x[0] = 3;
      }
      inputs.push_back(x);
      bool ok = true;
      int sum = 0;
      for (auto v : x) {
        ok &= v == 0 || v == 1;
        sum += v;
      }
      flags.push_back(ok && (!hist || sum == 1));
      if (flags.back())
        for (int j = 0; j < d; j++)
          expected[hist ? j : j / 4] += x[j] * (hist ? 1 : 1 << (j % 4));
    }
  }
};
string digits(const Row &values) {
  string out;
  for (auto a : values)
    out += to_string(a) + " ";
  return out.substr(0, out.size() - 1);
}
void header() {
  cout << "scheme,task,rep,setup_s,client_s,eval_s,collector_s,report_bytes,"
          "output_bytes,flags,aggregate,ops\n";
}
void record(const Case &z, string scheme, double setup, double client,
            double eval, double collect, size_t bytes, size_t output, Row flags,
            Row got, int ops) {
  if (flags != z.flags || got != z.expected)
    throw runtime_error(z.task + " flags " + digits(flags) + " output " +
                        digits(got) + " expected " + digits(z.expected));
  cout << scheme << "," << z.task << "," << z.rep << "," << setup << ","
       << client << "," << eval << "," << collect << "," << bytes << ","
       << output << "," << digits(flags) << "," << digits(got) << "," << ops
       << endl;
}
