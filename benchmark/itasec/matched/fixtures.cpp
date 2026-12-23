#include "common.h"
int main() {
  for (int r = 0; r < 4; ++r)
    for (string task : {"SumVec", "Histogram", "Sum", "Count"}) {
      Case z(task, r);
      cout << task << "," << r;
      for (auto &row : z.inputs)
        cout << "," << digits(row);
      cout << endl;
    }
}
