use super::run;
use prio::vdaf::prio3::*;
use std::time::Instant;

type Row = [usize; 4];

fn bucket([a, y, d, s]: Row, wide: bool) -> usize {
    let end = if wide { 8 } else { 4 };
    if a < 56 || d == 0 || s != 0 || y >= if wide { 30 } else { 25 } {
        return end;
    }
    let band = match a {
        56..=60 => 0,
        61..=69 => 1,
        70..=79 => 2,
        _ => 3,
    };
    band + if y >= 25 { 4 } else { 0 }
}

fn eligible([a, y, d, s]: Row, query: usize) -> bool {
    a > if query == 1 { 60 } else { 55 } && y < if query == 4 { 30 } else { 25 } && d == 1 && s == 0
}

pub fn measure(path: &str) {
    let rows: Vec<Row> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            line.split(',')
                .map(|x| x.parse::<usize>().unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap()
        })
        .collect();
    assert_eq!(rows.len(), 10000);
    let mut prep = String::from("task,rep,preprocess_s\n");
    for rep in 0..3 {
        for q in [1, 2, 4] {
            let name = format!("count{q}");
            let t = Instant::now();
            let bits: Vec<_> = rows.iter().map(|r| eligible(*r, q)).collect();
            prep += &format!("{name},{rep},{}\n", t.elapsed().as_secs_f64());
            let expected = bits.iter().filter(|x| **x).count() as u64;
            run(
                Prio3Count::new_count(2).unwrap(),
                &name,
                rep,
                bits,
                expected,
            );
            let name = format!("sum{q}");
            let t = Instant::now();
            let counts = rows
                .chunks(2500)
                .map(|g| g.iter().filter(|r| eligible(**r, q)).count() as u64)
                .collect();
            prep += &format!("{name},{rep},{}\n", t.elapsed().as_secs_f64());
            run(
                Prio3Sum::new_sum(2, 2500).unwrap(),
                &name,
                rep,
                counts,
                expected,
            );
        }
        for wide in [false, true] {
            let bins = if wide { 8 } else { 4 };
            let name = format!("hist{bins}");
            let t = Instant::now();
            let indices: Vec<_> = rows.iter().map(|r| bucket(*r, wide)).collect();
            prep += &format!("{name},{rep},{}\n", t.elapsed().as_secs_f64());
            let mut expected = vec![0u128; bins + 1];
            for &i in &indices {
                expected[i] += 1;
            }
            run(
                Prio3Histogram::new_histogram(2, bins + 1, 2).unwrap(),
                &name,
                rep,
                indices,
                expected.clone(),
            );
            let name = format!("vec{bins}");
            let t = Instant::now();
            let vectors = rows
                .chunks(2500)
                .map(|g| {
                    let mut v = vec![0u128; bins];
                    for &r in g {
                        let i = bucket(r, wide);
                        if i < bins {
                            v[i] += 1;
                        }
                    }
                    v
                })
                .collect();
            prep += &format!("{name},{rep},{}\n", t.elapsed().as_secs_f64());
            expected.pop();
            run(
                Prio3SumVec::new_sum_vec(2, 2500, bins, 8).unwrap(),
                &name,
                rep,
                vectors,
                expected.clone(),
            );
            // Reconstruct counts from the predeclared cells, independently of the direct count path.
            for q in [1, 2, 4] {
                if !wide && q == 4 {
                    continue;
                }
                let range = match q {
                    1 => 1..4,
                    2 => 0..4,
                    _ => 0..8,
                };
                assert_eq!(
                    expected[range].iter().sum::<u128>(),
                    rows.iter().filter(|r| eligible(**r, q)).count() as u128
                );
            }
            eprintln!(
                "{rep},{bins},{}",
                expected
                    .iter()
                    .map(u128::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
    }
    std::fs::write("preprocess.csv", prep).unwrap();
}
