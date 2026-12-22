#[path = "healthcare/prio.rs"]
mod healthcare;
use prio::codec::{Encode, ParameterizedDecode};
use prio::vdaf::{prio3::*, Aggregatable, Aggregator, Client, Collector, Vdaf, VerifyTransition};
use std::time::Instant;

fn run<V>(v: V, task: &str, rep: usize, inputs: Vec<V::Measurement>, expected: V::AggregateResult)
where
    V: Vdaf<AggregationParam = ()> + Client<16> + Aggregator<32, 16> + Collector,
    V::AggregateResult: PartialEq,
{
    let n = inputs.len();
    let ctx = b"itasec-local";
    let key: [u8; 32] = rand::random();
    let mut total = [v.aggregate_init(&()), v.aggregate_init(&())];
    let (mut client, mut servers) = (0., 0.);
    let (mut upload, mut exchange) = (0, 0);
    for input in inputs {
        let start = Instant::now();
        let nonce: [u8; 16] = rand::random();
        let (public, shares) = v.shard(ctx, &input, &nonce).unwrap();
        let public = public.get_encoded().unwrap();
        let shares: Vec<_> = shares.iter().map(|x| x.get_encoded().unwrap()).collect();
        upload += public.len() + shares.iter().map(Vec::len).sum::<usize>();
        client += start.elapsed().as_secs_f64();
        let start = Instant::now();
        let mut states = Vec::new();
        let mut msgs = Vec::new();
        for (i, s) in shares.iter().enumerate() {
            let p = V::PublicShare::get_decoded_with_param(&v, &public).unwrap();
            let input = V::InputShare::get_decoded_with_param(&(&v, i), s).unwrap();
            let (st, msg) = v
                .verify_init(&key, ctx, i, &(), &nonce, &p, &input)
                .unwrap();
            states.push(st);
            msgs.push(msg);
        }
        let helper = msgs.pop().unwrap().get_encoded().unwrap();
        exchange += helper.len();
        msgs.push(V::VerifierShare::get_decoded_with_param(&states[0], &helper).unwrap());
        let message = v.verifier_shares_to_message(ctx, &(), msgs).unwrap();
        let encoded = message.get_encoded().unwrap();
        exchange += encoded.len();
        for (i, st) in states.into_iter().enumerate() {
            let m = V::VerifierMessage::get_decoded_with_param(&st, &encoded).unwrap();
            match v.verify_next(ctx, st, m).unwrap() {
                VerifyTransition::Finish(out) => total[i].accumulate(&out).unwrap(),
                _ => panic!("expected a one-round VDAF"),
            }
        }
        servers += start.elapsed().as_secs_f64();
    }
    let start = Instant::now();
    let buffers = total.map(|a| a.get_encoded().unwrap());
    let output = buffers.iter().map(Vec::len).sum::<usize>();
    let shares =
        buffers.map(|a| V::AggregateShare::get_decoded_with_param(&(&v, &()), &a).unwrap());
    let got = v.unshard(&(), shares, n).unwrap();
    let collector = start.elapsed().as_secs_f64();
    assert_eq!(got, expected);
    println!("{task},{rep},{n},{client},{servers},{collector},{upload},{exchange},{output}");
}
fn sum_vec(n: usize, rep: usize) {
    run(
        Prio3SumVec::new_sum_vec(2, 15, 2, 2).unwrap(),
        "SumVec",
        rep,
        (0..n)
            .map(|i| {
                vec![
                    ((7 * i + rep) % 16) as u128,
                    ((3 * i + 5 * rep) % 16) as u128,
                ]
            })
            .collect(),
        vec![
            (0..n).map(|i| ((7 * i + rep) % 16) as u128).sum(),
            (0..n).map(|i| ((3 * i + 5 * rep) % 16) as u128).sum(),
        ],
    );
}

fn main() {
    println!("task,rep,n,client,servers,collector,upload_bytes,exchange_bytes,output_bytes");
    if std::env::args().nth(1).as_deref() == Some("--healthcare") {
        healthcare::measure("cohort.csv");
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--sustained") {
        for rep in 0..10 {
            sum_vec(1024, rep);
        }
        return;
    }
    for rep in 0..3 {
        for n in [8, 16, 32, 64, 128] {
            let a = |i: usize| (7 * i + rep) % 16;
            run(
                Prio3Count::new_count(2).unwrap(),
                "Count",
                rep,
                (0..n).map(|i| a(i) % 2 == 1).collect(),
                (0..n).map(|i| (a(i) % 2) as u64).sum(),
            );
            run(
                Prio3Sum::new_sum(2, 15).unwrap(),
                "Sum",
                rep,
                (0..n).map(|i| a(i) as u64).collect(),
                (0..n).map(|i| a(i) as u64).sum(),
            );
            sum_vec(n, rep);
            run(
                Prio3Histogram::new_histogram(2, 4, 2).unwrap(),
                "Histogram",
                rep,
                (0..n).map(|i| a(i) % 4).collect(),
                (0..4)
                    .map(|j| (0..n).filter(|&i| a(i) % 4 == j).count() as u128)
                    .collect(),
            );
        }
    }
}
