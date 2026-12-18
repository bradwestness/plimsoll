//! Reads signed samples from standard input and prints a band and peak summary.

use std::{
    env,
    io::{self, BufRead},
    process::ExitCode,
};

use trendline::scan::{first_outside_band, peak_index};

const USAGE: &str =
    "Usage: trendline LOW HIGH < readings.txt (whitespace-separated signed integers)";

fn read_samples(input: impl BufRead) -> Result<Vec<i32>, String> {
    let mut samples = Vec::new();
    for (line_index, line) in input.lines().enumerate() {
        let line = line.map_err(|err| err.to_string())?;
        for value in line.split_whitespace() {
            let sample = value.parse::<i32>().map_err(|err| {
                format!("line {}: invalid reading {value:?}: {err}", line_index + 1)
            })?;
            samples.push(sample);
        }
    }
    Ok(samples)
}

fn run(args: &[String]) -> Result<(), String> {
    if matches!(args, [cmd] if cmd == "--help" || cmd == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let [low, high] = args else {
        return Err(USAGE.into());
    };
    let low = low
        .parse::<i32>()
        .map_err(|err| format!("invalid low bound: {err}"))?;
    let high = high
        .parse::<i32>()
        .map_err(|err| format!("invalid high bound: {err}"))?;
    if low > high {
        return Err("low bound must be at most the high bound".into());
    }

    let samples = read_samples(io::stdin().lock())?;
    let outside = first_outside_band(&samples, low, high);
    let peak = peak_index(&samples);
    println!("readings={} in_band_prefix={outside}", samples.len());
    if let Some(sample) = samples.get(outside) {
        println!("first_outside index={outside} value={sample}");
    }
    if let Some(sample) = samples.get(peak) {
        println!("peak index={peak} value={sample}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("trendline: {err}");
            ExitCode::FAILURE
        }
    }
}
