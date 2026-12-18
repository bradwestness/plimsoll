//! Replays a greenhouse watering log from standard input.

use std::{
    collections::BTreeMap,
    env,
    io::{self, BufRead, Write},
    process::ExitCode,
};

use greenhouse::watering::{WateringHost, check_zone, record_watering};

const USAGE: &str =
    "Usage: greenhouse < timeline.txt\nEach line: TIME_MS check|water ZONE COOLDOWN_MS";

#[derive(Default)]
struct ReplayHost {
    now_ms: i64,
    records: BTreeMap<String, Vec<u8>>,
}

impl WateringHost for ReplayHost {
    fn now_millis(&self) -> i64 {
        self.now_ms
    }

    fn db_get(&self, key: &str) -> Option<&[u8]> {
        self.records.get(key).map(Vec::as_slice)
    }

    fn db_put(&mut self, key: &str, value: &[u8]) {
        self.records.insert(key.to_owned(), value.to_vec());
    }
}

fn replay(input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let mut host = ReplayHost::default();
    for (line_index, line) in input.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.map_err(|err| format!("line {line_number}: {err}"))?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        let [time, command, zone, interval] = fields.as_slice() else {
            return Err(format!(
                "line {line_number}: expected TIME_MS check|water ZONE COOLDOWN_MS"
            ));
        };
        host.now_ms = time
            .parse()
            .map_err(|err| format!("line {line_number}: invalid timestamp: {err}"))?;
        let interval = interval
            .parse()
            .map_err(|err| format!("line {line_number}: invalid cooldown: {err}"))?;
        let status = match *command {
            "check" => check_zone(&mut host, zone, interval),
            "water" => record_watering(&mut host, zone, interval),
            _ => return Err(format!("line {line_number}: unknown command {command:?}")),
        };
        writeln!(output, "{} {zone} {status}", host.now_ms).map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let result = match args.as_slice() {
        [] => replay(io::stdin().lock(), io::stdout().lock()),
        [cmd] if cmd == "--help" || cmd == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("greenhouse: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::replay;

    #[test]
    fn replays_independent_zones_with_clock_rollback() {
        let input = b"100 water herbs 60\n99 check herbs 60\n159 water herbs 60\n159 water ferns 60\n160 water herbs 60\n";
        let mut output = Vec::new();
        assert_eq!(replay(input.as_slice(), &mut output), Ok(()));
        assert_eq!(output, b"100 herbs recorded\n99 herbs clock_before_last_watering\n159 herbs waiting\n159 ferns recorded\n160 herbs recorded\n");
    }
}
