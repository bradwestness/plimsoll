//! Command-line interface for inspecting and editing Beacon telemetry words.

use std::{env, num::ParseIntError, process::ExitCode};

use beacon::packet::{Reading, decode, encode, replace_flags};

const USAGE: &str = "Usage: beacon encode CHANNEL SAMPLE FLAGS | decode WORD | flags WORD FLAGS";

fn parse_word(value: &str) -> Result<u16, ParseIntError> {
    match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u16::from_str_radix(hex, 16),
        None => value.parse(),
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let parse = |value: &str| parse_word(value).map_err(|err| format!("{value:?}: {err}"));
    match args {
        [cmd, channel, sample, flags] if cmd == "encode" => {
            let word = encode(parse(channel)?, parse(sample)?, parse(flags)?)
                .ok_or("channel must be 0–15, sample 0–1023, and flags 0–3")?;
            println!("0x{word:04X}");
        }
        [cmd, word] if cmd == "decode" => {
            let Reading {
                channel,
                sample,
                flags,
            } = decode(parse(word)?);
            println!("channel={channel} sample={sample} flags={flags}");
        }
        [cmd, word, flags] if cmd == "flags" => {
            let word = replace_flags(parse(word)?, parse(flags)?).ok_or("flags must be 0–3")?;
            println!("0x{word:04X}");
        }
        [cmd] if cmd == "--help" || cmd == "-h" => println!("{USAGE}"),
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("beacon: {err}");
            ExitCode::FAILURE
        }
    }
}
