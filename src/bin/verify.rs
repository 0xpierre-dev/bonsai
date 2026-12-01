use std::{env, fs, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let paths: Vec<_> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [key, message, signature] = paths.as_slice() else {
        eprintln!("Usage: verify PUBLIC_KEY MESSAGE SIGNATURE");
        return ExitCode::from(2);
    };
    let read = |path: &PathBuf| fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let inputs = (|| Ok::<_, String>((read(key)?, read(message)?, read(signature)?)))();
    match inputs {
        Ok((key, message, signature))
            if pq_transparent_hash_scheme::verify(&key, &message, &signature) =>
        {
            println!("Signature verified.");
            ExitCode::SUCCESS
        }
        Ok(_) => {
            eprintln!("Invalid signature.");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
