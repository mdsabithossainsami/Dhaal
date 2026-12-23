//! Release tool. Keep the key file safe and out of the repository: without it no update can be made,
//! and whoever has it can make one.
//!   sign new <key file>                     makes a key and prints its public half (goes into update-key.pub)
//!   sign <key file> <version> <setup.exe>   writes <setup.exe>.sig
use aws_lc_rs::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};
use base64::{prelude::BASE64_STANDARD as B64, Engine as _};
use std::fs;

fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
    match a[..] {
        ["new", file] => {
            anyhow::ensure!(!std::path::Path::new(file).exists(), "{file} already exists");
            let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())?;
            fs::write(file, B64.encode(key.as_ref()))?;
            println!("{}", B64.encode(Ed25519KeyPair::from_pkcs8(key.as_ref())?.public_key().as_ref()));
        }
        [key, version, setup] => {
            let key = Ed25519KeyPair::from_pkcs8(&B64.decode(fs::read_to_string(key)?.trim())?)?;
            let sig = key.sign(dhaal::updater::statement(version, &fs::read(setup)?).as_bytes());
            fs::write(format!("{setup}.sig"), B64.encode(sig.as_ref()))?;
        }
        _ => anyhow::bail!("sign new <key file> | sign <key file> <version> <setup.exe>"),
    }
    Ok(())
}
