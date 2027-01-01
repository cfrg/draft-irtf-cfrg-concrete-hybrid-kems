//! Generate, verify, and convert to Markdown the test vectors for inputs that must be rejected

use concrete_hybrid_kem::{
    MlKem768P256, MlKem768X25519, MlKem1024P384, MlKem1024P521,
    hybrid::HybridKem,
    negative_vectors::{Input, NegativeTestVector, NegativeTestVectors},
};
use std::{env, fs, process};

fn main() {
    let args: Vec<String> = env::args().collect();
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match args[1..] {
        ["generate"] => {
            let vectors = NegativeTestVectors::generate();
            println!("{}", serde_json::to_string_pretty(&vectors).unwrap());
        }
        ["verify", filename] => {
            let vectors = read(filename);
            let ok = [
                verify::<MlKem768P256>("MLKEM768-P256", &vectors.mlkem768_p256),
                verify::<MlKem768X25519>("MLKEM768-X25519", &vectors.mlkem768_x25519),
                verify::<MlKem1024P384>("MLKEM1024-P384", &vectors.mlkem1024_p384),
                verify::<MlKem1024P521>("MLKEM1024-P521", &vectors.mlkem1024_p521),
            ];
            if ok.contains(&false) {
                process::exit(1);
            }
        }
        ["markdown", filename] => {
            let vectors = read(filename);
            markdown("MLKEM768-P256", &vectors.mlkem768_p256);
            markdown("MLKEM768-X25519", &vectors.mlkem768_x25519);
            markdown("MLKEM1024-P384", &vectors.mlkem1024_p384);
            markdown("MLKEM1024-P521", &vectors.mlkem1024_p521);
        }
        _ => {
            eprintln!(
                "Usage: {} generate | verify <vectors.json> | markdown <vectors.json>",
                args[0]
            );
            process::exit(1);
        }
    }
}

fn read(filename: &str) -> NegativeTestVectors {
    let content = fs::read_to_string(filename).expect("Error reading file");
    serde_json::from_str(&content).expect("Error parsing JSON")
}

fn verify<K: HybridKem>(name: &str, vectors: &[NegativeTestVector]) -> bool {
    let mut ok = !vectors.is_empty();
    for (i, vector) in vectors.iter().enumerate() {
        if vector.run::<K>().is_ok() {
            println!("{} #{} was not rejected: {}", name, i, vector.description);
            ok = false;
        }
    }
    println!("{}: {}", name, if ok { "OK" } else { "FAILED" });
    ok
}

fn markdown(name: &str, vectors: &[NegativeTestVector]) {
    println!("## {}\n", name);
    for vector in vectors {
        let (operation, fields) = match &vector.input {
            Input::Encaps {
                encapsulation_key,
                randomness,
            } => (
                "Encaps",
                [
                    ("encapsulation_key", encapsulation_key),
                    ("randomness", randomness),
                ],
            ),
            Input::Decaps {
                decapsulation_key,
                ciphertext,
            } => (
                "Decaps",
                [
                    ("decapsulation_key", decapsulation_key),
                    ("ciphertext", ciphertext),
                ],
            ),
        };

        println!("{}: {}\n", operation, vector.description);
        println!("~~~");
        for (label, value) in fields {
            println!("{}", format_hex_field(label, &hex::encode(value)));
        }
        println!("~~~\n");
    }
}

fn format_hex_field(label: &str, hex_str: &str) -> String {
    let prefix = format!("{} = ", label);
    let indent = " ".repeat(prefix.len());

    if hex_str.len() + prefix.len() <= 64 {
        // Fits on one line
        format!("{}{}", prefix, hex_str)
    } else {
        // Need to wrap
        let mut result = prefix;
        let mut remaining = hex_str;
        let first_line_len = 64 - result.len();

        // First line
        result.push_str(&remaining[..first_line_len]);
        remaining = &remaining[first_line_len..];

        // Subsequent lines
        while !remaining.is_empty() {
            result.push('\n');
            result.push_str(&indent);
            let line_len = std::cmp::min(remaining.len(), 64 - indent.len());
            result.push_str(&remaining[..line_len]);
            remaining = &remaining[line_len..];
        }

        result
    }
}
