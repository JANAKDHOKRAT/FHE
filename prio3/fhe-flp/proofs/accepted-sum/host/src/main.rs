use risc0_binfmt::ProgramBinary;
use risc0_zkvm::Receipt;
use std::{env, error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, guest, output] if cmd == "pack" => {
            let elf = fs::read(guest)?;
            let program = ProgramBinary::new(&elf, risc0_zkos_v1compat::V1COMPAT_ELF);
            fs::write(output, program.encode())?;
            println!("{}", program.compute_image_id()?);
        }
        [cmd, trusted_program, receipt, expected_digest] if cmd == "verify" => {
            let binary = fs::read(trusted_program)?;
            let image_id = ProgramBinary::decode(&binary)?.compute_image_id()?;
            let receipt: Receipt = bincode::deserialize(&fs::read(receipt)?)?;
            receipt.verify(image_id)?;
            let expected: [u8; 32] = fs::read(expected_digest)?.try_into()
                .map_err(|_| "expected journal digest must be 32 bytes")?;
            if receipt.journal.bytes != expected {
                return Err("receipt journal differs from the expected sum statement".into());
            }
        }
        _ => return Err("use pack GUEST_ELF PROGRAM or verify TRUSTED_PROGRAM RECEIPT EXPECTED_DIGEST".into())
    }
    Ok(())
}
