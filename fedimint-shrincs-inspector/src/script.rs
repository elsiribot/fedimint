//! Disassembly of the federation's leaf scripts. Stock rust-bitcoin does not
//! know the SHRINCS opcodes and prints them as `OP_RETURN_210`.

use bitcoin::Script;
use bitcoin::hex::DisplayHex;
use bitcoin::script::Instruction;
use fedimint_walletv2_common::shrincs::{OP_CHECKSHRINCS, OP_CHECKSHRINCSADD};
use serde::Serialize;

/// One element of a script: an opcode or a data push.
#[derive(Clone, Debug, Serialize)]
pub struct ScriptElement {
    /// The opcode's name, or `None` for a data push.
    pub op: Option<String>,
    /// The pushed bytes.
    pub data: Option<String>,
    /// The size of the pushed data.
    pub len: Option<usize>,
}

pub fn disassemble(script: &Script) -> Vec<ScriptElement> {
    script
        .instructions()
        .map(|instruction| match instruction {
            Ok(Instruction::PushBytes(bytes)) => ScriptElement {
                op: None,
                data: Some(bytes.as_bytes().to_lower_hex_string()),
                len: Some(bytes.len()),
            },
            Ok(Instruction::Op(opcode)) => ScriptElement {
                op: Some(match opcode.to_u8() {
                    OP_CHECKSHRINCS => "OP_CHECKSHRINCS".to_owned(),
                    OP_CHECKSHRINCSADD => "OP_CHECKSHRINCSADD".to_owned(),
                    _ => opcode.to_string(),
                }),
                data: None,
                len: None,
            },
            Err(error) => ScriptElement {
                op: Some(format!("<invalid: {error}>")),
                data: None,
                len: None,
            },
        })
        .collect()
}
