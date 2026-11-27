//! The compiled guest: `ZKAUDIT_GUEST_ELF` (the program) and `ZKAUDIT_GUEST_ID`
//! (its image ID, the public identity a verifier pins).

include!(concat!(env!("OUT_DIR"), "/methods.rs"));
