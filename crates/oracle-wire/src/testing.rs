//! One node and the registry that lists it, for the unit tests of the signed frames.

use crate::registry::{NodeEntry, Quorum, Registry, VerifiedRegistry};
use crate::signer::Signer;

pub(crate) fn node() -> Signer {
    Signer::from_secret(&[0x21; 32].into()).expect("valid key")
}

pub(crate) fn registry() -> VerifiedRegistry {
    let governance = Signer::from_secret(&[0x91; 32].into()).expect("valid key");
    let entry = NodeEntry {
        address: node().address(),
        endpoints: vec!["wss://eu1.example/v2/ws".to_owned()],
        weight: 1,
    };
    let quorum = Quorum {
        min_nodes: 1,
        recommended: 3,
    };
    Registry::sign(&governance, 1, 1_754_582_400, vec![entry], quorum)
        .expect("signs")
        .verify(governance.address(), 0)
        .expect("verifies")
}
