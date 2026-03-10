//! Guest-side WIT bindings for arena:crypto.

mod generated {
    #![allow(missing_docs)]
    wit_bindgen::generate!({
        world: "imports",
        path: "wit",
        generate_all,
    });
}

pub use self::generated::arena::crypto::*;
