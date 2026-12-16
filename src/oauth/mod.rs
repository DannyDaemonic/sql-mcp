//! OAuth 2.1 support: the endpoints (metadata, registration, sign-in,
//! token), the at-rest credential store, and its cryptography.

pub mod crypto;
pub mod endpoints;
pub mod form;
pub mod store;
pub(crate) mod url;
