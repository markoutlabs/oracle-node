//! Limits on what one client address can cost a server, for the node and for
//! the web proxy.
//!
//! An IPv6 client usually owns a whole /64, so a limit keys it by that prefix.
//! Otherwise one client could take a fresh address for each socket.
//!
//! - [`PerIp`]: a rate for each address.
//! - [`Admission`]: open connections, in total and for each address.

mod admission;
mod per_ip;

pub use admission::{Admission, Admitted, Refusal};
pub use per_ip::{PerIp, client_key};
