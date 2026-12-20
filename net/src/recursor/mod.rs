//! Recursive DNS resolution
//!
//! Components usually include:
//!  - Caching queries
//!  - Following cnames
//!  - Following nameserver + glue when a name is not resolved.
//!
//! Overall architecture: not a tower service alone.
//!
//! Request -> Recursor -> Queue -> Resolver -> CName

pub mod cname;
pub mod coalesce;
pub mod delegation;
pub mod iterate;
pub mod limit;
pub mod maintenance;
pub mod nsaddr;
pub mod stack;

pub use self::iterate::{NsLookup, Recursor, RecursorConfig};
