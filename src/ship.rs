//! The two setups a drill can attack.

use clap::ValueEnum;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ShipKind {
    /// Superuser login, recent backup on the database's own disk
    Leaky,
    /// Limited login, backup in a separate container
    Sealed,
}
