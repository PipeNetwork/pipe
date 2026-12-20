//! Shared customer context binding preserved for product recovery records.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContextBinding {
    pub endpoint: String,
    pub owner_wallet: String,
    pub account_id: Option<String>,
}
