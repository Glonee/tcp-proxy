use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageBlock {
    #[serde(rename = "user_name")]
    pub user_name: String,
    #[serde(rename = "expired_at")]
    pub expired_at: i64,
}
