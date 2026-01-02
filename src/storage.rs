// Token storage for aw-auth client

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenInfo {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageData {
    pub device_id: String,
    pub token: Option<TokenInfo>,
}

pub struct Storage {
    path: PathBuf,
}

impl Storage {
    pub fn new(path: PathBuf) -> Self {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }
        Self { path }
    }
    
    pub fn load(&self) -> Result<StorageData, Box<dyn std::error::Error>> {
        if !self.path.exists() {
            return Err("Storage file not found".into());
        }
        let contents = fs::read_to_string(&self.path)?;
        let data = serde_json::from_str(&contents)?;
        Ok(data)
    }
    
    pub fn save(&self, data: &StorageData) -> Result<(), Box<dyn std::error::Error>> {
        let json = serde_json::to_string_pretty(data)?;
        fs::write(&self.path, json)?;
        Ok(())
    }
    
    pub fn get_device_id(&self) -> Option<String> {
        self.load().ok().map(|d| d.device_id)
    }
    
    pub fn get_token(&self) -> Option<TokenInfo> {
        self.load().ok()?.token
    }
}
