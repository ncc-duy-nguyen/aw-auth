// aw-auth: OAuth2 client with system tray
// Runs as standalone binary with tray icon for login/logout

use chrono::{DateTime, Utc};
use log::{error, info, warn};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use winit::event_loop::{EventLoop, ControlFlow};
use tokio::time::sleep;
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem},
    TrayIconBuilder,
};

mod storage;

use storage::{Storage, StorageData, TokenInfo};

const SERVER_URL: &str = "https://tracker-api.komu.vn";
const OAUTH_URL: &str = "https://oauth2.mezon.ai/oauth2/auth";
const POLL_INTERVAL_SECS: u64 = 5;

// TODO: Load from config file
const DEFAULT_CLIENT_ID: &str = "1840672452439445504";
const DEFAULT_REDIRECT_URI: &str = "https://tracker-api.komu.vn/api/0/auth/callback";

#[derive(Debug, Serialize, Deserialize)]
struct AuthRequest {
    device_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuthResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_at: Option<DateTime<Utc>>,
}

struct AppState {
    storage: Arc<Mutex<Storage>>,
    is_authenticating: Arc<Mutex<bool>>,
}

fn setup_logging() {
    fern::Dispatch::new()
        .format(|out, message, record| {
            out.finish(format_args!(
                "[{}][{}] {}",
                record.level(),
                record.target(),
                message
            ))
        })
        .level(log::LevelFilter::Info)
        .chain(std::io::stdout())
        .apply()
        .ok();
}

fn generate_device_id() -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..32)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

fn get_storage_path() -> PathBuf {
    dirs::data_local_dir()
        .expect("Could not find data directory")
        .join("activitywatch")
        .join("aw-auth")
        .join("auth.json")
}

fn build_auth_url(client_id: &str, redirect_uri: &str, device_id: &str) -> String {
    format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope=openid+offline&state={}",
        OAUTH_URL,
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(device_id)
    )
}

async fn poll_for_token(device_id: &str) -> Result<TokenInfo, Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    let url = format!("{}/api/0/auth", SERVER_URL);
    
    loop {
        info!("Polling for token...");
        
        let response = client
            .post(&url)
            .json(&AuthRequest {
                device_id: device_id.to_string(),
            })
            .send()
            .await?;
        
        if response.status().is_success() {
            let auth_response: AuthResponse = response.json().await?;
            
            if let Some(access_token) = auth_response.access_token {
                info!("Token received!");
                return Ok(TokenInfo {
                    access_token,
                    refresh_token: auth_response.refresh_token,
                    expires_at: auth_response.expires_at,
                });
            }
        }
        
        sleep(Duration::from_secs(POLL_INTERVAL_SECS)).await;
    }
}

fn handle_login(state: Arc<AppState>) {
    let storage = state.storage.lock().unwrap();
    
    // Check if already authenticated
    if storage.get_token().is_some() {
        info!("Already authenticated");
        return;
    }
    drop(storage);
    
    // Check if already authenticating
    {
        let mut is_auth = state.is_authenticating.lock().unwrap();
        if *is_auth {
            warn!("Authentication already in progress");
            return;
        }
        *is_auth = true;
    }
    
    info!("Starting login flow");
    
    let state_clone = state.clone();
    tokio::spawn(async move {
        let result = async {
            let device_id = {
                let storage = state_clone.storage.lock().unwrap();
                
                // Load or generate device_id
                storage
                    .get_device_id()
                    .unwrap_or_else(|| {
                        let new_id = generate_device_id();
                        info!("Generated new device ID: {}", new_id);
                        
                        // Save new device_id
                        let data = StorageData {
                            device_id: new_id.clone(),
                            token: None,
                        };
                        storage.save(&data).ok();
                        new_id
                    })
            };
            
            // Build auth URL
            let auth_url = build_auth_url(DEFAULT_CLIENT_ID, DEFAULT_REDIRECT_URI, &device_id);
            info!("Opening browser to: {}", auth_url);
            
            // Open browser
            if let Err(e) = webbrowser::open(&auth_url) {
                warn!("Failed to open browser: {}", e);
            }
            
            // Start polling
            info!("Waiting for authentication...");
            let token = poll_for_token(&device_id).await?;
            
            // Save to storage
            let storage = state_clone.storage.lock().unwrap();
            let data = StorageData {
                device_id,
                token: Some(token),
            };
            storage.save(&data)?;
            
            info!("Authentication successful!");
            Ok::<_, Box<dyn std::error::Error>>(())
        }.await;
        
        // Reset authenticating flag
        *state_clone.is_authenticating.lock().unwrap() = false;
        
        if let Err(e) = result {
            error!("Authentication failed: {}", e);
        }
    });
}

fn handle_logout(state: Arc<AppState>) {
    info!("Logging out");
    
    let storage = state.storage.lock().unwrap();
    match storage.load() {
        Ok(mut data) => {
            data.token = None;
            if let Err(e) = storage.save(&data) {
                error!("Failed to save after logout: {}", e);
            } else {
                info!("Logged out successfully");
            }
        }
        Err(e) => {
            error!("Failed to logout: {}", e);
        }
    }
}

fn handle_status(state: Arc<AppState>) {
    let storage = state.storage.lock().unwrap();
    
    match storage.load() {
        Ok(data) => {
            info!("=== Auth Status ===");
            info!("Device ID: {}", data.device_id);
            match data.token {
                Some(token) => {
                    info!("Status: Authenticated");
                    info!("Access Token: {}...", &token.access_token[..20.min(token.access_token.len())]);
                    if let Some(expires_at) = token.expires_at {
                        info!("Expires At: {}", expires_at);
                    }
                }
                None => {
                    info!("Status: Not authenticated");
                }
            }
        }
        Err(e) => {
            error!("Error loading storage: {}", e);
        }
    }
}

fn create_tray_icon(state: Arc<AppState>) -> Result<(), Box<dyn std::error::Error>> {
    // Create menu
    let menu = Menu::new();
    
    let login_item = MenuItem::new("Login", true, None);
    let logout_item = MenuItem::new("Logout", true, None);
    let status_item = MenuItem::new("Show Status", true, None);
    let quit_item = MenuItem::new("Quit", true, None);
    
    menu.append(&login_item)?;
    menu.append(&logout_item)?;
    menu.append(&status_item)?;
    menu.append(&quit_item)?;
    
    // Create icon
    let icon_rgba = create_icon_image();
    let icon = image::RgbaImage::from_raw(32, 32, icon_rgba)
        .ok_or("Failed to create icon image")?;
    
    // Build tray icon
    let _tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("ActivityWatch Auth")
        .with_icon(tray_icon::Icon::from_rgba(icon.to_vec(), 32, 32)?)
        .build()?;
    
    info!("Tray icon created");
    
    // Create event loop for Windows
    let event_loop = EventLoop::new()?;
    let menu_channel = MenuEvent::receiver();
    
    // Run event loop
    event_loop.run(move |_event, elwt| {
        elwt.set_control_flow(ControlFlow::Wait);
        
        // Check for menu events (non-blocking)
        if let Ok(event) = menu_channel.try_recv() {
            let item_id = event.id.0;
            
            if item_id == login_item.id().0 {
                handle_login(state.clone());
            } else if item_id == logout_item.id().0 {
                handle_logout(state.clone());
            } else if item_id == status_item.id().0 {
                handle_status(state.clone());
            } else if item_id == quit_item.id().0 {
                info!("Quitting aw-auth");
                elwt.exit();
            }
        }
    })?;
    
    Ok(())
}

fn create_icon_image() -> Vec<u8> {
    // Create a simple 32x32 blue circle icon
    let mut rgba = vec![0u8; 32 * 32 * 4];
    
    for y in 0..32 {
        for x in 0..32 {
            let dx = (x as f32) - 16.0;
            let dy = (y as f32) - 16.0;
            let dist = (dx * dx + dy * dy).sqrt();
            
            let idx = (y * 32 + x) * 4;
            
            if dist < 14.0 {
                // Blue color for auth
                rgba[idx] = 0;       // R
                rgba[idx + 1] = 120; // G
                rgba[idx + 2] = 212; // B
                rgba[idx + 3] = 255; // A
            } else {
                // Transparent
                rgba[idx + 3] = 0;
            }
        }
    }
    
    rgba
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    setup_logging();
    
    info!("Starting aw-auth with system tray");
    
    let storage = Storage::new(get_storage_path());
    let state = Arc::new(AppState {
        storage: Arc::new(Mutex::new(storage)),
        is_authenticating: Arc::new(Mutex::new(false)),
    });
    
    // Create and run tray icon
    create_tray_icon(state)?;
    
    Ok(())
}
