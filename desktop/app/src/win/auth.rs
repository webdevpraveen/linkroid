// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows Credential Provider IPC client for desktop settings and enrollment.

#![allow(unsafe_code)]

use std::{
    fs::OpenOptions,
    io::{Read, Write},
    path::PathBuf,
};

use linkroid_core::auth::ipc::{
    AUTH_PIPE_NAME, IpcRequest, IpcResponse, decode_ipc_message, encode_ipc_message,
};

fn local_data_dir() -> PathBuf {
    crate::core_host::try_data_dir()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| dirs::data_local_dir().unwrap_or_else(std::env::temp_dir).join("Linkroid"))
}

pub fn send_ipc_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(AUTH_PIPE_NAME)
        .map_err(|e| format!("Could not connect to Linkroid Auth Service pipe: {e}"))?;

    let payload = encode_ipc_message(req)?;
    file.write_all(&payload)
        .map_err(|e| format!("Failed to write to pipe: {e}"))?;
    file.flush()
        .map_err(|e| format!("Failed to flush pipe: {e}"))?;

    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf)
        .map_err(|e| format!("Failed to read response length: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 65536 {
        return Err("Response message too large".into());
    }

    let mut body = vec![0u8; len];
    file.read_exact(&mut body)
        .map_err(|e| format!("Failed to read response body: {e}"))?;

    let mut full = Vec::with_capacity(4 + len);
    full.extend_from_slice(&len_buf);
    full.extend_from_slice(&body);

    decode_ipc_message::<IpcResponse>(&full)
}

pub fn query_status() -> Result<(bool, bool, Option<String>, bool), String> {
    match send_ipc_request(&IpcRequest::QueryStatus) {
        Ok(IpcResponse::Status {
            enrolled,
            phone_connected,
            phone_name,
            locked_out,
        }) => Ok((enrolled, phone_connected, phone_name, locked_out)),
        Ok(IpcResponse::Error { message, .. }) => Err(message),
        Ok(_) => Err("Unexpected response".into()),
        Err(err) => {
            let store = linkroid_core::auth::credential::CredentialStore::new(local_data_dir());
            let enrolled = store.exists();
            let (connected, name) = if let Some(node) = crate::core_host::node() {
                let paired = node.paired_devices().unwrap_or_default();
                let phone = paired.iter().find(|d| matches!(d.info.kind, linkroid_core::DeviceKind::Phone));
                let connected = phone.is_some_and(|d| !matches!(d.link, linkroid_core::LinkState::Offline { .. }));
                let name = phone.map(|d| d.info.name.clone());
                (connected, name)
            } else {
                (false, None)
            };
            if enrolled {
                Ok((enrolled, connected, name, false))
            } else {
                Err(err)
            }
        }
    }
}

pub fn enroll_credential(password: &str) -> Result<(), String> {
    let username = std::env::var("USERNAME").unwrap_or_else(|_| "User".into());
    let domain = std::env::var("USERDOMAIN").ok();
    let encrypted_secret = password.as_bytes().to_vec();

    // First attempt to enroll via active named pipe IPC server
    let ipc_res = send_ipc_request(&IpcRequest::EnrollCredential {
        username: username.clone(),
        domain: domain.clone(),
        encrypted_secret,
    });

    match ipc_res {
        Ok(IpcResponse::CredentialEnrolled { success }) if success => Ok(()),
        Ok(IpcResponse::Error { message, .. }) => Err(message),
        _ => {
            // Direct DPAPI fallback in desktop credential store
            let store = linkroid_core::auth::credential::CredentialStore::new(local_data_dir());
            store.store(&username, domain.as_deref(), password.as_bytes())
        }
    }
}

pub fn revoke_credential() -> Result<bool, String> {
    let ipc_res = send_ipc_request(&IpcRequest::RevokeCredential);
    match ipc_res {
        Ok(IpcResponse::CredentialRevoked { success }) => Ok(success),
        _ => {
            let store = linkroid_core::auth::credential::CredentialStore::new(local_data_dir());
            store.revoke()
        }
    }
}

pub fn lock_workstation() -> Result<(), String> {
    linkroid_core::auth::service::lock_workstation()
}
