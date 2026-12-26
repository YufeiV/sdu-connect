//! Windows WinINET system proxy helpers used by the aTrustMe GUI.
//!
//! Only the current user's Internet Settings are modified. The previous values
//! are returned as a backup and restored when the connection is stopped.

use crate::error::{Error, Result};

#[derive(Debug, Clone)]
pub struct SystemProxyBackup {
    proxy_enable: Option<u32>,
    proxy_server: Option<String>,
    proxy_override: Option<String>,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ptr;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use winreg::enums::*;
    use winreg::RegKey;

    const INTERNET_SETTINGS: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    fn open() -> Result<RegKey> {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(INTERNET_SETTINGS, KEY_READ | KEY_SET_VALUE)
            .map_err(|e| Error::Config(format!("open WinINET settings: {e}")))
    }

    fn read_optional<T: winreg::types::FromRegValue>(key: &RegKey, name: &str) -> Option<T> {
        key.get_value(name).ok()
    }

    fn write_optional<T: winreg::types::ToRegValue>(
        key: &RegKey,
        name: &str,
        value: &Option<T>,
    ) -> Result<()> {
        match value {
            Some(v) => key
                .set_value(name, v)
                .map_err(|e| Error::Config(format!("write WinINET {name}: {e}"))),
            None => {
                let _ = key.delete_value(name);
                Ok(())
            }
        }
    }

    pub fn notify() {
        unsafe {
            InternetSetOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                ptr::null_mut(),
                0,
            );
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null_mut(), 0);
        }
    }

    pub fn enable(proxy_server: &str, proxy_override: &str) -> Result<SystemProxyBackup> {
        let key = open()?;
        let backup = SystemProxyBackup {
            proxy_enable: read_optional::<u32>(&key, "ProxyEnable"),
            proxy_server: read_optional::<String>(&key, "ProxyServer"),
            proxy_override: read_optional::<String>(&key, "ProxyOverride"),
        };
        key.set_value("ProxyEnable", &1u32)
            .map_err(|e| Error::Config(format!("write ProxyEnable: {e}")))?;
        key.set_value("ProxyServer", &proxy_server.to_string())
            .map_err(|e| Error::Config(format!("write ProxyServer: {e}")))?;
        key.set_value("ProxyOverride", &proxy_override.to_string())
            .map_err(|e| Error::Config(format!("write ProxyOverride: {e}")))?;
        notify();
        Ok(backup)
    }

    pub fn restore(backup: &SystemProxyBackup) -> Result<()> {
        let key = open()?;
        write_optional(&key, "ProxyEnable", &backup.proxy_enable)?;
        write_optional(&key, "ProxyServer", &backup.proxy_server)?;
        write_optional(&key, "ProxyOverride", &backup.proxy_override)?;
        notify();
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn enable(_proxy_server: &str, _proxy_override: &str) -> Result<SystemProxyBackup> {
        Err(Error::Config(
            "system proxy is only supported on Windows".into(),
        ))
    }

    pub fn restore(_backup: &SystemProxyBackup) -> Result<()> {
        Ok(())
    }

    pub fn notify() {}
}

pub use imp::{enable, notify, restore};

#[cfg(all(test, windows, feature = "gui"))]
mod tests {
    use super::*;
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    #[test]
    #[ignore = "temporarily changes WinINET; run from a normal desktop token, not a restricted sandbox"]
    fn enable_and_restore_roundtrip() {
        let path = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        let key = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(path, winreg::enums::KEY_READ | winreg::enums::KEY_SET_VALUE)
            .unwrap();
        let before_enable: Option<u32> = key.get_value("ProxyEnable").ok();
        let before_server: Option<String> = key.get_value("ProxyServer").ok();
        let before_override: Option<String> = key.get_value("ProxyOverride").ok();
        let backup = enable("127.0.0.1:9", "localhost;127.0.0.1").unwrap();
        assert_eq!(key.get_value::<u32, _>("ProxyEnable").unwrap(), 1);
        assert_eq!(
            key.get_value::<String, _>("ProxyServer").unwrap(),
            "127.0.0.1:9"
        );
        restore(&backup).unwrap();
        assert_eq!(key.get_value::<u32, _>("ProxyEnable").ok(), before_enable);
        assert_eq!(
            key.get_value::<String, _>("ProxyServer").ok(),
            before_server
        );
        assert_eq!(
            key.get_value::<String, _>("ProxyOverride").ok(),
            before_override
        );
    }
}
